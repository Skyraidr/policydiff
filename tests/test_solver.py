import random
import unittest
from pathlib import Path

from policydiff.model import (
    Condition,
    Policy,
    Rule,
    evaluate_policy,
    load_invariants,
    load_policy,
)
from policydiff.solver import diff_policies, find_shadowed_rules, verify_invariants

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class TestSymbolicSolver(unittest.TestCase):
    def test_rbac_pr_detects_escalation_lockout_shadow_and_invariant_violation(self) -> None:
        before = load_policy(EXAMPLES / "rbac_before.json")
        after = load_policy(EXAMPLES / "rbac_after.json")
        invs = load_invariants(EXAMPLES / "rbac_invariants.json")

        diff = diff_policies(before, after)
        self.assertFalse(diff.equivalent)
        self.assertGreater(diff.escalations, 0, "must catch intern/support billing escalation")
        self.assertGreater(diff.lockouts, 0, "must catch admin DELETE lockout")

        # Verify every witness concretely!
        for sl in diff.slices:
            self.assertEqual(evaluate_policy(before, sl.witness).effect, sl.before_effect)
            self.assertEqual(evaluate_policy(after, sl.witness).effect, sl.after_effect)

        # Shadowing check on `after`
        shadows = find_shadowed_rules(after)
        shadow_ids = {s.rule_id for s in shadows.shadowed_rules}
        self.assertIn("allow_support_billing_invoices_shadowed", shadow_ids)
        sh = next(s for s in shadows.shadowed_rules if s.rule_id == "allow_support_billing_invoices_shadowed")
        self.assertIn("allow_support_and_intern_billing", sh.shadowed_by)

        # Invariants check: `before` passes ALL invariants; `after` violates `no_intern_prod_billing_delete`!
        before_inv = verify_invariants(before, invs)
        self.assertTrue(before_inv.all_passed, "baseline RBAC must satisfy all security invariants")

        after_inv = verify_invariants(after, invs)
        self.assertFalse(after_inv.all_passed)
        failed = {r.invariant_id: r for r in after_inv.results if not r.passed}
        self.assertIn("no_intern_prod_billing_delete", failed)
        ce = failed["no_intern_prod_billing_delete"].counterexample
        self.assertIsNotNone(ce)
        assert ce is not None
        self.assertEqual(evaluate_policy(after, ce).effect, "ALLOW")

    def test_feature_flags_detects_shadowed_enterprise_holdout(self) -> None:
        before = load_policy(EXAMPLES / "flags_before.json")
        after = load_policy(EXAMPLES / "flags_after.json")

        diff = diff_policies(before, after)
        self.assertFalse(diff.equivalent)
        self.assertGreater(diff.variant_shifts, 0)

        shadows = find_shadowed_rules(after)
        shadow_ids = {s.rule_id for s in shadows.shadowed_rules}
        self.assertIn("enterprise_holdout", shadow_ids)
        sh = next(s for s in shadows.shadowed_rules if s.rule_id == "enterprise_holdout")
        self.assertIn("all_paid_low_risk_v3", sh.shadowed_by)

    def test_semantically_equivalent_refactored_policies_return_equivalent(self) -> None:
        # Policy A uses two separate rules; Policy B merges them with `in` + reorders non-overlapping rules.
        pol_a = Policy(
            name="a",
            mode="first_match",
            default_effect="DENY",
            rules=(
                Rule("r1", "ALLOW", (Condition("role", "eq", "admin"), Condition("mfa", "eq", True))),
                Rule("r2", "ALLOW", (Condition("role", "eq", "ops"), Condition("mfa", "eq", True))),
                Rule("r3", "ALLOW", (Condition("path", "eq", "/health"),)),
            ),
        )
        pol_b = Policy(
            name="b",
            mode="first_match",
            default_effect="DENY",
            rules=(
                Rule("merged_health", "ALLOW", (Condition("path", "eq", "/health"),)),
                Rule("merged_privileged", "ALLOW", (Condition("role", "in", ("admin", "ops")), Condition("mfa", "eq", True))),
            ),
        )
        diff = diff_policies(pol_a, pol_b)
        self.assertTrue(diff.equivalent, f"Expected semantic equivalence, got slices: {diff.slices}")

    def test_unsatisfiable_contradictory_rule_detected(self) -> None:
        pol = Policy(
            name="contradiction",
            mode="first_match",
            default_effect="DENY",
            rules=(
                Rule(
                    "impossible_rule",
                    "ALLOW",
                    (Condition("env", "eq", "prod"), Condition("env", "eq", "dev")),
                ),
            ),
        )
        shadows = find_shadowed_rules(pol)
        self.assertEqual(len(shadows.shadowed_rules), 1)
        self.assertEqual(shadows.shadowed_rules[0].rule_id, "impossible_rule")
        self.assertEqual(shadows.shadowed_rules[0].reason, "unsatisfiable")

    def test_randomized_differential_soundness_across_5000_requests(self) -> None:
        """Fuzzes concrete evaluation against symbolic diffing to prove soundness & completeness."""
        before = load_policy(EXAMPLES / "rbac_before.json")
        after = load_policy(EXAMPLES / "rbac_after.json")
        diff = diff_policies(before, after)

        rng = random.Random(2026)
        roles = ["admin", "support", "engineer", "intern", "guest", "auditor", "bot"]
        methods = ["GET", "POST", "PUT", "DELETE"]
        envs = ["dev", "staging", "prod"]
        paths = [
            "/health",
            "/billing/invoices",
            "/billing/2026/summary",
            "/billing/charge",
            "/users/42",
            "/admin/keys",
        ]

        concrete_diffs = 0
        for _ in range(5000):
            req = {
                "role": rng.choice(roles),
                "method": rng.choice(methods),
                "env": rng.choice(envs),
                "mfa": rng.choice([True, False]),
                "path": rng.choice(paths),
            }
            b_eff = evaluate_policy(before, req).effect
            a_eff = evaluate_policy(after, req).effect
            if b_eff != a_eff:
                concrete_diffs += 1
                # Every concrete difference must correspond to an observed (b_eff, a_eff) transition in diff.slices!
                self.assertTrue(
                    any(s.before_effect == b_eff and s.after_effect == a_eff for s in diff.slices),
                    f"Concrete diff {b_eff}->{a_eff} on {req} missing from symbolic diff!",
                )
        self.assertGreater(concrete_diffs, 0)


if __name__ == "__main__":
    unittest.main()
