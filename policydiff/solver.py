"""Recursive symbolic region-splitting solver for exact policy diffing,
shadowed-rule detection, and safety invariant verification.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from policydiff.domains import DomainUniverse, build_domain_universe
from policydiff.model import Condition, Invariant, Policy, Rule, evaluate_policy


@dataclass(frozen=True)
class BlastSlice:
    """One symbolic region where `before` and `after` policies return different decisions."""

    severity: str  # "CRITICAL" (escalation) | "BREAKING" (lockout) | "CHANGED" (variant shift)
    before_effect: str
    after_effect: str
    before_rule: str | None
    after_rule: str | None
    constraints: tuple[str, ...]
    witness: dict[str, Any]


@dataclass(frozen=True)
class DiffReport:
    """Complete semantic diff report comparing `before` and `after` policies."""

    before_name: str
    after_name: str
    equivalent: bool
    slices: tuple[BlastSlice, ...]
    escalations: int
    lockouts: int
    variant_shifts: int
    regions_explored: int


@dataclass(frozen=True)
class ShadowedRule:
    """A rule proven unreachable (either self-contradictory or 100% shadowed by higher-priority rules)."""

    rule_id: str
    effect: str
    reason: str  # "unsatisfiable" | "shadowed"
    shadowed_by: tuple[str, ...]
    witness: dict[str, Any] | None


@dataclass(frozen=True)
class ShadowReport:
    """Complete reachability & shadowing audit of a policy."""

    policy_name: str
    total_rules: int
    reachable_rules: tuple[str, ...]
    shadowed_rules: tuple[ShadowedRule, ...]


@dataclass(frozen=True)
class InvariantCheckResult:
    """Verification result for one declarative security/business invariant."""

    invariant_id: str
    description: str
    severity: str
    passed: bool
    violating_effect: str | None = None
    offending_rule: str | None = None
    counterexample: dict[str, Any] | None = None
    violating_constraints: tuple[str, ...] = ()


@dataclass(frozen=True)
class InvariantReport:
    """Aggregate result of verifying all invariants against a policy."""

    policy_name: str
    all_passed: bool
    results: tuple[InvariantCheckResult, ...]


# Internal compiled rule representation: each condition is pre-compiled to `(attr_idx, bitmask)`.
@dataclass(frozen=True)
class _CompiledRule:
    id: str
    effect: str
    is_deny: bool
    checks: tuple[tuple[int, int], ...]


def _compile_policy(policy: Policy, universe: DomainUniverse) -> tuple[_CompiledRule, ...]:
    compiled: list[_CompiledRule] = []
    for r in policy.rules:
        checks = tuple(universe.mask_for_condition(c) for c in r.conditions)
        compiled.append(
            _CompiledRule(
                id=r.id,
                effect=r.effect,
                is_deny=r.effect.upper() == "DENY",
                checks=checks,
            )
        )
    return tuple(compiled)


def _eval_rule_on_region(
    rule: _CompiledRule, region: tuple[int, ...]
) -> tuple[str, tuple[int, int] | None]:
    """Returns `("TRUE", None)`, `("FALSE", None)`, or `("UNDECIDED", (attr_idx, cond_mask))`."""
    undecided: tuple[int, int] | None = None
    for attr_idx, cond_mask in rule.checks:
        cur = region[attr_idx]
        t_mask = cur & cond_mask
        if t_mask == 0:
            return "FALSE", None
        if t_mask != cur and undecided is None:
            undecided = (attr_idx, cond_mask)
    if undecided is not None:
        return "UNDECIDED", undecided
    return "TRUE", None


def _resolve_policy_on_region(
    policy: Policy,
    compiled_rules: tuple[_CompiledRule, ...],
    region: tuple[int, ...],
) -> tuple[bool, str, str | None, tuple[int, int] | None]:
    """Attempts to decide `policy` across the entire `region`.

    Returns `(decided, effect, deciding_rule_id, split_pivot)`.
    """
    if policy.mode == "first_match":
        for rule in compiled_rules:
            status, pivot = _eval_rule_on_region(rule, region)
            if status == "FALSE":
                continue
            if status == "TRUE":
                return True, rule.effect, rule.id, None
            return False, "", None, pivot
        return True, policy.default_effect, None, None

    # deny_overrides semantics:
    # 1. If ANY DENY rule is ALWAYS TRUE on this region -> immediately decided as DENY!
    first_undecided_deny: tuple[int, int] | None = None
    for rule in compiled_rules:
        if not rule.is_deny:
            continue
        status, pivot = _eval_rule_on_region(rule, region)
        if status == "TRUE":
            return True, rule.effect, rule.id, None
        if status == "UNDECIDED" and first_undecided_deny is None:
            first_undecided_deny = pivot

    if first_undecided_deny is not None:
        return False, "", None, first_undecided_deny

    # 2. All DENY rules are FALSE on this region -> first matching non-DENY rule wins.
    for rule in compiled_rules:
        if rule.is_deny:
            continue
        status, pivot = _eval_rule_on_region(rule, region)
        if status == "FALSE":
            continue
        if status == "TRUE":
            return True, rule.effect, rule.id, None
        return False, "", None, pivot

    return True, policy.default_effect, None, None


def _split_region(
    region: tuple[int, ...], attr_idx: int, cond_mask: int
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    cur = region[attr_idx]
    t_region = list(region)
    f_region = list(region)
    t_region[attr_idx] = cur & cond_mask
    f_region[attr_idx] = cur & ~cond_mask
    return tuple(t_region), tuple(f_region)


def _classify_severity(before_effect: str, after_effect: str) -> str:
    b = before_effect.upper()
    a = after_effect.upper()
    if b == "DENY" and a == "ALLOW":
        return "CRITICAL"
    if b == "ALLOW" and a == "DENY":
        return "BREAKING"
    return "CHANGED"


def _merge_adjacent_regions(
    raw_entries: list[tuple[tuple[int, ...], str, str, str | None, str | None]],
) -> list[tuple[tuple[int, ...], str, str, str | None, str | None]]:
    """Merges symbolic leaf regions sharing the exact same (before_effect, after_effect,
    before_rule, after_rule) whenever they differ on at most one attribute coordinate.

    Because the union of two axis-aligned bitmask boxes differing on 1 coordinate is an
    exact axis-aligned box, merging is 100% semantically lossless while producing cleaner diffs.
    """
    by_key: dict[tuple[str, str, str | None, str | None], list[tuple[int, ...]]] = {}
    for region, b_eff, a_eff, b_rule, a_rule in raw_entries:
        by_key.setdefault((b_eff, a_eff, b_rule, a_rule), []).append(region)

    merged_out: list[tuple[tuple[int, ...], str, str, str | None, str | None]] = []
    for key, regs in by_key.items():
        changed = True
        cur = list(regs)
        while changed and len(cur) > 1:
            changed = False
            i = 0
            while i < len(cur):
                r1 = cur[i]
                merged_pair = False
                for j in range(i + 1, len(cur)):
                    r2 = cur[j]
                    diff_idx = -1
                    can_merge = True
                    for k in range(len(r1)):
                        if r1[k] != r2[k]:
                            if diff_idx != -1:
                                can_merge = False
                                break
                            diff_idx = k
                    if can_merge:
                        if diff_idx == -1:
                            # Identical duplicate region
                            cur.pop(j)
                        else:
                            combined = list(r1)
                            combined[diff_idx] = r1[diff_idx] | r2[diff_idx]
                            cur[i] = tuple(combined)
                            cur.pop(j)
                        changed = True
                        merged_pair = True
                        break
                if not merged_pair:
                    i += 1
        b_eff, a_eff, b_rule, a_rule = key
        for r in cur:
            merged_out.append((r, b_eff, a_eff, b_rule, a_rule))
    return merged_out


def diff_policies(before: Policy, after: Policy, allow_missing: bool = False) -> DiffReport:
    """Symbolically computes the exact semantic blast radius between `before` and `after`.

    Explores the complete infinite request space via recursive bitmask region splitting,
    merges adjacent identical-transition regions, and returns self-verified witnesses.
    """
    universe = build_domain_universe([before, after], allow_missing=allow_missing)
    b_rules = _compile_policy(before, universe)
    a_rules = _compile_policy(after, universe)

    raw_diffs: list[tuple[tuple[int, ...], str, str, str | None, str | None]] = []
    regions_explored = 0

    stack: list[tuple[int, ...]] = [universe.full_region]
    while stack:
        region = stack.pop()
        regions_explored += 1

        b_dec, b_eff, b_rule, b_pivot = _resolve_policy_on_region(before, b_rules, region)
        if not b_dec and b_pivot is not None:
            r_true, r_false = _split_region(region, b_pivot[0], b_pivot[1])
            stack.append(r_false)
            stack.append(r_true)
            continue

        a_dec, a_eff, a_rule, a_pivot = _resolve_policy_on_region(after, a_rules, region)
        if not a_dec and a_pivot is not None:
            r_true, r_false = _split_region(region, a_pivot[0], a_pivot[1])
            stack.append(r_false)
            stack.append(r_true)
            continue

        if b_eff != a_eff:
            raw_diffs.append((region, b_eff, a_eff, b_rule, a_rule))

    merged = _merge_adjacent_regions(raw_diffs)
    slices: list[BlastSlice] = []
    for region, b_eff, a_eff, b_rule, a_rule in merged:
        witness = universe.materialize_witness(region)
        # Self-verify witness concretely against the real evaluator!
        b_trace = evaluate_policy(before, witness)
        a_trace = evaluate_policy(after, witness)
        assert b_trace.effect == b_eff and a_trace.effect == a_eff, (
            f"Witness verification mismatch on {witness}: "
            f"symbolic=({b_eff}->{a_eff}), concrete=({b_trace.effect}->{a_trace.effect})"
        )

        slices.append(
            BlastSlice(
                severity=_classify_severity(b_eff, a_eff),
                before_effect=b_eff,
                after_effect=a_eff,
                before_rule=b_rule,
                after_rule=a_rule,
                constraints=tuple(universe.format_region(region)),
                witness=witness,
            )
        )

    # Sort slices: CRITICAL first, then BREAKING, then CHANGED
    sev_order = {"CRITICAL": 0, "BREAKING": 1, "CHANGED": 2}
    slices.sort(key=lambda s: (sev_order.get(s.severity, 9), s.before_effect, s.after_effect, s.constraints))

    escalations = sum(1 for s in slices if s.severity == "CRITICAL")
    lockouts = sum(1 for s in slices if s.severity == "BREAKING")
    variant_shifts = sum(1 for s in slices if s.severity == "CHANGED")

    return DiffReport(
        before_name=before.name,
        after_name=after.name,
        equivalent=len(slices) == 0,
        slices=tuple(slices),
        escalations=escalations,
        lockouts=lockouts,
        variant_shifts=variant_shifts,
        regions_explored=regions_explored,
    )


def find_shadowed_rules(policy: Policy, allow_missing: bool = False) -> ShadowReport:
    """Proves which rules in `policy` are reachable vs. dead/shadowed, identifying the exact
    shadowing higher-priority rules for every dead rule."""
    universe = build_domain_universe([policy], allow_missing=allow_missing)
    compiled = _compile_policy(policy, universe)

    reachable: list[str] = []
    shadowed: list[ShadowedRule] = []

    for rule in compiled:
        # Restrict full universe strictly to the symbolic region where `rule` itself matches!
        rule_region = list(universe.full_region)
        empty = False
        for attr_idx, cond_mask in rule.checks:
            rule_region[attr_idx] &= cond_mask
            if rule_region[attr_idx] == 0:
                empty = True
                break

        if empty:
            shadowed.append(
                ShadowedRule(
                    rule_id=rule.id,
                    effect=rule.effect,
                    reason="unsatisfiable",
                    shadowed_by=(),
                    witness=None,
                )
            )
            continue

        # Explore `policy` across `rule_region`: does `rule` EVER win?
        wins_somewhere = False
        culprits: list[str] = []
        sample_witness: dict[str, Any] | None = None

        stack: list[tuple[int, ...]] = [tuple(rule_region)]
        while stack:
            reg = stack.pop()
            dec, _eff, winner_id, pivot = _resolve_policy_on_region(policy, compiled, reg)
            if not dec and pivot is not None:
                r_true, r_false = _split_region(reg, pivot[0], pivot[1])
                stack.append(r_false)
                stack.append(r_true)
                continue

            if winner_id == rule.id:
                wins_somewhere = True
                break
            if winner_id is not None and winner_id not in culprits:
                culprits.append(winner_id)
            if sample_witness is None:
                sample_witness = universe.materialize_witness(reg)

        if wins_somewhere:
            reachable.append(rule.id)
        else:
            shadowed.append(
                ShadowedRule(
                    rule_id=rule.id,
                    effect=rule.effect,
                    reason="shadowed",
                    shadowed_by=tuple(culprits),
                    witness=sample_witness,
                )
            )

    return ShadowReport(
        policy_name=policy.name,
        total_rules=len(policy.rules),
        reachable_rules=tuple(reachable),
        shadowed_rules=tuple(shadowed),
    )


def verify_invariants(
    policy: Policy,
    invariants: tuple[Invariant, ...],
    allow_missing: bool = False,
) -> InvariantReport:
    """Mathematically verifies every invariant across the entire symbolic input space.

    Returns either `passed=True` (proven for all possible requests) or the exact minimal
    concrete counterexample request and offending rule ID.
    """
    universe = build_domain_universe([policy], invariants=invariants, allow_missing=allow_missing)
    compiled = _compile_policy(policy, universe)
    results: list[InvariantCheckResult] = []

    for inv in invariants:
        # Build symbolic region satisfying `inv.when`
        inv_region = list(universe.full_region)
        unsat = False
        for c in inv.when:
            attr_idx, cond_mask = universe.mask_for_condition(c)
            inv_region[attr_idx] &= cond_mask
            if inv_region[attr_idx] == 0:
                unsat = True
                break

        if unsat:
            results.append(
                InvariantCheckResult(
                    invariant_id=inv.id,
                    description=inv.description,
                    severity=inv.severity,
                    passed=True,
                )
            )
            continue

        violated: InvariantCheckResult | None = None
        stack: list[tuple[int, ...]] = [tuple(inv_region)]
        while stack:
            reg = stack.pop()
            dec, eff, winner_id, pivot = _resolve_policy_on_region(policy, compiled, reg)
            if not dec and pivot is not None:
                r_true, r_false = _split_region(reg, pivot[0], pivot[1])
                stack.append(r_false)
                stack.append(r_true)
                continue

            if not inv.is_satisfied_by(eff):
                witness = universe.materialize_witness(reg)
                concrete = evaluate_policy(policy, witness)
                assert concrete.effect == eff
                violated = InvariantCheckResult(
                    invariant_id=inv.id,
                    description=inv.description,
                    severity=inv.severity,
                    passed=False,
                    violating_effect=eff,
                    offending_rule=winner_id,
                    counterexample=witness,
                    violating_constraints=tuple(universe.format_region(reg)),
                )
                break

        if violated is not None:
            results.append(violated)
        else:
            results.append(
                InvariantCheckResult(
                    invariant_id=inv.id,
                    description=inv.description,
                    severity=inv.severity,
                    passed=True,
                )
            )

    return InvariantReport(
        policy_name=policy.name,
        all_passed=all(r.passed for r in results),
        results=tuple(results),
    )
