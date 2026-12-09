import json
import tempfile
import unittest
from pathlib import Path

from policydiff.adapters import (
    load_policy_file,
    parse_aws_iam_policy,
    parse_k8s_rbac_policy,
    parse_launchdarkly_policy,
)
from policydiff.model import Condition, Policy, Rule, evaluate_policy, glob_match
from policydiff.solver import diff_policies, find_shadowed_rules


class TestV2AutomataAndAdapters(unittest.TestCase):
    def test_exact_dfa_mid_segment_glob_intersection(self) -> None:
        """Proves exact DFA product finds the witness matching BOTH `/api/*/billing/**` and `/api/v*/**/secret`."""
        before = Policy(
            name="before",
            mode="deny_overrides",
            default_effect="DENY",
            rules=(
                Rule("allow_api_billing", "ALLOW", (Condition("path", "glob", "/api/*/billing/**"),)),
                Rule("deny_v_secrets", "DENY", (Condition("path", "glob", "/api/v*/**/secret"),)),
            ),
        )
        # Proposed PR accidentally drops the `deny_v_secrets` rule!
        after = Policy(
            name="after",
            mode="deny_overrides",
            default_effect="DENY",
            rules=(
                Rule("allow_api_billing", "ALLOW", (Condition("path", "glob", "/api/*/billing/**"),)),
            ),
        )

        diff = diff_policies(before, after)
        self.assertFalse(diff.equivalent)
        self.assertEqual(diff.escalations, 1)
        witness_path = diff.slices[0].witness["path"]
        self.assertTrue(glob_match(witness_path, "/api/*/billing/**"), witness_path)
        self.assertTrue(glob_match(witness_path, "/api/v*/**/secret"), witness_path)
        self.assertEqual(evaluate_policy(before, diff.slices[0].witness).effect, "DENY")
        self.assertEqual(evaluate_policy(after, diff.slices[0].witness).effect, "ALLOW")

    def test_exact_char_dfa_iam_action_intersection(self) -> None:
        """Proves character-level product NFA catches `s3:Get*` intersected with `s3:*Object`."""
        iam_before = parse_aws_iam_policy(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Sid": "AllowS3Get", "Effect": "Allow", "Action": "s3:Get*", "Resource": "arn:aws:s3:::prod/*"},
                    {"Sid": "DenyObjects", "Effect": "Deny", "Action": "s3:*Object", "Resource": "arn:aws:s3:::prod/*"},
                ],
            }
        )
        iam_after = parse_aws_iam_policy(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Sid": "AllowS3Get", "Effect": "Allow", "Action": "s3:Get*", "Resource": "arn:aws:s3:::prod/*"},
                ],
            }
        )

        diff = diff_policies(iam_before, iam_after)
        self.assertFalse(diff.equivalent)
        self.assertEqual(diff.escalations, 1)
        w = diff.slices[0].witness
        self.assertTrue(glob_match(w["action"], "s3:Get*"), w)
        self.assertTrue(glob_match(w["action"], "s3:*Object"), w)

    def test_missing_optional_attribute_counterexample(self) -> None:
        """Proves optional/missing attributes (`mfa` omitted from request) are explored & caught."""
        before = Policy(
            name="before",
            mode="first_match",
            default_effect="DENY",
            schema={"mfa": {"type": "bool", "optional": True}},
            rules=(
                Rule("require_mfa", "ALLOW", (Condition("mfa", "eq", True),)),
            ),
        )
        # Buggy PR changes `mfa == True` to `mfa != False` — wait: if mfa is MISSING, neq returns False,
        # whereas flipping default or using a DENY rule on `mfa == False` fails OPEN when `mfa` is omitted!
        after = Policy(
            name="after",
            mode="deny_overrides",
            default_effect="ALLOW",
            schema={"mfa": {"type": "bool", "optional": True}},
            rules=(
                Rule("deny_no_mfa", "DENY", (Condition("mfa", "eq", False),)),
            ),
        )
        diff = diff_policies(before, after)
        self.assertFalse(diff.equivalent)
        # Must catch that omitting `mfa` completely now gets ALLOWED!
        missing_slices = [s for s in diff.slices if "mfa" not in s.witness]
        self.assertEqual(len(missing_slices), 1, diff.slices)
        self.assertEqual(evaluate_policy(before, {}).effect, "DENY")
        self.assertEqual(evaluate_policy(after, {}).effect, "ALLOW")

    def test_adjacent_slice_merging_compresses_diff(self) -> None:
        before = Policy(
            name="before",
            mode="first_match",
            default_effect="DENY",
            rules=(
                Rule("r_admin", "ALLOW", (Condition("role", "eq", "admin"),)),
            ),
        )
        after = Policy(
            name="after",
            mode="first_match",
            default_effect="DENY",
            rules=(
                Rule("r_admin", "ALLOW", (Condition("role", "eq", "admin"),)),
                Rule("r_ops_support", "ALLOW", (Condition("role", "in", ("ops", "support")), Condition("env", "in", ("dev", "staging")))),
            ),
        )
        diff = diff_policies(before, after)
        # Even if solver splits along multiple attributes, identical transition `(DENY->ALLOW, None->r_ops_support)`
        # must compress cleanly into 1 single BlastSlice!
        self.assertEqual(len(diff.slices), 1, diff.slices)

    def test_k8s_rbac_yaml_and_launchdarkly_adapters(self) -> None:
        k8s_before_yaml = """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-reader
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list"]
"""
        k8s_after_yaml = """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-reader
rules:
  - apiGroups: [""]
    resources: ["pods", "secrets"]
    verbs: ["get", "list"]
"""
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "role_before.yaml"
            p2 = Path(tmp) / "role_after.yaml"
            p1.write_text(k8s_before_yaml, encoding="utf-8")
            p2.write_text(k8s_after_yaml, encoding="utf-8")

            pol1 = load_policy_file(p1)
            pol2 = load_policy_file(p2)
            diff = diff_policies(pol1, pol2)
            self.assertEqual(diff.escalations, 1)
            self.assertEqual(diff.slices[0].witness["resource"], "secrets")

        # LaunchDarkly flag adapter test
        ld_before = parse_launchdarkly_policy(
            {
                "key": "new-checkout",
                "on": True,
                "variations": ["v1", "v2"],
                "rules": [
                    {
                        "id": "beta_users",
                        "variation": 1,
                        "clauses": [{"attribute": "plan", "op": "in", "values": ["enterprise"]}],
                    }
                ],
                "fallthrough": {"variation": 0},
            }
        )
        ld_after = parse_launchdarkly_policy(
            {
                "key": "new-checkout",
                "on": True,
                "variations": ["v1", "v2"],
                "rules": [
                    {
                        "id": "beta_users",
                        "variation": 1,
                        "clauses": [{"attribute": "plan", "op": "in", "values": ["enterprise", "pro"]}],
                    }
                ],
                "fallthrough": {"variation": 0},
            }
        )
        ld_diff = diff_policies(ld_before, ld_after)
        self.assertFalse(ld_diff.equivalent)
        self.assertEqual(ld_diff.variant_shifts, 1)
        self.assertEqual(ld_diff.slices[0].witness["plan"], "pro")


if __name__ == "__main__":
    unittest.main()
