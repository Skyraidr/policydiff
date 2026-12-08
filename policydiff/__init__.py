"""PolicyDiff: Semantic blast-radius & counterexample analyzer for access and feature-flag policies."""

from policydiff.model import (
    Condition,
    EvalTrace,
    Invariant,
    Policy,
    Rule,
    evaluate_policy,
    load_invariants,
    load_policy,
)
from policydiff.solver import (
    BlastSlice,
    DiffReport,
    InvariantCheckResult,
    InvariantReport,
    ShadowedRule,
    ShadowReport,
    diff_policies,
    find_shadowed_rules,
    verify_invariants,
)

__all__ = [
    "BlastSlice",
    "Condition",
    "DiffReport",
    "EvalTrace",
    "Invariant",
    "InvariantCheckResult",
    "InvariantReport",
    "Policy",
    "Rule",
    "ShadowReport",
    "ShadowedRule",
    "diff_policies",
    "evaluate_policy",
    "find_shadowed_rules",
    "load_invariants",
    "load_policy",
    "verify_invariants",
]
