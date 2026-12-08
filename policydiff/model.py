"""Core policy, rule, condition, invariant, and concrete evaluator definitions."""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SUPPORTED_OPS = frozenset({
    "eq",
    "neq",
    "in",
    "not_in",
    "glob",
    "not_glob",
    "lt",
    "lte",
    "gt",
    "gte",
})

SUPPORTED_MODES = frozenset({"first_match", "deny_overrides"})


@dataclass(frozen=True)
class Condition:
    """Single atomic predicate over a request attribute."""

    attr: str
    op: str
    value: Any

    def __post_init__(self) -> None:
        if self.op not in SUPPORTED_OPS:
            raise ValueError(f"Unsupported condition op {self.op!r}; expected one of {sorted(SUPPORTED_OPS)}")
        if self.op in ("in", "not_in") and not isinstance(self.value, (list, tuple, frozenset)):
            raise ValueError(f"Condition op {self.op!r} requires a list of values")

    def matches(self, request: dict[str, Any]) -> bool:
        """Evaluates this predicate concretely against a request dictionary."""
        if self.attr not in request:
            return False
        actual = request[self.attr]
        op = self.op
        val = self.value

        if op == "eq":
            return _strict_eq(actual, val)
        if op == "neq":
            return not _strict_eq(actual, val)
        if op == "in":
            return any(_strict_eq(actual, item) for item in val)
        if op == "not_in":
            return all(not _strict_eq(actual, item) for item in val)
        if op == "glob":
            return isinstance(actual, str) and glob_match(actual, str(val))
        if op == "not_glob":
            return isinstance(actual, str) and not glob_match(actual, str(val))
        if op in ("lt", "lte", "gt", "gte"):
            if not _is_number(actual) or not _is_number(val):
                return False
            if op == "lt":
                return actual < val
            if op == "lte":
                return actual <= val
            if op == "gt":
                return actual > val
            return actual >= val
        return False

    def describe(self) -> str:
        op_sym = {
            "eq": "=",
            "neq": "!=",
            "in": "in",
            "not_in": "not in",
            "glob": "matches",
            "not_glob": "not matches",
            "lt": "<",
            "lte": "<=",
            "gt": ">",
            "gte": ">=",
        }[self.op]
        return f"{self.attr} {op_sym} {self.value!r}"


@dataclass(frozen=True)
class Rule:
    """One policy rule with an ordered conjunction of Conditions and an outcome effect."""

    id: str
    effect: str
    conditions: tuple[Condition, ...] = ()
    description: str = ""

    def matches(self, request: dict[str, Any]) -> bool:
        return all(c.matches(request) for c in self.conditions)


@dataclass(frozen=True)
class Policy:
    """Ordered policy document supporting `first_match` (firewalls/flags) and `deny_overrides` (IAM/RBAC)."""

    name: str
    mode: str
    default_effect: str
    rules: tuple[Rule, ...]
    schema: dict[str, dict[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.mode not in SUPPORTED_MODES:
            raise ValueError(f"Unsupported policy mode {self.mode!r}; expected one of {sorted(SUPPORTED_MODES)}")


@dataclass(frozen=True)
class Invariant:
    """Declarative safety/business guardrail verified across the entire symbolic input space."""

    id: str
    description: str
    when: tuple[Condition, ...]
    must_be: str | None = None
    must_not_be: str | None = None
    severity: str = "CRITICAL"

    def __post_init__(self) -> None:
        if self.must_be is None and self.must_not_be is None:
            raise ValueError(f"Invariant {self.id!r} must specify either must_be or must_not_be")

    def is_satisfied_by(self, effect: str) -> bool:
        if self.must_be is not None and effect != self.must_be:
            return False
        if self.must_not_be is not None and effect == self.must_not_be:
            return False
        return True


@dataclass(frozen=True)
class EvalTrace:
    """Concrete evaluation outcome of a policy against a single request."""

    effect: str
    deciding_rule: str | None
    matched_rules: tuple[str, ...]


def evaluate_policy(policy: Policy, request: dict[str, Any]) -> EvalTrace:
    """Evaluates `policy` concretely against `request`."""
    matched: list[Rule] = [r for r in policy.rules if r.matches(request)]
    matched_ids = tuple(r.id for r in matched)

    if not matched:
        return EvalTrace(effect=policy.default_effect, deciding_rule=None, matched_rules=())

    if policy.mode == "first_match":
        winner = matched[0]
        return EvalTrace(effect=winner.effect, deciding_rule=winner.id, matched_rules=matched_ids)

    # deny_overrides (IAM / RBAC semantics): any explicit DENY wins, else first matching ALLOW/effect.
    for r in matched:
        if r.effect.upper() == "DENY":
            return EvalTrace(effect=r.effect, deciding_rule=r.id, matched_rules=matched_ids)
    winner = matched[0]
    return EvalTrace(effect=winner.effect, deciding_rule=winner.id, matched_rules=matched_ids)


def glob_match(path: str, pattern: str) -> bool:
    """Matches URL/resource paths supporting `*` (single segment) and `**` (multi-segment)."""
    if pattern == "*" or pattern == "**" or pattern == "/**":
        return True
    if "**" not in pattern:
        # Single `*` should not cross `/` unless pattern has no slashes at all.
        if "/" in pattern:
            p_segs = pattern.split("/")
            s_segs = path.split("/")
            if len(p_segs) != len(s_segs):
                return False
            return all(fnmatch.fnmatchcase(s, p) for s, p in zip(s_segs, p_segs))
        return fnmatch.fnmatchcase(path, pattern)

    # Multi-segment `**` glob matching using segment DP
    p_segs = pattern.split("/")
    s_segs = path.split("/")
    m, n = len(p_segs), len(s_segs)
    dp = [[False] * (n + 1) for _ in range(m + 1)]
    dp[0][0] = True
    for i in range(1, m + 1):
        if p_segs[i - 1] == "**":
            dp[i][0] = dp[i - 1][0]
            for j in range(1, n + 1):
                dp[i][j] = dp[i - 1][j] or dp[i][j - 1]
        else:
            for j in range(1, n + 1):
                if dp[i - 1][j - 1] and fnmatch.fnmatchcase(s_segs[j - 1], p_segs[i - 1]):
                    dp[i][j] = True
    return dp[m][n]


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _strict_eq(a: Any, b: Any) -> bool:
    # Avoid Python's quirk where True == 1 and False == 0.
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    return bool(a == b)


def parse_condition_list(raw_when: Any) -> tuple[Condition, ...]:
    """Parses conditions from either compact dict syntax or explicit list-of-dicts syntax.

    Compact shorthand supported in JSON:
      {"role": "intern", "method": ["POST", "DELETE"], "path": {"glob": "/billing/**"}, "risk": {"gte": 80}}
    Explicit list syntax also supported:
      [{"attr": "role", "op": "eq", "value": "intern"}, ...]
    """
    if raw_when is None:
        return ()

    conditions: list[Condition] = []
    if isinstance(raw_when, list):
        for item in raw_when:
            val = item["value"]
            if item["op"] in ("in", "not_in"):
                val = tuple(val)
            conditions.append(Condition(attr=str(item["attr"]), op=str(item["op"]), value=val))
        return tuple(conditions)

    if isinstance(raw_when, dict):
        for attr, spec in raw_when.items():
            if isinstance(spec, dict):
                for op, val in spec.items():
                    norm_val = tuple(val) if op in ("in", "not_in") else val
                    conditions.append(Condition(attr=str(attr), op=str(op), value=norm_val))
            elif isinstance(spec, list):
                conditions.append(Condition(attr=str(attr), op="in", value=tuple(spec)))
            else:
                conditions.append(Condition(attr=str(attr), op="eq", value=spec))
        return tuple(conditions)

    raise ValueError(f"Invalid condition specification: {raw_when!r}")


def parse_policy_dict(data: dict[str, Any], default_name: str = "policy") -> Policy:
    rules = tuple(
        Rule(
            id=str(r["id"]),
            effect=str(r["effect"]),
            conditions=parse_condition_list(r.get("when", r.get("conditions"))),
            description=str(r.get("description", "")),
        )
        for r in data.get("rules", [])
    )
    return Policy(
        name=str(data.get("name", default_name)),
        mode=str(data.get("mode", "first_match")),
        default_effect=str(data.get("default_effect", "DENY")),
        rules=rules,
        schema=dict(data.get("schema", {})),
    )


def load_policy(path: str | Path) -> Policy:
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    return parse_policy_dict(data, default_name=p.stem)


def parse_invariants_dict(data: dict[str, Any] | list[dict[str, Any]]) -> tuple[Invariant, ...]:
    items = data.get("invariants", []) if isinstance(data, dict) else data
    out: list[Invariant] = []
    for item in items:
        out.append(
            Invariant(
                id=str(item["id"]),
                description=str(item.get("description", item["id"])),
                when=parse_condition_list(item.get("when")),
                must_be=str(item["must_be"]) if item.get("must_be") is not None else None,
                must_not_be=str(item["must_not_be"]) if item.get("must_not_be") is not None else None,
                severity=str(item.get("severity", "CRITICAL")),
            )
        )
    return tuple(out)


def load_invariants(path: str | Path) -> tuple[Invariant, ...]:
    p = Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))
    return parse_invariants_dict(data)
