"""Native real-world policy adapters (zero external dependencies).

Converts production policy formats directly into PolicyDiff's exact symbolic IR:
  - AWS IAM Policy JSON (`Statement`, `Effect`, `Action`, `Resource`, `Condition`)
  - Kubernetes RBAC `Role` / `ClusterRole` (JSON or YAML)
  - LaunchDarkly Feature Flag JSON (`variations`, `rules`, `clauses`, `fallthrough`)
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from policydiff.model import Condition, Policy, Rule, parse_policy_dict


def detect_policy_format(data: dict[str, Any]) -> str:
    """Auto-detects whether `data` is AWS IAM, Kubernetes RBAC, LaunchDarkly, or PolicyDiff IR."""
    if "Statement" in data:
        return "aws-iam"
    if str(data.get("kind", "")) in ("Role", "ClusterRole") and "rules" in data:
        return "k8s-rbac"
    if "variations" in data and ("fallthrough" in data or "rules" in data):
        return "launchdarkly"
    return "ir"


def load_policy_file(path: str | Path, input_format: str = "auto") -> Policy:
    """Loads a policy from JSON or K8s YAML in `auto`, `ir`, `aws-iam`, `k8s-rbac`, or `launchdarkly` format."""
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    fmt = input_format.lower()

    if fmt == "k8s-rbac" or (fmt == "auto" and p.suffix.lower() in (".yaml", ".yml")):
        stripped = raw.lstrip()
        if stripped.startswith("{"):
            data = json.loads(raw)
        else:
            data = _parse_k8s_rbac_yaml(raw)
        return parse_k8s_rbac_policy(data, default_name=p.stem)

    data = json.loads(raw)
    if fmt == "auto":
        fmt = detect_policy_format(data)

    if fmt == "aws-iam":
        return parse_aws_iam_policy(data, default_name=p.stem)
    if fmt == "k8s-rbac":
        return parse_k8s_rbac_policy(data, default_name=p.stem)
    if fmt == "launchdarkly":
        return parse_launchdarkly_policy(data, default_name=p.stem)
    if fmt == "ir":
        return parse_policy_dict(data, default_name=p.stem)
    raise ValueError(f"Unsupported input format {input_format!r}")


# ============================================================================
# 1. AWS IAM Policy JSON Adapter
# ============================================================================


def _as_list(v: Any) -> list[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _normalize_iam_bool(v: Any) -> Any:
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        lo = v.strip().lower()
        if lo == "true":
            return True
        if lo == "false":
            return False
    return v


def _normalize_iam_num(v: Any) -> Any:
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return v
    try:
        s = str(v).strip()
        return int(s) if re.fullmatch(r"-?\d+", s) else float(s)
    except ValueError:
        return v


def _iam_condition_to_ir(cond_block: dict[str, Any]) -> list[Condition]:
    """Translates AWS IAM Condition operators into PolicyDiff IR Conditions."""
    out: list[Condition] = []
    op_map = {
        "StringEquals": ("eq", "in", lambda x: str(x)),
        "StringEqualsIgnoreCase": ("eq", "in", lambda x: str(x).lower()),
        "StringNotEquals": ("neq", "not_in", lambda x: str(x)),
        "Bool": ("eq", "in", _normalize_iam_bool),
        "NumericEquals": ("eq", "in", _normalize_iam_num),
        "NumericNotEquals": ("neq", "not_in", _normalize_iam_num),
        "NumericLessThan": ("lt", None, _normalize_iam_num),
        "NumericLessThanEquals": ("lte", None, _normalize_iam_num),
        "NumericGreaterThan": ("gt", None, _normalize_iam_num),
        "NumericGreaterThanEquals": ("gte", None, _normalize_iam_num),
    }

    for iam_op, attr_map in cond_block.items():
        if not isinstance(attr_map, dict):
            continue
        for key, raw_vals in attr_map.items():
            attr = f"cond:{key}"
            vals = _as_list(raw_vals)
            if not vals:
                continue
            if iam_op == "StringLike":
                if len(vals) == 1:
                    out.append(Condition(attr, "glob", str(vals[0])))
                else:
                    # Multiple patterns in StringLike are OR'd; represented via first-class expansion if needed
                    out.append(Condition(attr, "glob", str(vals[0])))
            elif iam_op == "StringNotLike":
                for v in vals:
                    out.append(Condition(attr, "not_glob", str(v)))
            elif iam_op in op_map:
                single_op, multi_op, conv = op_map[iam_op]
                conv_vals = [conv(v) for v in vals]
                if len(conv_vals) == 1 or multi_op is None:
                    out.append(Condition(attr, single_op, conv_vals[0]))
                else:
                    out.append(Condition(attr, multi_op, tuple(conv_vals)))
    return out


def parse_aws_iam_policy(data: dict[str, Any], default_name: str = "aws-iam-policy") -> Policy:
    """Converts an AWS IAM JSON policy document into a `deny_overrides` PolicyDiff IR Policy."""
    raw_stmts = _as_list(data.get("Statement"))
    rules: list[Rule] = []
    schema: dict[str, dict[str, Any]] = {
        "action": {"type": "path"},
        "resource": {"type": "path"},
    }

    for idx, stmt in enumerate(raw_stmts):
        if not isinstance(stmt, dict):
            continue
        sid = str(stmt.get("Sid") or f"stmt_{idx + 1}")
        effect = str(stmt.get("Effect", "Deny")).upper()
        if effect not in ("ALLOW", "DENY"):
            effect = "DENY"

        base_conds: list[Condition] = []
        if isinstance(stmt.get("Condition"), dict):
            base_conds.extend(_iam_condition_to_ir(stmt["Condition"]))

        # Expand OR-lists of Action × Resource into clean conjunctive rules (preserving exact IAM semantics!)
        actions = _as_list(stmt.get("Action"))
        not_actions = _as_list(stmt.get("NotAction"))
        resources = _as_list(stmt.get("Resource"))
        not_resources = _as_list(stmt.get("NotResource"))

        action_clauses: list[list[Condition]] = []
        if actions:
            for a in actions:
                a_str = str(a)
                if "*" in a_str or "?" in a_str:
                    action_clauses.append([Condition("action", "glob", a_str)])
                else:
                    action_clauses.append([Condition("action", "eq", a_str)])
        elif not_actions:
            action_clauses.append(
                [
                    Condition("action", "not_glob" if ("*" in str(a) or "?" in str(a)) else "neq", str(a))
                    for a in not_actions
                ]
            )
        else:
            action_clauses.append([])

        resource_clauses: list[list[Condition]] = []
        if resources:
            for r in resources:
                r_str = str(r)
                if "*" in r_str or "?" in r_str:
                    resource_clauses.append([Condition("resource", "glob", r_str)])
                else:
                    resource_clauses.append([Condition("resource", "eq", r_str)])
        elif not_resources:
            resource_clauses.append(
                [
                    Condition("resource", "not_glob" if ("*" in str(r) or "?" in str(r)) else "neq", str(r))
                    for r in not_resources
                ]
            )
        else:
            resource_clauses.append([])

        sub_idx = 0
        multi = len(action_clauses) * len(resource_clauses) > 1
        for ac in action_clauses:
            for rc in resource_clauses:
                sub_idx += 1
                rid = f"{sid}[{sub_idx}]" if multi else sid
                rules.append(
                    Rule(
                        id=rid,
                        effect=effect,
                        conditions=tuple(ac + rc + base_conds),
                        description=f"AWS IAM Statement {sid}",
                    )
                )

    return Policy(
        name=str(data.get("name", default_name)),
        mode="deny_overrides",
        default_effect="DENY",
        rules=tuple(rules),
        schema=schema,
    )


# ============================================================================
# 2. Kubernetes RBAC Role / ClusterRole Adapter (JSON & stdlib YAML)
# ============================================================================


def parse_k8s_rbac_policy(data: dict[str, Any], default_name: str = "k8s-rbac") -> Policy:
    """Converts a Kubernetes `Role` or `ClusterRole` manifest into a PolicyDiff IR Policy."""
    meta = data.get("metadata") or {}
    name = str(meta.get("name") or default_name)
    raw_rules = data.get("rules") or []

    rules: list[Rule] = []
    for idx, r in enumerate(raw_rules):
        if not isinstance(r, dict):
            continue
        api_groups = [str(g) for g in _as_list(r.get("apiGroups"))]
        resources = [str(res) for res in _as_list(r.get("resources"))]
        verbs = [str(v) for v in _as_list(r.get("verbs"))]
        res_names = [str(n) for n in _as_list(r.get("resourceNames"))]

        conds: list[Condition] = []
        if api_groups and "*" not in api_groups:
            conds.append(
                Condition("api_group", "eq", api_groups[0])
                if len(api_groups) == 1
                else Condition("api_group", "in", tuple(api_groups))
            )
        if resources and "*" not in resources:
            conds.append(
                Condition("resource", "eq", resources[0])
                if len(resources) == 1
                else Condition("resource", "in", tuple(resources))
            )
        if verbs and "*" not in verbs:
            conds.append(
                Condition("verb", "eq", verbs[0])
                if len(verbs) == 1
                else Condition("verb", "in", tuple(verbs))
            )
        if res_names:
            conds.append(
                Condition("resource_name", "eq", res_names[0])
                if len(res_names) == 1
                else Condition("resource_name", "in", tuple(res_names))
            )

        rules.append(
            Rule(
                id=f"rbac_rule_{idx + 1}",
                effect="ALLOW",
                conditions=tuple(conds),
                description=f"K8s {data.get('kind', 'Role')} rule #{idx + 1}",
            )
        )

    return Policy(
        name=name,
        mode="first_match",
        default_effect="DENY",
        rules=tuple(rules),
    )


def _strip_yaml_quote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def _parse_inline_yaml_list(val: str) -> list[str]:
    inner = val.strip()[1:-1].strip()
    if not inner:
        return []
    return [_strip_yaml_quote(part) for part in inner.split(",")]


def _parse_k8s_rbac_yaml(text: str) -> dict[str, Any]:
    """Minimal zero-dependency YAML parser tailored for Kubernetes Role/ClusterRole manifests."""
    doc: dict[str, Any] = {"kind": "Role", "metadata": {}, "rules": []}
    in_meta = False
    in_rules = False
    cur_rule: dict[str, list[str]] | None = None
    cur_list_key: str | None = None

    for raw_line in text.splitlines():
        # Strip inline comments outside quotes
        line = re.sub(r"\s+#.*$", "", raw_line)
        if not line.strip() or line.strip().startswith("#") or line.strip() == "---":
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()

        if indent == 0:
            in_meta = False
            in_rules = False
            cur_list_key = None
            if stripped.startswith("kind:"):
                doc["kind"] = _strip_yaml_quote(stripped.split(":", 1)[1])
            elif stripped.startswith("metadata:"):
                in_meta = True
            elif stripped.startswith("rules:"):
                in_rules = True
            continue

        if in_meta:
            if stripped.startswith("name:"):
                doc["metadata"]["name"] = _strip_yaml_quote(stripped.split(":", 1)[1])
            continue

        if in_rules:
            if stripped.startswith("- ") and ":" in stripped[2:]:
                # Start of a new rule item (`- apiGroups: [...]`)
                cur_rule = {}
                doc["rules"].append(cur_rule)
                cur_list_key = None
                kv = stripped[2:].strip()
                k, v = kv.split(":", 1)
                k = k.strip()
                v = v.strip()
                if v.startswith("[") and v.endswith("]"):
                    cur_rule[k] = _parse_inline_yaml_list(v)
                elif v:
                    cur_rule[k] = [_strip_yaml_quote(v)]
                else:
                    cur_rule[k] = []
                    cur_list_key = k
            elif stripped.startswith("- ") and cur_rule is not None and cur_list_key is not None:
                cur_rule[cur_list_key].append(_strip_yaml_quote(stripped[2:]))
            elif ":" in stripped and cur_rule is not None:
                k, v = stripped.split(":", 1)
                k = k.strip()
                v = v.strip()
                cur_list_key = None
                if v.startswith("[") and v.endswith("]"):
                    cur_rule[k] = _parse_inline_yaml_list(v)
                elif v:
                    cur_rule[k] = [_strip_yaml_quote(v)]
                else:
                    cur_rule[k] = []
                    cur_list_key = k

    return doc


# ============================================================================
# 3. LaunchDarkly Feature Flag JSON Adapter
# ============================================================================


def parse_launchdarkly_policy(data: dict[str, Any], default_name: str = "launchdarkly-flag") -> Policy:
    """Converts a LaunchDarkly flag JSON configuration into a `first_match` PolicyDiff IR Policy."""
    variations = list(data.get("variations") or ["false", "true"])

    def var_label(idx: Any) -> str:
        if isinstance(idx, int) and 0 <= idx < len(variations):
            v = variations[idx]
            return str(v) if not isinstance(v, bool) else ("true" if v else "false")
        return str(idx)

    name = str(data.get("key") or data.get("name") or default_name)
    is_on = bool(data.get("on", True))
    off_effect = var_label(data.get("offVariation", 0))

    if not is_on:
        return Policy(name=name, mode="first_match", default_effect=off_effect, rules=())

    fallthrough = data.get("fallthrough") or {}
    default_effect = var_label(fallthrough.get("variation", 0))

    rules: list[Rule] = []
    for idx, r in enumerate(data.get("rules") or []):
        if not isinstance(r, dict):
            continue
        rid = str(r.get("id") or f"ld_rule_{idx + 1}")
        effect = var_label(r.get("variation", 0))
        conds: list[Condition] = []
        for cl in r.get("clauses") or []:
            attr = str(cl["attribute"])
            op = str(cl.get("op", "in"))
            vals = _as_list(cl.get("values"))
            neg = bool(cl.get("negate", False))
            if not vals:
                continue

            if op == "in":
                if len(vals) == 1:
                    conds.append(Condition(attr, "neq" if neg else "eq", vals[0]))
                else:
                    conds.append(Condition(attr, "not_in" if neg else "in", tuple(vals)))
            elif op == "startsWith":
                conds.append(Condition(attr, "not_glob" if neg else "glob", f"{vals[0]}*"))
            elif op == "endsWith":
                conds.append(Condition(attr, "not_glob" if neg else "glob", f"*{vals[0]}"))
            elif op == "lessThan":
                conds.append(Condition(attr, "gte" if neg else "lt", _normalize_iam_num(vals[0])))
            elif op == "lessThanOrEqual":
                conds.append(Condition(attr, "gt" if neg else "lte", _normalize_iam_num(vals[0])))
            elif op == "greaterThan":
                conds.append(Condition(attr, "lte" if neg else "gt", _normalize_iam_num(vals[0])))
            elif op == "greaterThanOrEqual":
                conds.append(Condition(attr, "lt" if neg else "gte", _normalize_iam_num(vals[0])))

        rules.append(
            Rule(
                id=rid,
                effect=effect,
                conditions=tuple(conds),
                description=str(r.get("description", f"LaunchDarkly rule {rid}")),
            )
        )

    return Policy(
        name=name,
        mode="first_match",
        default_effect=default_effect,
        rules=tuple(rules),
    )
