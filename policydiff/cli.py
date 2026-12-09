"""Command-line interface for PolicyDiff."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from policydiff.adapters import load_policy_file
from policydiff.model import evaluate_policy, load_invariants
from policydiff.reporters import format_html, format_json, format_markdown, format_text
from policydiff.solver import diff_policies, find_shadowed_rules, verify_invariants


def _emit(text: str, out_path: str | None) -> None:
    if out_path:
        Path(out_path).write_text(text, encoding="utf-8")
        print(f"Report written to {out_path}")
    else:
        print(text)


def _format_output(fmt: str, diff=None, shadows=None, invariants=None) -> str:
    if fmt == "text":
        return format_text(diff=diff, shadows=shadows, invariants=invariants)
    if fmt == "markdown":
        return format_markdown(diff=diff, shadows=shadows, invariants=invariants)
    if fmt == "json":
        return format_json(diff=diff, shadows=shadows, invariants=invariants)
    if fmt == "html":
        return format_html(diff=diff, shadows=shadows, invariants=invariants)
    raise ValueError(f"Unsupported format {fmt!r}")


def cmd_diff(args: argparse.Namespace) -> int:
    before = load_policy_file(args.before, input_format=args.input_format)
    after = load_policy_file(args.after, input_format=args.input_format)
    diff = diff_policies(before, after, allow_missing=args.allow_missing)
    shadows = find_shadowed_rules(after, allow_missing=args.allow_missing)
    inv_report = None
    if args.invariants:
        invs = load_invariants(args.invariants)
        inv_report = verify_invariants(after, invs, allow_missing=args.allow_missing)

    output = _format_output(args.format, diff=diff, shadows=shadows, invariants=inv_report)
    _emit(output, args.out)

    # CI gate exit codes
    if inv_report is not None and not inv_report.all_passed:
        return 2
    if args.fail_on == "critical" and diff.escalations > 0:
        return 2
    if args.fail_on == "breaking" and (diff.escalations > 0 or diff.lockouts > 0):
        return 2
    if args.fail_on == "any" and not diff.equivalent:
        return 2
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    policy = load_policy_file(args.policy, input_format=args.input_format)
    shadows = find_shadowed_rules(policy, allow_missing=args.allow_missing)
    inv_report = None
    if args.invariants:
        invs = load_invariants(args.invariants)
        inv_report = verify_invariants(policy, invs, allow_missing=args.allow_missing)

    output = _format_output(args.format, shadows=shadows, invariants=inv_report)
    _emit(output, args.out)

    if inv_report is not None and not inv_report.all_passed:
        return 2
    if args.fail_on_shadowed and shadows.shadowed_rules:
        return 2
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    policy = load_policy_file(args.policy, input_format=args.input_format)
    req = json.loads(args.req)
    trace = evaluate_policy(policy, req)
    print(
        json.dumps(
            {
                "policy": policy.name,
                "request": req,
                "effect": trace.effect,
                "deciding_rule": trace.deciding_rule,
                "matched_rules": list(trace.matched_rules),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    ex_dir = repo_root / "examples"

    print("######################################################################")
    print("# DEMO 1: Production RBAC Security PR (deny_overrides + invariants)  #")
    print("######################################################################\n")
    rbac_before = load_policy_file(ex_dir / "rbac_before.json")
    rbac_after = load_policy_file(ex_dir / "rbac_after.json")
    rbac_invs = load_invariants(ex_dir / "rbac_invariants.json")

    rbac_diff = diff_policies(rbac_before, rbac_after)
    rbac_shadows = find_shadowed_rules(rbac_after)
    rbac_inv_report = verify_invariants(rbac_after, rbac_invs)
    print(format_text(diff=rbac_diff, shadows=rbac_shadows, invariants=rbac_inv_report))

    if args.html:
        html = format_html(diff=rbac_diff, shadows=rbac_shadows, invariants=rbac_inv_report)
        Path(args.html).write_text(html, encoding="utf-8")
        print(f"\nInteractive HTML Blast-Radius Report written to {args.html}")

    print("\n######################################################################")
    print("# DEMO 2: Feature Flag Rollout PR (first_match + numeric thresholds) #")
    print("######################################################################\n")
    flags_before = load_policy_file(ex_dir / "flags_before.json")
    flags_after = load_policy_file(ex_dir / "flags_after.json")
    flags_diff = diff_policies(flags_before, flags_after)
    flags_shadows = find_shadowed_rules(flags_after)
    print(format_text(diff=flags_diff, shadows=flags_shadows))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="policydiff",
        description="Semantic blast-radius analyzer & counterexample finder for access, IAM, K8s RBAC, and feature-flag policies.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    input_fmts = ["auto", "ir", "aws-iam", "k8s-rbac", "launchdarkly"]

    p_diff = sub.add_parser("diff", help="Compute exact semantic diff between two policy versions")
    p_diff.add_argument("before", help="Path to baseline policy (IR JSON, AWS IAM JSON, K8s RBAC YAML/JSON, or LaunchDarkly JSON)")
    p_diff.add_argument("after", help="Path to proposed policy")
    p_diff.add_argument("--input-format", choices=input_fmts, default="auto", help="Policy input format (default: auto)")
    p_diff.add_argument("--allow-missing", action="store_true", help="Also explore requests with omitted/missing attributes")
    p_diff.add_argument("--invariants", help="Optional path to invariants JSON to verify on `after`")
    p_diff.add_argument("--format", choices=["text", "markdown", "json", "html"], default="text")
    p_diff.add_argument("--out", help="Write report to file instead of stdout")
    p_diff.add_argument(
        "--fail-on",
        choices=["none", "critical", "breaking", "any"],
        default="none",
        help="Exit non-zero for CI gating when severity threshold is triggered",
    )
    p_diff.set_defaults(func=cmd_diff)

    p_audit = sub.add_parser("audit", help="Detect dead/shadowed rules and verify invariants on one policy")
    p_audit.add_argument("policy", help="Path to policy file")
    p_audit.add_argument("--input-format", choices=input_fmts, default="auto")
    p_audit.add_argument("--allow-missing", action="store_true")
    p_audit.add_argument("--invariants", help="Optional path to invariants JSON")
    p_audit.add_argument("--format", choices=["text", "markdown", "json", "html"], default="text")
    p_audit.add_argument("--out", help="Write report to file instead of stdout")
    p_audit.add_argument("--fail-on-shadowed", action="store_true")
    p_audit.set_defaults(func=cmd_audit)

    p_eval = sub.add_parser("eval", help="Evaluate a single concrete JSON request against a policy")
    p_eval.add_argument("policy", help="Path to policy file")
    p_eval.add_argument("--input-format", choices=input_fmts, default="auto")
    p_eval.add_argument("--req", required=True, help="JSON object representing the request")
    p_eval.set_defaults(func=cmd_eval)

    p_demo = sub.add_parser("demo", help="Run built-in RBAC and Feature-Flag PR diff demos")
    p_demo.add_argument("--html", help="Optional output path for interactive HTML report")
    p_demo.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
