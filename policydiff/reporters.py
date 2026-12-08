"""Report formatters for PolicyDiff: Terminal text, GitHub PR Markdown, JSON, and interactive HTML5."""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any

from policydiff.solver import DiffReport, InvariantReport, ShadowReport


def format_text(
    diff: DiffReport | None = None,
    shadows: ShadowReport | None = None,
    invariants: InvariantReport | None = None,
) -> str:
    lines: list[str] = []

    if diff is not None:
        status = "EQUIVALENT (no behavioral change)" if diff.equivalent else "BEHAVIORAL DIFF DETECTED"
        lines.append(f"=== PolicyDiff: {diff.before_name} -> {diff.after_name} [{status}] ===")
        lines.append(
            f"  Summary: {len(diff.slices)} changed region(s) | "
            f"CRITICAL escalations={diff.escalations} | "
            f"BREAKING lockouts={diff.lockouts} | "
            f"variant shifts={diff.variant_shifts} | "
            f"symbolic regions explored={diff.regions_explored}"
        )
        for idx, s in enumerate(diff.slices, 1):
            lines.append(
                f"\n  [{idx}] {s.severity}: {s.before_effect} -> {s.after_effect} "
                f"(rule: {s.before_rule or '<default>'} -> {s.after_rule or '<default>'})"
            )
            lines.append(f"      When:    {' AND '.join(s.constraints)}")
            lines.append(f"      Witness: {json.dumps(s.witness, sort_keys=True)}")

    if shadows is not None:
        lines.append(f"\n=== Reachability & Shadowing Audit ({shadows.policy_name}) ===")
        lines.append(
            f"  Rules: {shadows.total_rules} total | "
            f"{len(shadows.reachable_rules)} reachable | "
            f"{len(shadows.shadowed_rules)} dead/shadowed"
        )
        for sh in shadows.shadowed_rules:
            if sh.reason == "unsatisfiable":
                lines.append(f"  - DEAD [{sh.rule_id}] ({sh.effect}): contradictory conditions (never matches)")
            else:
                culprits = ", ".join(sh.shadowed_by)
                lines.append(f"  - SHADOWED [{sh.rule_id}] ({sh.effect}): 100% covered by [{culprits}]")
                if sh.witness:
                    lines.append(f"      Example request: {json.dumps(sh.witness, sort_keys=True)}")

    if invariants is not None:
        badge = "ALL PROVEN" if invariants.all_passed else "VIOLATIONS FOUND"
        lines.append(f"\n=== Security Invariants ({invariants.policy_name}) [{badge}] ===")
        for r in invariants.results:
            if r.passed:
                lines.append(f"  [PASS] {r.invariant_id}: {r.description}")
            else:
                lines.append(
                    f"  [FAIL:{r.severity}] {r.invariant_id}: {r.description}\n"
                    f"      Got effect {r.violating_effect!r} via rule {r.offending_rule or '<default>'}\n"
                    f"      Counterexample: {json.dumps(r.counterexample, sort_keys=True)}"
                )

    return "\n".join(lines)


def format_markdown(
    diff: DiffReport | None = None,
    shadows: ShadowReport | None = None,
    invariants: InvariantReport | None = None,
) -> str:
    """Formats a GitHub PR review comment in Markdown."""
    lines: list[str] = ["## PolicyDiff Semantic Review"]

    if diff is not None:
        if diff.equivalent:
            lines.append(
                f"\n**Equivalent:** `{diff.before_name}` and `{diff.after_name}` produce identical decisions "
                f"across all inputs ({diff.regions_explored} symbolic regions verified)."
            )
        else:
            lines.append(
                f"\n**Blast Radius (`{diff.before_name}` → `{diff.after_name}`):** "
                f"**{diff.escalations}** critical escalation(s), **{diff.lockouts}** breaking lockout(s), "
                f"**{diff.variant_shifts}** variant shift(s).\n"
            )
            lines.append("| Severity | Change | Rules | Affected Request Slice | Counterexample Witness |")
            lines.append("|---|---|---|---|---|")
            for s in diff.slices:
                icon = {"CRITICAL": "🔴", "BREAKING": "🟠", "CHANGED": "🔵"}.get(s.severity, "⚪")
                when_str = " `AND` ".join(f"`{c}`" for c in s.constraints)
                rule_str = f"`{s.before_rule or 'default'}` → `{s.after_rule or 'default'}`"
                witness_str = f"`{json.dumps(s.witness, sort_keys=True)}`"
                lines.append(
                    f"| {icon} **{s.severity}** | `{s.before_effect}` → `{s.after_effect}` | {rule_str} | {when_str} | {witness_str} |"
                )

    if shadows is not None and shadows.shadowed_rules:
        lines.append(f"\n### Dead / Shadowed Rules (`{shadows.policy_name}`)\n")
        for sh in shadows.shadowed_rules:
            if sh.reason == "unsatisfiable":
                lines.append(f"- **`{sh.rule_id}`** (`{sh.effect}`): self-contradictory — can never match.")
            else:
                by_str = ", ".join(f"`{c}`" for c in sh.shadowed_by)
                lines.append(f"- **`{sh.rule_id}`** (`{sh.effect}`): 100% shadowed by {by_str}.")

    if invariants is not None:
        lines.append(f"\n### Safety Invariants (`{invariants.policy_name}`)\n")
        for r in invariants.results:
            if r.passed:
                lines.append(f"- ✅ **`{r.invariant_id}`** — {r.description} *(mathematically proven)*")
            else:
                lines.append(
                    f"- ❌ **`{r.invariant_id}` ({r.severity})** — {r.description}\n"
                    f"  - Violated with `{r.violating_effect}` by rule `{r.offending_rule or 'default'}`\n"
                    f"  - Counterexample: `{json.dumps(r.counterexample, sort_keys=True)}`"
                )

    return "\n".join(lines) + "\n"


def format_json(
    diff: DiffReport | None = None,
    shadows: ShadowReport | None = None,
    invariants: InvariantReport | None = None,
) -> str:
    payload: dict[str, Any] = {}
    if diff is not None:
        payload["diff"] = asdict(diff)
    if shadows is not None:
        payload["shadows"] = asdict(shadows)
    if invariants is not None:
        payload["invariants"] = asdict(invariants)
    return json.dumps(payload, indent=2, sort_keys=True)


def format_html(
    diff: DiffReport | None = None,
    shadows: ShadowReport | None = None,
    invariants: InvariantReport | None = None,
) -> str:
    """Exports a zero-dependency interactive HTML5 Blast-Radius & Counterexample Explorer."""
    raw_json = format_json(diff=diff, shadows=shadows, invariants=invariants).replace("</", "<\\/")
    title = f"PolicyDiff — {diff.before_name} → {diff.after_name}" if diff else "PolicyDiff Audit Report"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{title}</title>
<style>
  :root {{
    --bg: #090d16;
    --panel: #111827;
    --panel2: #0c1322;
    --border: #23304a;
    --text: #e6eefb;
    --muted: #8b9bb5;
    --crit: #ef4444;
    --brk: #f59e0b;
    --chg: #38bdf8;
    --ok: #22c55e;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 22px 26px 48px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    line-height: 1.45;
  }}
  header {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 18px; }}
  h1 {{ margin: 0; font-size: 22px; }}
  .sub {{ color: var(--muted); font-size: 13px; font-family: ui-monospace, monospace; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(155px, 1fr)); gap: 10px; margin-bottom: 18px; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }}
  .card .k {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
  .card .v {{ font-size: 22px; font-weight: 700; margin-top: 3px; font-family: ui-monospace, monospace; }}
  .panel {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 15px 17px; margin-bottom: 16px; }}
  .panel h2 {{ margin: 0 0 12px; font-size: 15px; display: flex; justify-content: space-between; align-items: center; }}
  .badge {{ display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; font-family: ui-monospace, monospace; }}
  .b-CRITICAL {{ background: rgba(239,68,68,.18); color: #f87171; border: 1px solid rgba(239,68,68,.45); }}
  .b-BREAKING {{ background: rgba(245,158,11,.18); color: #fbbf24; border: 1px solid rgba(245,158,11,.45); }}
  .b-CHANGED {{ background: rgba(56,189,248,.16); color: #38bdf8; border: 1px solid rgba(56,189,248,.4); }}
  .b-PASS {{ background: rgba(34,197,94,.16); color: #4ade80; border: 1px solid rgba(34,197,94,.4); }}
  .slice {{ background: var(--panel2); border: 1px solid var(--border); border-radius: 9px; padding: 12px 14px; margin-bottom: 10px; }}
  .slice-head {{ display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; margin-bottom: 8px; font-family: ui-monospace, monospace; font-size: 12.5px; }}
  .chips {{ display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 8px; }}
  .chip {{ background: #172136; border: 1px solid var(--border); border-radius: 6px; padding: 3px 8px; font-size: 12px; font-family: ui-monospace, monospace; color: #cbd5e1; }}
  pre {{ margin: 0; padding: 8px 10px; background: #070b12; border: 1px solid var(--border); border-radius: 6px; font-size: 11.5px; font-family: ui-monospace, monospace; overflow-x: auto; color: #93c5fd; }}
  .filters {{ display: flex; gap: 8px; }}
  button {{ background: #1e293b; color: var(--text); border: 1px solid var(--border); border-radius: 7px; padding: 5px 10px; font-size: 12px; cursor: pointer; }}
  button.active {{ border-color: #38bdf8; background: #0f172a; }}
</style>
</head>
<body>
<header>
  <div>
    <h1>{title}</h1>
    <div class="sub">Exact Symbolic Domain-Partitioning Blast-Radius &amp; Counterexample Report</div>
  </div>
</header>

<div class="grid" id="kpis"></div>

<div class="panel" id="diff-panel" style="display:none">
  <h2>
    <span>Behavioral Blast Radius</span>
    <span class="filters">
      <button class="active" data-sev="ALL">All</button>
      <button data-sev="CRITICAL">Critical</button>
      <button data-sev="BREAKING">Breaking</button>
      <button data-sev="CHANGED">Changed</button>
    </span>
  </h2>
  <div id="slices"></div>
</div>

<div class="panel" id="inv-panel" style="display:none">
  <h2>Declarative Security Invariants</h2>
  <div id="invariants"></div>
</div>

<div class="panel" id="shadow-panel" style="display:none">
  <h2>Dead &amp; Shadowed Rules</h2>
  <div id="shadows"></div>
</div>

<script>
const REPORT = {raw_json};
let sevFilter = "ALL";

function render() {{
  const kpis = [];
  if (REPORT.diff) {{
    kpis.push(["Escalations (DENY→ALLOW)", REPORT.diff.escalations, "#f87171"]);
    kpis.push(["Lockouts (ALLOW→DENY)", REPORT.diff.lockouts, "#fbbf24"]);
    kpis.push(["Variant Shifts", REPORT.diff.variant_shifts, "#38bdf8"]);
    kpis.push(["Symbolic Regions Checked", REPORT.diff.regions_explored, "#e6eefb"]);
  }}
  if (REPORT.shadows) {{
    kpis.push(["Shadowed / Dead Rules", REPORT.shadows.shadowed_rules.length, REPORT.shadows.shadowed_rules.length ? "#fbbf24" : "#4ade80"]);
  }}
  if (REPORT.invariants) {{
    const failed = REPORT.invariants.results.filter(r => !r.passed).length;
    kpis.push(["Invariants Failed", failed + " / " + REPORT.invariants.results.length, failed ? "#f87171" : "#4ade80"]);
  }}
  document.getElementById("kpis").innerHTML = kpis
    .map(([k, v, c]) => '<div class="card"><div class="k">' + k + '</div><div class="v" style="color:' + c + '">' + v + '</div></div>')
    .join("");

  if (REPORT.diff) {{
    document.getElementById("diff-panel").style.display = "block";
    const list = REPORT.diff.slices.filter(s => sevFilter === "ALL" || s.severity === sevFilter);
    document.getElementById("slices").innerHTML = list.length
      ? list.map(s =>
          '<div class="slice">' +
            '<div class="slice-head">' +
              '<div><span class="badge b-' + s.severity + '">' + s.severity + '</span> <strong>' + s.before_effect + ' &rarr; ' + s.after_effect + '</strong></div>' +
              '<div class="sub">rule: ' + (s.before_rule || "default") + ' &rarr; ' + (s.after_rule || "default") + '</div>' +
            '</div>' +
            '<div class="chips">' + s.constraints.map(c => '<span class="chip">' + c + '</span>').join("") + '</div>' +
            '<pre>Witness request: ' + JSON.stringify(s.witness) + '</pre>' +
          '</div>'
        ).join("")
      : '<div class="sub">No behavioral differences matching filter.</div>';
  }}

  if (REPORT.invariants) {{
    document.getElementById("inv-panel").style.display = "block";
    document.getElementById("invariants").innerHTML = REPORT.invariants.results.map(r =>
      '<div class="slice">' +
        '<div class="slice-head">' +
          '<div><span class="badge ' + (r.passed ? "b-PASS" : "b-CRITICAL") + '">' + (r.passed ? "PROVEN" : "VIOLATED") + '</span> <strong>' + r.invariant_id + '</strong> — ' + r.description + '</div>' +
          (r.passed ? '' : '<div class="sub">effect=' + r.violating_effect + ' via ' + (r.offending_rule || "default") + '</div>') +
        '</div>' +
        (r.counterexample ? '<pre>Counterexample: ' + JSON.stringify(r.counterexample) + '</pre>' : '') +
      '</div>'
    ).join("");
  }}

  if (REPORT.shadows) {{
    document.getElementById("shadow-panel").style.display = "block";
    document.getElementById("shadows").innerHTML = REPORT.shadows.shadowed_rules.length
      ? REPORT.shadows.shadowed_rules.map(sh =>
          '<div class="slice">' +
            '<div class="slice-head">' +
              '<div><span class="badge b-BREAKING">' + sh.reason.toUpperCase() + '</span> <strong>' + sh.rule_id + '</strong> (' + sh.effect + ')</div>' +
              '<div class="sub">' + (sh.shadowed_by.length ? 'shadowed by: ' + sh.shadowed_by.join(", ") : 'self-contradictory conditions') + '</div>' +
            '</div>' +
            (sh.witness ? '<pre>Example shadowed request: ' + JSON.stringify(sh.witness) + '</pre>' : '') +
          '</div>'
        ).join("")
      : '<div class="sub">All ' + REPORT.shadows.total_rules + ' rules are reachable!</div>';
  }}
}}

document.querySelectorAll(".filters button").forEach(btn => {{
  btn.onclick = () => {{
    document.querySelectorAll(".filters button").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    sevFilter = btn.dataset.sev;
    render();
  }};
}});
render();
</script>
</body>
</html>
"""
