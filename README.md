# PolicyDiff

**`git diff` shows which lines of a policy changed. PolicyDiff proves which *users and requests* actually changed behavior.**

When someone edits an RBAC/IAM access policy, API gateway rule list, or feature-flag targeting config, a single reordered rule or wildcard typo can silently grant `DELETE /billing/**` to interns or lock out admins in production. Standard linters only check JSON/YAML syntax — and random testing misses narrow edge cases.

**PolicyDiff** is a zero-dependency **Python 3.12** symbolic analyzer that compares two policy versions across the **entire infinite request space** in milliseconds:

- **Exact Semantic Blast Radius (`diff`)**: Partitions booleans, numeric ranges (`<`, `<=`, `>`, `>=`), discrete enums, optional/missing attributes (`--allow-missing` or `"optional": true`), and wildcard path/action globs (`*`, `**`, `?`) via **exact two-tier finite-automaton (NFA/DFA product) intersection**, then merges adjacent identical-transition regions to surface every behavioral change:
  - **CRITICAL** (`DENY → ALLOW` privilege escalations)
  - **BREAKING** (`ALLOW → DENY` lockouts)
  - **CHANGED** (feature-flag / routing variant shifts)
  - Every finding includes a **self-verified concrete witness request** plus the before/after deciding rules.
- **Native Real-World Policy Adapters (`--input-format auto`)**: Directly diff real **AWS IAM Policy JSON**, **Kubernetes RBAC `Role` / `ClusterRole` YAML/JSON**, **LaunchDarkly Feature Flag JSON**, or PolicyDiff IR — zero external dependencies.
- **Dead & Shadowed Rule Proof (`audit`)**: Mathematically proves which rules can *never* fire — either self-contradictory (`unsatisfiable`) or 100% covered by higher-priority rules (`shadowed`), listing the exact shadowing culprit rules.
- **Declarative Security Invariants (`--invariants`)**: Declare plain-English guardrails (e.g., *"Interns and guests may never DELETE `/billing/**` in prod"*). PolicyDiff either **mathematically proves** the invariant holds for all inputs, or hands you the **exact counterexample request** and offending rule ID.
- **CI-Ready PR Review & Interactive Explorer**: Exports clean **GitHub PR Markdown tables**, structured **JSON**, CI exit codes (`--fail-on critical|breaking|any`), and a self-contained **HTML5 Blast-Radius Explorer**.

---

## Quick Start

Requires Python 3.11+ (zero external dependencies).

```bash
# Run the full unit, DFA automata, native adapter, CLI & 5,000-request fuzz test suite
python3 -m unittest discover -s tests -v

# Run both built-in PR demos (Production RBAC + Feature-Flag Rollout)
python3 -m policydiff demo

# Diff two policies (IR JSON, AWS IAM JSON, K8s RBAC YAML, or LaunchDarkly JSON — auto-detected!)
python3 -m policydiff diff examples/rbac_before.json examples/rbac_after.json \
  --invariants examples/rbac_invariants.json --format markdown --fail-on critical

# Export an offline interactive HTML5 Blast-Radius Explorer
python3 -m policydiff diff examples/rbac_before.json examples/rbac_after.json \
  --invariants examples/rbac_invariants.json --format html --out blast_radius.html

# Audit a single policy (including optional/missing attribute counterexamples)
python3 -m policydiff audit examples/flags_after.json --fail-on-shadowed

# Trace a single concrete request through a policy
python3 -m policydiff eval examples/rbac_after.json \
  --req '{"role":"intern","env":"prod","method":"DELETE","path":"/billing/invoices","mfa":false}'
```

---

## Example Output (`policydiff demo`)

### 1. Production RBAC Security PR (`deny_overrides` + Invariants)

```text
=== PolicyDiff: prod_rbac_before -> prod_rbac_after [BEHAVIORAL DIFF DETECTED] ===
  Summary: 4 changed region(s) | CRITICAL escalations=3 | BREAKING lockouts=1 | symbolic regions explored=51

  [1] CRITICAL: DENY -> ALLOW (rule: <default> -> allow_support_and_intern_billing)
      When:    env = 'prod' AND method = 'GET' AND path in {'/billing/invoices', '/billing/item'} AND role = 'intern'
      Witness: {"env": "prod", "method": "GET", "mfa": true, "path": "/billing/invoices", "role": "intern"}

  [2] CRITICAL: DENY -> ALLOW (rule: <default> -> allow_support_and_intern_billing)
      When:    env = 'prod' AND method in {'POST', 'PUT', 'DELETE'} AND path in {'/billing/invoices', '/billing/item'} AND role = 'intern'
      Witness: {"env": "prod", "method": "POST", "mfa": true, "path": "/billing/invoices", "role": "intern"}

  [4] BREAKING: ALLOW -> DENY (rule: allow_admin_full -> <default>)
      When:    method = 'DELETE' AND mfa = True AND role = 'admin'
      Witness: {"env": "dev", "method": "DELETE", "mfa": true, "path": "/health", "role": "admin"}

=== Reachability & Shadowing Audit (prod_rbac_after) ===
  - SHADOWED [allow_support_billing_invoices_shadowed] (ALLOW): 100% covered by [allow_support_and_intern_billing]

=== Security Invariants (prod_rbac_after) [VIOLATIONS FOUND] ===
  [FAIL:CRITICAL] no_intern_prod_billing_delete: Interns and guests must NEVER DELETE anything under /billing/** in prod
      Got effect 'ALLOW' via rule allow_support_and_intern_billing
      Counterexample: {"env": "prod", "method": "DELETE", "mfa": true, "path": "/billing/invoices", "role": "intern"}
  [PASS] health_always_accessible: GET /health must remain ALLOW for all roles
  [PASS] guests_never_mutate: Guests may never POST, PUT, or DELETE any endpoint
```

### 2. Feature Flag Rollout PR (`first_match` + Numeric Intervals)

```text
=== PolicyDiff: ai_checkout_before -> ai_checkout_after [BEHAVIORAL DIFF DETECTED] ===
  Summary: 4 changed region(s) | variant shifts=4 | symbolic regions explored=13

  [2] CHANGED: control -> v3_ai (rule: <default> -> all_paid_low_risk_v3)
      When:    plan = 'pro' AND region = 'us' AND 50 <= risk_score < 80
      Witness: {"plan": "pro", "region": "us", "risk_score": 50}

  [4] CHANGED: v2_stable -> v3_ai (rule: enterprise_holdout -> all_paid_low_risk_v3)
      When:    plan = 'enterprise' AND region = 'eu' AND risk_score < 80
      Witness: {"plan": "enterprise", "region": "eu", "risk_score": 49}

=== Reachability & Shadowing Audit (ai_checkout_after) ===
  - SHADOWED [enterprise_holdout] (v2_stable): 100% covered by [block_high_risk, all_paid_low_risk_v3]
```

---

## Project Layout

```text
policydiff/
├── policydiff/
│   ├── model.py           # Policy, Rule, Condition, Invariant, glob matcher & concrete evaluator
│   ├── domains.py         # Exact atomic domain partitioners (bool, numeric intervals, discrete, globs)
│   ├── solver.py          # Recursive bitmask region-splitting diff, shadow & invariant solver
│   ├── reporters.py       # Terminal, GitHub PR Markdown, JSON & interactive HTML5 reporters
│   └── cli.py             # CLI: diff, audit, eval, demo
├── examples/
│   ├── rbac_before.json
│   ├── rbac_after.json
│   ├── rbac_invariants.json
│   ├── flags_before.json
│   └── flags_after.json
├── tests/
│   ├── test_domains.py    # Domain partitioning & glob soundness tests
│   ├── test_solver.py     # Diff, shadowing, invariants & 5,000-request differential fuzz test
│   └── test_cli.py        # End-to-end CLI, PR Markdown, HTML & CI exit-code tests
└── docs/
    └── symbolic-engine.md # Symbolic partitioning & bitmask region-splitting design notes
```

## License

MIT — see [LICENSE](LICENSE).
