# How PolicyDiff's Symbolic Engine Works

Random fuzzing can easily miss a policy bug hiding behind a narrow combination of attributes (e.g., `role=intern AND env=prod AND method=DELETE AND path=/billing/2026/invoices AND risk_score=79`). PolicyDiff avoids random guessing entirely by using **exact atomic domain partitioning** combined with **recursive bitmask region splitting**.

## 1. Atomic Domain Partitioning (`policydiff/domains.py`)

For every attribute referenced across `before`, `after`, and any declared `invariants`, PolicyDiff partitions its infinite universe of values into a small finite set of **mutually exclusive, collectively exhaustive atomic cells**:

| Attribute Type | Partitioning Strategy |
|---|---|
| **Boolean** | Exact 2-cell partition `{true, false}` |
| **Numeric** (`<, <=, >, >=, ==, !=`) | Collects all sorted thresholds $c_1 < \dots < c_k$ and constructs disjoint intervals $(-\infty, c_1), \{c_1\}, (c_1, c_2), \dots, \{c_k\}, (c_k, +\infty)$ |
| **Discrete / Enum** (`==, !=, in, not_in`) | Every literal value mentioned in rules/schema plus an explicit `<other>` sentinel representing all unnamed strings (for open domains) |
| **Glob / Path** (`glob`, `not_glob`, `==`) | Generates concrete boundary probes for literals, single-segment `*`, multi-segment `**` (0, 1, and 2 segments), and cross-prefix intersections, then deduplicates probes with identical truth vectors across all path predicates |

Every concrete value inside an atomic cell satisfies the exact same subset of conditions as the cell's concrete witness.

## 2. Recursive Bitmask Region Splitting (`policydiff/solver.py`)

Rather than taking a naive Cartesian product of all cells across all attributes, PolicyDiff represents a symbolic region as a tuple of integer bitmasks (one bitmask per attribute) and splits **lazily on demand**:

1. Evaluate `before` and `after` rules symbolically on the current `Region`:
   - A rule is **FALSE** if any condition has `region[attr] & cond_mask == 0`.
   - A rule is **TRUE** if every condition has `region[attr] & cond_mask == region[attr]`.
   - Otherwise it is **UNDECIDED**, returning its first undecided condition as the split pivot.
2. In `deny_overrides` mode, if **any** `DENY` rule is `TRUE` across a region, the entire region resolves immediately to `DENY` without splitting on remaining `ALLOW` rules.
3. Once both policies resolve on a region, if `before_effect != after_effect`, PolicyDiff records the region as a `BlastSlice`, materializes a concrete witness request, and **self-verifies** that witness against the concrete `evaluate_policy()` function.

## 3. Exact Shadowing Proofs & Invariants

- **Shadowed Rules (`find_shadowed_rules`)**: Restricts the universe strictly to the symbolic region where rule $R_i$ matches. If that region is empty, $R_i$ is proven **unsatisfiable** (self-contradictory). Otherwise, if higher-priority rules win every leaf inside $R_i$'s region, $R_i$ is proven **100% shadowed**, and the exact set of shadowing culprits is reported.
- **Safety Invariants (`verify_invariants`)**: Restricts the universe to `invariant.when` and verifies that zero leaves violate `must_be` / `must_not_be`. If any leaf violates it, PolicyDiff outputs the exact minimal concrete counterexample request and offending rule ID.
