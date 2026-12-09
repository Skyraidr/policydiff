"""Atomic symbolic domain partitioners for booleans, numeric intervals, discrete sets, and path globs.

Given all policies and invariants under analysis, each referenced attribute is partitioned
into a finite list of mutually exclusive, collectively exhaustive `AtomicCell`s such that
every concrete request value inside a cell produces the exact same truth value on every
condition referencing that attribute.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from policydiff.glob_dfa import synthesize_glob_witnesses
from policydiff.model import Condition, Invariant, Policy, glob_match

# Unique sentinel representing a request dictionary where an optional attribute key is omitted.
MISSING = object()


@dataclass(frozen=True)
class AtomicCell:
    """One atomic equivalence class of values for an attribute."""

    witness: Any
    label: str
    is_other: bool = False
    is_missing: bool = False


@dataclass(frozen=True)
class AttributeDomain:
    """Finite exact partition of an attribute's input domain."""

    attr: str
    kind: str  # "bool" | "numeric" | "glob" | "discrete"
    cells: tuple[AtomicCell, ...]
    closed_enum: bool = False

    @property
    def full_mask(self) -> int:
        return (1 << len(self.cells)) - 1

    def mask_for_condition(self, cond: Condition) -> int:
        """Returns bitmask of all cells in this domain that satisfy `cond`."""
        assert cond.attr == self.attr
        mask = 0
        for idx, cell in enumerate(self.cells):
            req = {} if cell.is_missing else {self.attr: cell.witness}
            if cond.matches(req):
                mask |= 1 << idx
        return mask

    def first_witness(self, mask: int) -> Any:
        """Returns a concrete representative value (or MISSING sentinel) from the non-empty cell bitmask."""
        # Prefer named/concrete cells over `<other>` and `<missing>` sentinels when available.
        other_fallback: Any = None
        missing_fallback: Any = None
        for idx, cell in enumerate(self.cells):
            if mask & (1 << idx):
                if not cell.is_other and not cell.is_missing:
                    return cell.witness
                if cell.is_other and other_fallback is None:
                    other_fallback = cell.witness
                if cell.is_missing and missing_fallback is None:
                    missing_fallback = cell.witness
        if other_fallback is not None:
            return other_fallback
        return missing_fallback

    def format_mask(self, mask: int) -> str | None:
        """Formats a subset of cells into a concise human-readable constraint, or None if unconstrained."""
        if mask == self.full_mask or mask == 0:
            return None

        selected = [self.cells[i] for i in range(len(self.cells)) if mask & (1 << i)]
        excluded = [self.cells[i] for i in range(len(self.cells)) if not (mask & (1 << i))]

        if len(selected) == 1 and selected[0].is_missing:
            return f"{self.attr} = <missing>"

        if self.kind == "bool" and not any(c.is_missing for c in self.cells):
            return f"{self.attr} = {selected[0].witness}"

        if self.kind == "numeric":
            # Separate optional `<missing>` cell if present
            num_cells = tuple(c for c in self.cells if not c.is_missing)
            has_missing_selected = any(c.is_missing for c in selected)
            num_mask = 0
            for i, c in enumerate(self.cells):
                if not c.is_missing and (mask & (1 << i)):
                    num_mask |= 1 << i
            if num_mask == 0:
                return f"{self.attr} = <missing>"
            num_full = (1 << len(num_cells)) - 1
            if num_mask == num_full:
                return f"{self.attr} is present" if not has_missing_selected else None
            base = _format_numeric_cells(self.attr, num_cells, num_mask)
            return f"({base} or {self.attr} = <missing>)" if has_missing_selected else base

        # If `<other>` is selected and only a few concrete values are excluded, express as `!=` / `not in`.
        has_other = any(c.is_other for c in selected)
        if has_other and excluded and not any(c.is_other for c in excluded):
            ex_vals = [c.label for c in excluded]
            if len(ex_vals) == 1:
                return f"{self.attr} != {ex_vals[0]}"
            return f"{self.attr} not in {{{', '.join(ex_vals)}}}"

        labels = [c.label for c in selected]
        if len(labels) == 1:
            return f"{self.attr} = {labels[0]}"
        if len(labels) <= 4:
            return f"{self.attr} in {{{', '.join(labels)}}}"
        return f"{self.attr} in {{{', '.join(labels[:3])}, +{len(labels) - 3} more}}"


@dataclass(frozen=True)
class DomainUniverse:
    """Collection of exact atomic domains for all attributes in a verification task."""

    domains: tuple[AttributeDomain, ...]
    index_by_attr: dict[str, int]

    @property
    def full_region(self) -> tuple[int, ...]:
        return tuple(d.full_mask for d in self.domains)

    def mask_for_condition(self, cond: Condition) -> tuple[int, int]:
        """Returns `(attr_index, cell_bitmask)` for a condition."""
        idx = self.index_by_attr[cond.attr]
        return idx, self.domains[idx].mask_for_condition(cond)

    def materialize_witness(self, region: tuple[int, ...]) -> dict[str, Any]:
        """Builds a concrete request dictionary belonging to `region` (omitting keys whose cell is MISSING)."""
        req: dict[str, Any] = {}
        for i, dom in enumerate(self.domains):
            val = dom.first_witness(region[i])
            if val is not MISSING:
                req[dom.attr] = val
        return req

    def format_region(self, region: tuple[int, ...]) -> list[str]:
        """Returns human-readable constraints describing `region` (omitting unconstrained attributes)."""
        parts: list[str] = []
        for i, dom in enumerate(self.domains):
            desc = dom.format_mask(region[i])
            if desc is not None:
                parts.append(desc)
        return parts or ["<all requests>"]


def build_domain_universe(
    policies: list[Policy],
    invariants: tuple[Invariant, ...] = (),
    allow_missing: bool = False,
) -> DomainUniverse:
    """Analyzes all rules, schemas, and invariants to build exact atomic domains per attribute."""
    conds_by_attr: dict[str, list[Condition]] = {}
    schema_by_attr: dict[str, dict[str, Any]] = {}

    for pol in policies:
        for attr, spec in pol.schema.items():
            schema_by_attr.setdefault(attr, {}).update(spec)
            conds_by_attr.setdefault(attr, [])
        for rule in pol.rules:
            for c in rule.conditions:
                conds_by_attr.setdefault(c.attr, []).append(c)

    for inv in invariants:
        for c in inv.when:
            conds_by_attr.setdefault(c.attr, []).append(c)

    domains: list[AttributeDomain] = []
    for attr in sorted(conds_by_attr.keys()):
        conds = conds_by_attr[attr]
        spec = schema_by_attr.get(attr, {})
        attr_optional = allow_missing or bool(spec.get("optional")) or (spec.get("required") is False)
        dom = _build_attr_domain(attr, conds, spec)
        if attr_optional:
            dom = AttributeDomain(
                attr=dom.attr,
                kind=dom.kind,
                cells=dom.cells + (AtomicCell(witness=MISSING, label="<missing>", is_missing=True),),
                closed_enum=dom.closed_enum,
            )
        domains.append(dom)

    index_by_attr = {d.attr: i for i, d in enumerate(domains)}
    return DomainUniverse(domains=tuple(domains), index_by_attr=index_by_attr)


def _build_attr_domain(attr: str, conds: list[Condition], spec: dict[str, Any]) -> AttributeDomain:
    declared_type = str(spec.get("type", "")).lower()

    # 1. Detect attribute kind from schema or observed condition ops/values
    has_glob = any(c.op in ("glob", "not_glob") for c in conds)
    has_numeric_op = any(c.op in ("lt", "lte", "gt", "gte") for c in conds)
    all_values = _collect_literal_values(conds)

    if declared_type == "bool" or (
        all_values and all(isinstance(v, bool) for v in all_values) and not has_glob and not has_numeric_op
    ):
        return AttributeDomain(
            attr=attr,
            kind="bool",
            cells=(AtomicCell(True, "true"), AtomicCell(False, "false")),
            closed_enum=True,
        )

    if declared_type in ("int", "integer", "float", "number") or has_numeric_op or (
        all_values and all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in all_values)
    ):
        return _build_numeric_domain(attr, all_values, declared_type in ("int", "integer"))

    if declared_type == "path" or has_glob:
        return _build_glob_domain(attr, conds, spec)

    return _build_discrete_domain(attr, all_values, spec)


def _collect_literal_values(conds: list[Condition]) -> list[Any]:
    vals: list[Any] = []
    for c in conds:
        if c.op in ("in", "not_in"):
            vals.extend(c.value)
        elif c.op not in ("glob", "not_glob"):
            vals.append(c.value)
    return vals


def _build_numeric_domain(attr: str, raw_vals: list[Any], is_int: bool) -> AttributeDomain:
    nums = sorted({v for v in raw_vals if isinstance(v, (int, float)) and not isinstance(v, bool)})
    if not nums:
        return AttributeDomain(
            attr=attr,
            kind="numeric",
            cells=(AtomicCell(0, "any number"),),
        )

    all_int = is_int or all(isinstance(v, int) for v in nums)
    cells: list[AtomicCell] = []

    # (-inf, nums[0])
    lo = nums[0]
    lo_witness = lo - 1 if all_int else round(lo - 1.0, 4)
    cells.append(AtomicCell(lo_witness, f"< {lo}"))

    for idx, val in enumerate(nums):
        cells.append(AtomicCell(val, f"= {val}"))
        if idx + 1 < len(nums):
            nxt = nums[idx + 1]
            if all_int and isinstance(val, int) and isinstance(nxt, int):
                if nxt - val > 1:
                    mid = (val + nxt) // 2
                    cells.append(AtomicCell(mid, f"({val}, {nxt})"))
                # When nxt == val + 1, no integer exists strictly between them;
                # only add a float midpoint if the domain is non-integer.
                elif not is_int:
                    cells.append(AtomicCell((val + nxt) / 2.0, f"({val}, {nxt})"))
            else:
                cells.append(AtomicCell((val + nxt) / 2.0, f"({val}, {nxt})"))

    # (nums[-1], +inf)
    hi = nums[-1]
    hi_witness = hi + 1 if all_int else round(hi + 1.0, 4)
    cells.append(AtomicCell(hi_witness, f"> {hi}"))

    return AttributeDomain(attr=attr, kind="numeric", cells=tuple(cells))


def _format_numeric_cells(attr: str, cells: tuple[AtomicCell, ...], mask: int) -> str:
    """Compresses contiguous numeric cell ranges into clean bounds like `risk_score >= 80`."""
    indices = [i for i in range(len(cells)) if mask & (1 << i)]
    if not indices:
        return f"{attr} = <empty>"

    # Group contiguous cell index runs
    runs: list[tuple[int, int]] = []
    start = prev = indices[0]
    for idx in indices[1:]:
        if idx == prev + 1:
            prev = idx
        else:
            runs.append((start, prev))
            start = prev = idx
    runs.append((start, prev))

    parts: list[str] = []
    n = len(cells)
    for a, b in runs:
        if a == 0 and b < n - 1:
            end_lbl = cells[b].label
            if end_lbl.startswith("= "):
                parts.append(f"{attr} <= {end_lbl[2:]}")
            elif end_lbl.startswith("("):
                hi_str = end_lbl.split(", ")[1].rstrip(")")
                parts.append(f"{attr} < {hi_str}")
            else:
                parts.append(f"{attr} {end_lbl}")
        elif b == n - 1 and a > 0:
            start_lbl = cells[a].label
            if start_lbl.startswith("= "):
                parts.append(f"{attr} >= {start_lbl[2:]}")
            elif start_lbl.startswith("("):
                lo_str = start_lbl.split(", ")[0].lstrip("(")
                parts.append(f"{attr} > {lo_str}")
            else:
                parts.append(f"{attr} {start_lbl}")
        elif a == b:
            lbl = cells[a].label
            parts.append(f"{attr} {lbl}" if lbl[0] in "<>=(" else f"{attr} = {lbl}")
        else:
            lo_lbl = cells[a].label
            hi_lbl = cells[b].label
            if lo_lbl.startswith("= "):
                left = f"{lo_lbl[2:]} <= {attr}"
            elif lo_lbl.startswith("("):
                left = f"{lo_lbl.split(', ')[0].lstrip('(')} < {attr}"
            else:
                left = f"{cells[a].witness} <= {attr}"

            if hi_lbl.startswith("= "):
                right = f"<= {hi_lbl[2:]}"
            elif hi_lbl.startswith("("):
                right = f"< {hi_lbl.split(', ')[1].rstrip(')')}"
            else:
                right = f"<= {cells[b].witness}"
            parts.append(f"{left} {right}")

    return " OR ".join(parts)


def _build_discrete_domain(attr: str, raw_vals: list[Any], spec: dict[str, Any]) -> AttributeDomain:
    enum_vals = spec.get("values") or spec.get("enum")
    seen: list[Any] = []
    if isinstance(enum_vals, list):
        for v in enum_vals:
            if v not in seen:
                seen.append(v)
    for v in raw_vals:
        if v not in seen:
            seen.append(v)

    cells = [AtomicCell(v, repr(v)) for v in seen]
    closed = bool(isinstance(enum_vals, list) and spec.get("closed", True))
    if not closed:
        sentinel = f"<other_{attr}>"
        cells.append(AtomicCell(sentinel, f"<other>", is_other=True))

    return AttributeDomain(attr=attr, kind="discrete", cells=tuple(cells), closed_enum=closed)


def _build_glob_domain(attr: str, conds: list[Condition], spec: dict[str, Any]) -> AttributeDomain:
    """Uses exact two-tier product-automaton (NFA/DFA) synthesis to guarantee concrete witnesses
    for EVERY reachable non-empty boolean combination of glob and equality conditions."""
    patterns: list[str] = []
    literals: list[str] = []

    if isinstance(spec.get("examples"), list):
        literals.extend(str(x) for x in spec["examples"])

    for c in conds:
        if c.op in ("glob", "not_glob"):
            patterns.append(str(c.value))
        elif c.op in ("eq", "neq"):
            literals.append(str(c.value))
        elif c.op in ("in", "not_in"):
            literals.extend(str(v) for v in c.value)

    candidates = synthesize_glob_witnesses(patterns, literals=literals)

    # Deduplicate candidates by their exact truth vector across all conditions on this attribute!
    by_signature: dict[tuple[bool, ...], AtomicCell] = {}
    for cand in candidates:
        sig = tuple(c.matches({attr: cand}) for c in conds)
        if sig not in by_signature:
            is_other = not any(
                glob_match(cand, p) for p in patterns if p not in ("*", "**", "/**")
            ) and cand not in literals
            label = "<other path>" if is_other else repr(cand)
            by_signature[sig] = AtomicCell(witness=cand, label=label, is_other=is_other)

    return AttributeDomain(attr=attr, kind="glob", cells=tuple(by_signature.values()))
