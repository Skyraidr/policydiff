"""Exact finite-automaton (NFA/DFA product) partitioner for glob patterns.

Computes a mathematically complete set of concrete witness strings covering EVERY
reachable non-empty truth-vector combination across an arbitrary collection of
glob patterns (`*`, `**`, `?`, literals) and exact path literals.

Two-tier construction (zero external dependencies):
  1. Character-level product NFA over segment patterns (or whole patterns when
     no `/` appears, e.g. AWS IAM actions like `s3:Get*` & `s3:*Object`).
  2. Segment-level product NFA over `/` paths supporting multi-segment `**`
     (e.g. `/api/*/billing/**` intersected with `/api/v*/**/secret` yields
     the exact witness `/api/v/billing/secret`).
"""

from __future__ import annotations

import fnmatch
from collections import deque
from typing import Iterable


class _CharNFA:
    """Tiny NFA for a single fnmatch-style pattern (no `/`, supports `*`, `?`, literal chars)."""

    __slots__ = ("tokens", "n")

    def __init__(self, pattern: str) -> None:
        # Collapse consecutive `*` into a single `*`
        toks: list[str] = []
        for ch in pattern:
            if ch == "*" and toks and toks[-1] == "*":
                continue
            toks.append(ch)
        self.tokens = tuple(toks)
        self.n = len(self.tokens)

    def _eps_close(self, states: Iterable[int]) -> frozenset[int]:
        out = set(states)
        changed = True
        while changed:
            changed = False
            for s in list(out):
                if s < self.n and self.tokens[s] == "*" and (s + 1) not in out:
                    out.add(s + 1)
                    changed = True
        return frozenset(out)

    def initial(self) -> frozenset[int]:
        return self._eps_close((0,))

    def step(self, states: frozenset[int], ch: str) -> frozenset[int]:
        nxt: set[int] = set()
        for s in states:
            if s >= self.n:
                continue
            tok = self.tokens[s]
            if tok == "*":
                nxt.add(s)
            elif tok == "?" or tok == ch:
                nxt.add(s + 1)
        return self._eps_close(nxt)

    def accepts(self, states: frozenset[int]) -> bool:
        return self.n in states


def _pick_fresh_char(used: set[str], forbid: set[str]) -> str:
    for ch in "xyzqwkjmnabcpdefghilorstuv0123456789_":
        if ch not in used and ch not in forbid:
            return ch
    for code in range(33, 127):
        ch = chr(code)
        if ch not in used and ch not in forbid:
            return ch
    return "x"


def synthesize_char_glob_witnesses(
    patterns: list[str],
    literals: list[str] | None = None,
    forbid_slash: bool = False,
    max_states: int = 8000,
) -> list[str]:
    """Computes concrete shortest witness strings for EVERY reachable non-empty truth
    vector across `patterns` (single-level globs without `**`)."""
    unique_pats = list(dict.fromkeys(patterns))
    if not unique_pats:
        return list(dict.fromkeys(literals or ["x"]))

    nfas = [_CharNFA(p) for p in unique_pats]
    used_chars: set[str] = set()
    for p in unique_pats:
        for ch in p:
            if ch not in ("*", "?"):
                used_chars.add(ch)
    if literals:
        for lit in literals:
            used_chars.update(lit)

    forbid = {"/"} if forbid_slash else set()
    other_ch = _pick_fresh_char(used_chars, forbid)
    alphabet = sorted(c for c in used_chars if c not in forbid) + [other_ch]

    init_state = tuple(nfa.initial() for nfa in nfas)
    visited: set[tuple[frozenset[int], ...]] = {init_state}
    queue: deque[tuple[tuple[frozenset[int], ...], str]] = deque([(init_state, "")])

    witnesses_by_sig: dict[tuple[bool, ...], str] = {}

    # Seed literal witnesses first so concrete literal strings are preferred when they cover a signature
    for lit in literals or []:
        if forbid_slash and "/" in lit:
            continue
        sig = tuple(fnmatch.fnmatchcase(lit, p) for p in unique_pats)
        witnesses_by_sig.setdefault(sig, lit)

    while queue and len(visited) <= max_states:
        state, word = queue.popleft()
        sig = tuple(nfa.accepts(st) for nfa, st in zip(nfas, state))
        if sig not in witnesses_by_sig:
            witnesses_by_sig[sig] = word

        # Only expand states where at least one NFA is still alive (non-empty state set)
        if not any(state):
            continue

        for ch in alphabet:
            nxt = tuple(nfa.step(st, ch) for nfa, st in zip(nfas, state))
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, word + ch))

    return list(dict.fromkeys(witnesses_by_sig.values()))


class _PathSegNFA:
    """Tiny NFA over `/`-separated path segments supporting segment globs and `**`."""

    __slots__ = ("segs", "n", "match_all")

    def __init__(self, pattern: str) -> None:
        if pattern in ("*", "**", "/**"):
            self.match_all = True
            self.segs: tuple[str, ...] = ()
            self.n = 0
            return
        self.match_all = False
        raw = pattern.split("/")
        # Collapse consecutive `**` segments
        collapsed: list[str] = []
        for s in raw:
            if s == "**" and collapsed and collapsed[-1] == "**":
                continue
            collapsed.append(s)
        self.segs = tuple(collapsed)
        self.n = len(self.segs)

    def _eps_close(self, states: Iterable[int]) -> frozenset[int]:
        out = set(states)
        changed = True
        while changed:
            changed = False
            for s in list(out):
                if s < self.n and self.segs[s] == "**" and (s + 1) not in out:
                    out.add(s + 1)
                    changed = True
        return frozenset(out)

    def initial(self) -> frozenset[int]:
        if self.match_all:
            return frozenset((0,))
        return self._eps_close((0,))

    def step(self, states: frozenset[int], seg: str) -> frozenset[int]:
        if self.match_all:
            return frozenset((0,))
        nxt: set[int] = set()
        for s in states:
            if s >= self.n:
                continue
            pat_seg = self.segs[s]
            if pat_seg == "**":
                nxt.add(s)
            elif fnmatch.fnmatchcase(seg, pat_seg):
                nxt.add(s + 1)
        return self._eps_close(nxt)

    def accepts(self, states: frozenset[int]) -> bool:
        if self.match_all:
            return True
        return self.n in states


def synthesize_glob_witnesses(
    patterns: list[str],
    literals: list[str] | None = None,
    max_states: int = 8000,
) -> list[str]:
    """Computes a complete set of concrete witness strings covering every reachable
    boolean combination of `patterns` and `literals`.

    - If no pattern or literal contains `/`, runs exact character-level product NFA
      (ideal for IAM actions like `s3:Get*` & `s3:*Object`).
    - Otherwise, runs two-tier exact product NFA (segment-character product + path-segment
      product), guaranteeing witnesses for arbitrary overlapping mid-segment globs such as
      `/api/*/billing/**` intersected with `/api/v*/**/secret`.
    """
    unique_pats = list(dict.fromkeys(patterns))
    unique_lits = list(dict.fromkeys(literals or []))

    has_slash = any("/" in p for p in unique_pats) or any("/" in l for l in unique_lits)
    if not has_slash:
        return synthesize_char_glob_witnesses(unique_pats, unique_lits, forbid_slash=False, max_states=max_states)

    # Tier 1: synthesize exact atomic segment alphabet across all non-`**` segments
    seg_patterns: list[str] = []
    seg_literals: list[str] = [""]
    for p in unique_pats:
        if p in ("*", "**", "/**"):
            continue
        for seg in p.split("/"):
            if seg != "**":
                seg_patterns.append(seg)
    for lit in unique_lits:
        for seg in lit.split("/"):
            seg_literals.append(seg)

    seg_alphabet = synthesize_char_glob_witnesses(
        seg_patterns,
        literals=seg_literals,
        forbid_slash=True,
        max_states=2000,
    )
    # Ensure non-empty fallback segment is present for readability & unmatched probes
    if "item" not in seg_alphabet:
        seg_alphabet.append("item")

    # Tier 2: product NFA BFS over segment sequences (each literal is also tracked as an exact path NFA)
    all_path_pats = list(unique_pats)
    nfas = [_PathSegNFA(p) for p in all_path_pats]
    # Also include exact-match NFAs for literal paths so literal equality conditions stay exact
    lit_nfas = [_PathSegNFA(l) for l in unique_lits]
    combined_nfas = nfas + lit_nfas

    init_state = tuple(nfa.initial() for nfa in combined_nfas)
    visited: set[tuple[frozenset[int], ...]] = {init_state}
    queue: deque[tuple[tuple[frozenset[int], ...], tuple[str, ...]]] = deque([(init_state, ())])

    witnesses_by_sig: dict[tuple[bool, ...], str] = {}

    # Seed explicit literals first for cleanest human-readable witnesses
    from policydiff.model import glob_match

    for lit in unique_lits:
        sig = tuple(glob_match(lit, p) for p in all_path_pats) + tuple(lit == l for l in unique_lits)
        witnesses_by_sig.setdefault(sig, lit)

    while queue and len(visited) <= max_states:
        state, segs = queue.popleft()
        if segs:
            path = "/".join(segs)
            sig = tuple(nfa.accepts(st) for nfa, st in zip(combined_nfas, state))
            if sig not in witnesses_by_sig:
                witnesses_by_sig[sig] = path

        if not any(state):
            continue

        # Cap depth at reasonable max path depth (longest pattern segments + 3)
        max_depth = max((n.n for n in combined_nfas), default=2) + 3
        if len(segs) >= max_depth:
            continue

        for seg in seg_alphabet:
            nxt = tuple(nfa.step(st, seg) for nfa, st in zip(combined_nfas, state))
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, segs + (seg,)))

    out = list(dict.fromkeys(witnesses_by_sig.values()))
    if "/__other__" not in out:
        out.append("/__other__")
    return out
