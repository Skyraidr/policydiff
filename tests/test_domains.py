import unittest

from policydiff.domains import build_domain_universe
from policydiff.model import Condition, Policy, Rule, glob_match


class TestDomains(unittest.TestCase):
    def test_glob_single_and_multi_segment(self) -> None:
        self.assertTrue(glob_match("/billing/invoices", "/billing/*"))
        self.assertFalse(glob_match("/billing/2026/invoices", "/billing/*"))
        self.assertTrue(glob_match("/billing/2026/invoices", "/billing/**"))
        self.assertTrue(glob_match("/billing/invoices", "/billing/**"))
        self.assertFalse(glob_match("/admin/invoices", "/billing/**"))

    def test_numeric_domain_partitions_exact_boundaries(self) -> None:
        pol = Policy(
            name="num",
            mode="first_match",
            default_effect="low",
            rules=(
                Rule("r1", "high", (Condition("score", "gte", 80),)),
                Rule("r2", "mid", (Condition("score", "gt", 50),)),
            ),
            schema={"score": {"type": "int"}},
        )
        u = build_domain_universe([pol])
        dom = u.domains[u.index_by_attr["score"]]
        witnesses = [c.witness for c in dom.cells]
        # Must cover < 50, = 50, (50, 80), = 80, > 80
        self.assertTrue(any(w < 50 for w in witnesses))
        self.assertIn(50, witnesses)
        self.assertTrue(any(50 < w < 80 for w in witnesses))
        self.assertIn(80, witnesses)
        self.assertTrue(any(w > 80 for w in witnesses))

    def test_glob_domain_distinguishes_nested_vs_flat_and_literal(self) -> None:
        pol = Policy(
            name="paths",
            mode="first_match",
            default_effect="DENY",
            rules=(
                Rule("r1", "DENY", (Condition("path", "eq", "/api/secret"),)),
                Rule("r2", "ALLOW", (Condition("path", "glob", "/api/*"),)),
                Rule("r3", "AUDIT", (Condition("path", "glob", "/api/**"),)),
            ),
        )
        u = build_domain_universe([pol])
        dom = u.domains[u.index_by_attr["path"]]
        # Must have distinct cells for /api/secret, /api/<single>, /api/<a>/<b>, and unmatched path
        self.assertGreaterEqual(len(dom.cells), 4)


if __name__ == "__main__":
    unittest.main()
