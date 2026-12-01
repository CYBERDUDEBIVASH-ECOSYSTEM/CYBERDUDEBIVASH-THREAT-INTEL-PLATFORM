"""Regression: a non-KEV ``kev_status`` string must never be counted as KEV.

The scoped NVD metadata projection (tlp_policy._nvd_metadata_projection) carries
``kev_status == "unverified"``.  generate_dashboard_feeds used to treat ANY truthy
``kev_status`` as KEV, so every policy-valid NVD projection was reported to
customers as KEV-present/confirmed (false CISA claim).  Only an affirmative
value (True, or the string "confirmed") is a KEV signal.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import generate_dashboard_feeds as g  # noqa: E402


def item(**kw):
    base = {"id": "intel--0123456789abcdef", "title": "t", "severity": None,
            "risk_score": None, "ioc_count": 0, "published_at": "2026-11-26T10:30:00+00:00",
            "cve_ids": ["CVE-2026-00001"], "source": "NIST NVD"}
    base.update(kw)
    return base


class KevStatusSemantics(unittest.TestCase):
    def count(self, **kw):
        return g.compute_stats([item(**kw)])["kev_confirmed"]

    def test_unverified_is_not_kev(self):
        for value in ("unverified", "Unverified", "", "not_listed", "unknown", "false", None, False):
            self.assertEqual(self.count(kev_status=value), 0, repr(value))

    def test_affirmative_values_are_kev(self):
        for value in (True, "confirmed", "CONFIRMED", " Confirmed "):
            self.assertEqual(self.count(kev_status=value), 1, repr(value))

    def test_existing_signals_unchanged(self):
        self.assertEqual(self.count(kev_present=True), 1)
        self.assertEqual(self.count(kev="YES"), 1)
        self.assertEqual(self.count(), 0)

    def test_apex_card_flag_matches_stats(self):
        items = [item(kev_status="unverified"), item(id="intel--aaaaaaaaaaaaaaaa", kev_status="confirmed")]
        stats = g.compute_stats(items)
        apex = g.build_apex(items, stats)
        cards = [c for v in apex.values() if isinstance(v, list) for c in v
                 if isinstance(c, dict) and "kev_present" in c]
        self.assertTrue(cards, "apex exposed no cards with kev_present")
        self.assertEqual(sorted(c["kev_present"] for c in cards), [False, True])
        self.assertEqual(stats["kev_confirmed"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
