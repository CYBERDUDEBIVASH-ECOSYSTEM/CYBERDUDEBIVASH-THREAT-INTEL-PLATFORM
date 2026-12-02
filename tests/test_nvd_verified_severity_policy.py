"""A verified CVSS score may publish its qualitative band as `severity` (platform rule).

Context: the scoped NVD projection forced `severity: None`. Downstream, `severity or "INFO"`
(gateway computeStats, generate_dashboard_feeds) then reported every CVSS-verified record as INFO
and /api/health critical_count == 0 -- a false "no critical threats" signal. The platform's own
single authority (severity_epss_truth.truthful_severity) already publishes the CVSS v3 band for a
score that equals its own vector's base score; this lets the projection carry exactly that value.
Nothing else is relaxed: risk_score/epss_score stay null, unscored rows stay unrated, and a
severity that is not the verified band is still denied.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import generate_dashboard_feeds as feeds  # noqa: E402
import severity_epss_truth as truth  # noqa: E402
import tlp_policy as policy  # noqa: E402
from test_nvd_scoped_publication_policy import APPROVED, projection  # noqa: E402

VECTORS = (  # (vector) -- score and band come from the platform's own implementation
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",   # 9.8 CRITICAL
    "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",   # 8.8 HIGH
    "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N",   # MEDIUM
    "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",   # LOW
)


def row_for(vector, **extra):
    score = truth.cvss3_base_score(vector)
    band = truth.cvss_rating(score)
    return dict(projection(), cvss_score=score, cvss_vector=vector, cvss_severity=band, **extra), score, band


class VerifiedSeverityPolicy(unittest.TestCase):
    def allowed(self, row):
        return policy.publication_decision(row, APPROVED)["allowed"]

    def test_none_still_allowed_for_backward_compatibility(self):
        for vector in VECTORS:
            row, _, _ = row_for(vector, severity=None)
            self.assertTrue(self.allowed(row), vector)

    def test_verified_band_is_allowed_and_matches_platform_truth(self):
        for vector in VECTORS:
            row, score, band = row_for(vector, severity=None)
            row["severity"] = band
            self.assertTrue(self.allowed(row), vector)
            # parity: the platform's single severity authority agrees with the policy's accepted value
            self.assertEqual(truth.truthful_severity(dict(row, severity=None))[0], band)
            self.assertEqual(truth.truthful_severity(row), (band, "cvss_v3_base"))

    def test_any_other_severity_is_denied(self):
        row, _, band = row_for(VECTORS[0])
        for bogus in ("LOW", "MEDIUM", "HIGH", "INFO", "UNKNOWN", band.lower(), band + " ", "", 0, 9.8, ["CRITICAL"], True):
            self.assertFalse(self.allowed(dict(row, severity=bogus)), repr(bogus))
        row, _, band = row_for(VECTORS[2])
        self.assertFalse(self.allowed(dict(row, severity="CRITICAL")))  # never promote a lower band

    def test_unscored_rows_stay_unrated(self):
        unscored = dict(projection(), cvss_score=None, cvss_version=None, cvss_vector=None,
                        cvss_severity=None, metric_validation="METRIC_REVIEW_REQUIRED")
        self.assertTrue(self.allowed(dict(unscored, severity=None)))
        for bogus in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            self.assertFalse(self.allowed(dict(unscored, severity=bogus)), bogus)

    def test_zero_score_publishes_no_severity(self):
        row = dict(projection(), cvss_score=0.0, cvss_severity="NONE")
        self.assertIsNone(truth.cvss_rating(0.0))
        self.assertTrue(self.allowed(dict(row, severity=None)))
        self.assertFalse(self.allowed(dict(row, severity="NONE")))
        self.assertFalse(self.allowed(dict(row, severity="LOW")))

    def test_other_metrics_remain_null(self):
        row, _, band = row_for(VECTORS[0], severity=None)
        row["severity"] = band
        for field, value in (("risk_score", 9.8), ("epss_score", 0.5)):
            self.assertFalse(self.allowed(dict(row, **{field: value})), field)

    def test_customer_counts_become_truthful(self):
        crit, _, band = row_for(VECTORS[0], severity=None)
        high, _, hband = row_for(VECTORS[1], severity=None, id="intel--aaaaaaaaaaaaaaaa")
        crit["severity"], high["severity"] = band, hband
        unrated = dict(projection(), id="intel--bbbbbbbbbbbbbbbb")
        stats = feeds.compute_stats([crit, high, unrated])
        self.assertEqual(stats.get("critical"), 1)
        self.assertEqual(stats.get("high"), 1)
        self.assertEqual(feeds._get_effective_severity(crit), "CRITICAL")  # passes the v149 false-CRITICAL rule


if __name__ == "__main__":
    unittest.main(verbosity=2)
