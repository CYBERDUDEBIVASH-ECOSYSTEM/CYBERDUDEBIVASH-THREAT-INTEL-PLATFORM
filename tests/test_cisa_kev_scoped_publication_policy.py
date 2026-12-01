"""No-network tests for the scoped CISA KEV publication projection (cisa_kev_v1).

Mirrors tests/test_nvd_scoped_publication_policy.py. The policy check proves record SHAPE only;
catalogue attestation is covered in test_cisa_kev_projection_builder.py.
"""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import cisa_kev_projection as kev  # noqa: E402
import tlp_policy as policy  # noqa: E402

CISA_ENTRY = {"source": "cisa kev", "hosts": ["www.cisa.gov"], "projection": "cisa_kev_v1"}
NVD_ENTRY = {"source": "nist nvd", "hosts": ["nvd.nist.gov"], "projection": "nvd_metadata_v1"}
APPROVED = {"legacy_white_treated_as_clear": False, "first_party_public_sources": [CISA_ENTRY]}
BOTH = {"legacy_white_treated_as_clear": False, "first_party_public_sources": [NVD_ENTRY, CISA_ENTRY]}
CVE = "CVE-2026-00001"

CATALOGUE = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": "2026.11.30",
    "dateReleased": "2026-11-30T19:44:39.273Z", "count": 2,
    "vulnerabilities": [
        {"cveID": CVE, "vendorProject": "V", "product": "P", "vulnerabilityName": "UNAPPROVED NAME <b>x</b>",
         "dateAdded": "2026-11-25", "shortDescription": "UNAPPROVED PROSE", "requiredAction": "UNAPPROVED ACTION",
         "dueDate": "2026-11-28", "knownRansomwareCampaignUse": "Unknown", "notes": "n", "cwes": []},
        {"cveID": "CVE-2026-00002", "vendorProject": "V", "product": "P", "vulnerabilityName": "n2",
         "dateAdded": "2026-11-20", "shortDescription": "s2", "requiredAction": "a2",
         "dueDate": "2026-11-23", "knownRansomwareCampaignUse": "Known", "notes": "", "cwes": ["CWE-22"]},
    ],
}


def raw_catalogue(doc=CATALOGUE):
    import hashlib
    raw = json.dumps(doc).encode("utf-8")
    return raw, hashlib.sha256(raw).hexdigest()


def projection(cve=CVE):
    raw, pin = raw_catalogue()
    return kev.build_projection(kev.load_catalogue(raw, pin), cve, "2026-12-01T17:50:08.189340+00:00",
                                nvd_vuln_status="Analyzed")


class ScopedCisaKevPolicyTests(unittest.TestCase):
    def allowed(self, row, pol=APPROVED):
        return policy.publication_decision(row, pol)["allowed"]

    def test_exact_projection_is_policy_assigned(self):
        d = policy.publication_decision(projection(), APPROVED)
        self.assertTrue(d["allowed"])
        self.assertEqual((d["label"], d["assignment"]), ("TLP:CLEAR", "policy_first_party_public_source"))

    def test_default_and_nvd_only_policy_deny(self):
        self.assertFalse(self.allowed(projection(), {"first_party_public_sources": []}))
        self.assertFalse(self.allowed(projection(), {"first_party_public_sources": [NVD_ENTRY]}))

    def test_every_field_is_required_and_no_extra_field_allowed(self):
        row = projection()
        for key in row:
            self.assertFalse(self.allowed({k: v for k, v in row.items() if k != key}), "missing " + key)
        for extra in ({"source_record": {}}, {"references": []}, {"vulnerabilityName": "x"},
                      {"shortDescription": "x"}, {"requiredAction": "x"}, {"notes": "x"}, {"vuln_status": "Analyzed"},
                      {"cwes": []}, {"vendorProject": "V"}, {"tlp_assignment": "policy_first_party_public_source"}):
            self.assertFalse(self.allowed(dict(projection(), **extra)), repr(extra))

    def test_constants_and_claims_cannot_be_altered(self):
        base = projection()
        mutations = {
            "source": "NIST NVD", "source_name": "other", "feed_source": "rss", "kev_status": "unverified",
            "kev": "NO", "kev_present": 1, "kev_ransomware_use": "Maybe", "metric_validation": "CVSS31_ARITHMETIC_VERIFIED",
            "cvss_score": 9.8, "cvss_version": "3.1", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cvss_severity": "CRITICAL", "severity": "CRITICAL", "risk_score": 9.0, "epss_score": 0.9,
            "iocs": ["1.2.3.4"], "ioc_count": 1, "trust_score": 10.0, "evidence_count": 2, "corroboration_count": 1,
            "title": "arbitrary", "description": "UNAPPROVED PROSE", "content_hash": "f" * 64,
            "content_hash_scope": "canonical_nvd_record_sha256", "kev_entry_sha256": "0" * 64,
            "kev_catalogue_sha256": "xyz", "kev_catalogue_version": "v1", "threat_type": "IOC",
            "is_published": False, "id": "intel--0123456789abcdef", "cve_ids": [CVE, "CVE-2026-00002"],
            "kev_date": "2026-13-45", "kev_due": "2026-11-24",  # due before added
            "published_at": "2026-11-26T00:00:00+00:00", "retrieval_timestamp": "2026-11-30T00:00:00+00:00",
        }
        for key, value in mutations.items():
            self.assertFalse(self.allowed(dict(base, **{key: value})), key)
        for bogus in (True, 1.0, "1"):  # only the exact int 1 satisfies evidence_count
            self.assertFalse(self.allowed(dict(base, evidence_count=bogus)), repr(bogus))
        for bogus in (False, 0.0, "0"):  # only the exact int 0 satisfies corroboration_count / ioc_count
            self.assertFalse(self.allowed(dict(base, corroboration_count=bogus)), repr(bogus))
            self.assertFalse(self.allowed(dict(base, ioc_count=bogus)), repr(bogus))
        self.assertFalse(self.allowed(dict(base, retrieval_timestamp="2026-12-01T17:50:08")))  # naive tz

    def test_kev_flag_is_a_boolean_like_the_production_feed(self):
        row = projection()
        self.assertIs(row["kev"], True)  # consumers test item.kev === true
        for bogus in ("YES", "TRUE", "true", 1, "NO", False, None):
            self.assertFalse(self.allowed(dict(row, kev=bogus)), repr(bogus))
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        import generate_dashboard_feeds as feeds  # noqa: E402
        self.assertTrue(feeds._kev_flag(row))
        self.assertIn(str(row["kev"]).upper(), ("YES", "TRUE", "1"))  # threat_priority_key's KEV test

    def test_host_scheme_path_and_identity_spoofing(self):
        prefix = policy.CISA_KEV_CATALOGUE_URL
        for url in ("https://www.cisa.gov.evil.invalid/known-exploited-vulnerabilities-catalog?field_cve=" + CVE,
                    "http://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=" + CVE,
                    "https://user@www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=" + CVE,
                    "https://cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=" + CVE,
                    "https://www.cisa.gov/other-path?field_cve=" + CVE,
                    prefix + CVE + "&extra=1", prefix + "CVE-2026-00002", prefix + CVE + "#frag",
                    prefix.upper() + CVE):
            self.assertFalse(self.allowed(dict(projection(), source_url=url)), url)
        self.assertFalse(self.allowed(dict(projection(), cve_id="CVE-2026-00002", cve_ids=["CVE-2026-00002"],
                                           cves=["CVE-2026-00002"])))  # id/url no longer match the CVE

    def test_restricted_or_invalid_labels_are_never_relabelled(self):
        for label in ("TLP:GREEN", "TLP:AMBER", "TLP:RED", "TLP:AMBER+STRICT", "TLP:PURPLE", "TLP:WHITE"):
            self.assertFalse(self.allowed(dict(projection(), tlp=label)), label)
        self.assertFalse(self.allowed(dict(projection(), evidence_chain=[{"tlp": "TLP:RED"}])))
        self.assertFalse(self.allowed(dict(projection(), classification="TLP:CLEAR; TLP:RED")))

    def test_nvd_rules_unchanged_and_projections_cannot_cross(self):
        import test_nvd_scoped_publication_policy as nvd
        self.assertTrue(self.allowed(nvd.projection(), BOTH))
        self.assertTrue(self.allowed(projection(), BOTH))
        self.assertFalse(self.allowed(nvd.projection(), APPROVED))
        # an NVD-shaped record claiming the CISA source (or the reverse) is denied
        self.assertFalse(self.allowed(dict(nvd.projection(), source="CISA KEV", source_name="CISA KEV",
                                           feed_source="cisa_kev"), BOTH))
        self.assertFalse(self.allowed(dict(projection(), source="NIST NVD"), BOTH))

    def test_load_policy_never_downgrades_to_host_allowlist(self):
        cases = (
            [{"source": "cisa kev", "hosts": ["www.cisa.gov"]}],                                   # no projection
            [{"source": "cisa kev", "hosts": ["www.cisa.gov"], "projection": "nvd_metadata_v1"}],  # wrong binding
            [{"source": "nist nvd", "hosts": ["nvd.nist.gov"], "projection": "cisa_kev_v1"}],     # wrong binding
            [{"source": "cisa kev", "hosts": ["cisa.gov"], "projection": "cisa_kev_v1"}],          # wrong hosts
            [{"source": "cisa kev", "hosts": ["www.cisa.gov", "evil.example"], "projection": "cisa_kev_v1"}],
            [{"source": "cisa kev", "hosts": ["www.cisa.gov"], "projection": "unknown_v9"}],
            [CISA_ENTRY, {"source": "other", "hosts": []}],                                         # malformed sibling fails whole policy
        )
        for entries in cases:
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "policy.json"
                path.write_text(json.dumps({"first_party_public_sources": entries}), encoding="utf-8")
                self.assertEqual(policy.load_policy(path)["first_party_public_sources"], [], entries)
                self.assertFalse(self.allowed(projection(), policy.load_policy(path)))

    def test_config_roundtrip_both_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text(json.dumps(BOTH), encoding="utf-8")
            loaded = policy.load_policy(path)
            self.assertEqual(loaded, BOTH)
            self.assertTrue(self.allowed(projection(), loaded))

    def test_materialize_public_copy(self):
        row = projection()
        original = copy.deepcopy(row)
        out = policy.materialize_nvd_public_classification(row, APPROVED)
        self.assertEqual(row, original)
        self.assertEqual((out["tlp"], out["tlp_assignment"]), ("TLP:CLEAR", "policy_first_party_public_source"))
        self.assertTrue(self.allowed(out))  # an explicit CLEAR label on the public copy stays allowed
        with self.assertRaises(ValueError):
            policy.materialize_nvd_public_classification(dict(row, tlp="TLP:RED"), APPROVED)
        with self.assertRaises(ValueError):
            policy.materialize_nvd_public_classification(row, {"first_party_public_sources": []})

    def test_materialize_leaves_nvd_behaviour_unchanged(self):
        import test_nvd_scoped_publication_policy as nvd
        out = policy.materialize_nvd_public_classification(nvd.projection(), BOTH)
        self.assertEqual((out["tlp"], out["tlp_assignment"]), ("TLP:CLEAR", "policy_first_party_public_source"))

    def test_repo_policy_file_authorizes_exactly_the_two_scoped_projections(self):
        loaded = policy.load_policy()  # the real config/tlp_publication_policy.json
        self.assertEqual(loaded["first_party_public_sources"], [NVD_ENTRY, CISA_ENTRY])
        self.assertIs(loaded["legacy_white_treated_as_clear"], False)
        self.assertTrue(self.allowed(projection(), loaded))
        # unlabelled third-party content from the same hosts stays quarantined
        for url in ("https://www.cisa.gov/news-events/alerts/x", "https://nvd.nist.gov/other"):
            self.assertFalse(self.allowed({"source": "CISA KEV", "source_url": url, "title": "t"}, loaded))
        self.assertFalse(self.allowed({"source": "rss", "source_url": "https://example.org/a"}, loaded))

    def test_identity_is_deterministic_and_namespaced(self):
        self.assertEqual(policy.cisa_kev_identity(CVE), policy.cisa_kev_identity(CVE))
        self.assertNotEqual(policy.cisa_kev_identity(CVE), policy.cisa_kev_identity("CVE-2026-00002"))
        self.assertRegex(policy.cisa_kev_identity(CVE), r"^intel--[0-9a-f]{16}$")


if __name__ == "__main__":
    unittest.main(verbosity=2)
