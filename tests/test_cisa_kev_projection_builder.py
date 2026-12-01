"""No-network tests for the trusted-ingestion builder (source attestation for cisa_kev_v1)."""
import copy
import hashlib
import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import cisa_kev_projection as kev  # noqa: E402
import tlp_policy as policy  # noqa: E402
from test_cisa_kev_scoped_publication_policy import APPROVED, CATALOGUE, CVE  # noqa: E402

OBSERVED = "2026-12-01T17:50:08.189340+00:00"


def pack(doc):
    raw = json.dumps(doc).encode("utf-8")
    return raw, hashlib.sha256(raw).hexdigest()


def mutated(**changes):
    doc = copy.deepcopy(CATALOGUE)
    doc.update(changes)
    return doc


class BuilderTests(unittest.TestCase):
    def catalogue(self, doc=CATALOGUE):
        return kev.load_catalogue(*pack(doc))

    def build(self, cve=CVE, observed=OBSERVED, status="Analyzed", doc=CATALOGUE):
        return kev.build_projection(self.catalogue(doc), cve, observed, nvd_vuln_status=status)

    def assertRefused(self, code, fn, *a, **kw):
        with self.assertRaises(kev.KevSourceError) as ctx:
            fn(*a, **kw)
        self.assertEqual(str(ctx.exception), code)

    # ---- happy path ----
    def test_projection_is_attested_constrained_and_policy_valid(self):
        row = self.build()
        self.assertTrue(policy.publication_decision(row, APPROVED)["allowed"])
        blob = json.dumps(row)
        for prose in ("UNAPPROVED NAME", "UNAPPROVED PROSE", "UNAPPROVED ACTION", "vendorProject", "Danfoss"):
            self.assertNotIn(prose, blob)
        entry = CATALOGUE["vulnerabilities"][0]
        self.assertEqual(row["kev_entry_sha256"], kev.canonical_sha256(entry))
        self.assertEqual(row["content_hash"], row["kev_entry_sha256"])
        self.assertEqual(row["kev_catalogue_sha256"], pack(CATALOGUE)[1])
        self.assertEqual((row["kev_date"], row["kev_due"], row["kev_ransomware_use"]),
                         ("2026-11-25", "2026-11-28", "Unknown"))
        self.assertEqual(row["published_at"], "2026-11-25T00:00:00+00:00")  # source date, never re-dated
        self.assertEqual(row["source_modified_at"], "2026-11-30T19:44:39.273000+00:00")
        self.assertIsNone(row["cvss_score"] or row["risk_score"] or row["severity"] or row["epss_score"])
        self.assertEqual(self.build("CVE-2026-00002")["kev_ransomware_use"], "Known")

    def test_deterministic_and_input_not_mutated(self):
        before = copy.deepcopy(CATALOGUE)
        self.assertEqual(self.build(), self.build())
        self.assertEqual(CATALOGUE, before)

    def test_observation_may_be_datetime(self):
        row = self.build(observed=datetime(2026, 12, 1, 18, 0, tzinfo=timezone.utc))
        self.assertEqual(row["retrieval_timestamp"], "2026-12-01T18:00:00+00:00")

    # ---- catalogue attestation ----
    def test_pin_must_match_raw_bytes(self):
        raw, pin = pack(CATALOGUE)
        self.assertRefused("CATALOGUE_DIGEST_MISMATCH", kev.load_catalogue, raw + b" ", pin)
        self.assertRefused("CATALOGUE_DIGEST_MISMATCH", kev.load_catalogue, raw, "0" * 64)
        for bad in ("", "ABC", pin.upper(), None, 123):
            self.assertRefused("INVALID_PIN", kev.load_catalogue, raw, bad)

    def test_strict_json(self):
        dup = b'{"catalogVersion":"2026.11.30","catalogVersion":"2026.11.29","dateReleased":"2026-11-30T00:00:00Z","vulnerabilities":[]}'
        nan = b'{"catalogVersion":"2026.11.30","dateReleased":"2026-11-30T00:00:00Z","vulnerabilities":[],"count":NaN}'
        for raw, code in ((dup, "DUPLICATE_JSON_KEY"), (nan, "NON_FINITE_JSON_NUMBER"),
                          (b"\xff\xfe", "INVALID_JSON"), (b"{not json", "INVALID_JSON"), (b"[]", "INVALID_CATALOGUE_SHAPE")):
            self.assertRefused(code, kev.load_catalogue, raw, hashlib.sha256(raw).hexdigest())

    def test_catalogue_shape(self):
        self.assertRefused("INVALID_CATALOGUE_VERSION", self.catalogue, mutated(catalogVersion="v2"))
        self.assertRefused("INVALID_DATE_RELEASED", self.catalogue, mutated(dateReleased="yesterday"))
        self.assertRefused("NAIVE_DATE_RELEASED", self.catalogue, mutated(dateReleased="2026-11-30T19:44:39"))
        self.assertRefused("CATALOGUE_COUNT_MISMATCH", self.catalogue, mutated(count=99))
        self.assertRefused("CATALOGUE_COUNT_MISMATCH", self.catalogue, mutated(count=True))
        self.assertRefused("INVALID_CATALOGUE_SHAPE", self.catalogue, mutated(vulnerabilities={}))
        bad = mutated(); bad["vulnerabilities"][1]["cveID"] = "not-a-cve"
        self.assertRefused("INVALID_ENTRY_IDENTITY", self.catalogue, bad)
        bad = mutated(); bad["vulnerabilities"].append("string-entry"); bad["count"] = 3
        self.assertRefused("INVALID_ENTRY_IDENTITY", self.catalogue, bad)

    def test_duplicate_catalogue_entry_makes_membership_ambiguous(self):
        dup = mutated(count=3); dup["vulnerabilities"].append(copy.deepcopy(dup["vulnerabilities"][0]))
        self.assertRefused("DUPLICATE_CATALOGUE_ENTRY", self.catalogue, dup)

    # ---- request validation ----
    def test_membership_is_never_inferred(self):
        self.assertRefused("NOT_A_CATALOGUE_MEMBER", self.build, "CVE-2026-09999")
        for bad in ("cve-2026-00001", "CVE-2026-1", "", None, 5, CVE + " "):
            self.assertRefused("INVALID_CVE", self.build, bad)

    def test_rejected_or_unknown_lifecycle_is_refused(self):
        for status in ("Rejected", "rejected", "analyzed", "", None, "Withdrawn"):
            self.assertRefused("CVE_LIFECYCLE_NOT_PUBLISHABLE", self.build, status=status)
        for status in kev.NVD_ALLOWED_LIFECYCLE:
            self.assertEqual(self.build(status=status)["cve_id"], CVE)

    def test_entry_fields_are_strictly_validated(self):
        def with_entry(**changes):
            doc = copy.deepcopy(CATALOGUE); doc["vulnerabilities"][0].update(changes); return doc
        self.assertRefused("INVALID_RANSOMWARE_FLAG", self.build, doc=with_entry(knownRansomwareCampaignUse="Maybe"))
        self.assertRefused("INVALID_RANSOMWARE_FLAG", self.build, doc=with_entry(knownRansomwareCampaignUse=None))
        self.assertRefused("INVALID_ENTRY_DATES", self.build, doc=with_entry(dateAdded="2026-13-40"))
        self.assertRefused("INVALID_ENTRY_DATES", self.build, doc=with_entry(dueDate="soon"))
        self.assertRefused("INVALID_ENTRY_DATES", self.build, doc=with_entry(dueDate=None))
        self.assertRefused("DUE_BEFORE_ADDED", self.build, doc=with_entry(dueDate="2026-11-24"))
        self.assertRefused("ADDED_AFTER_CATALOGUE_RELEASE", self.build, doc=with_entry(dateAdded="2026-12-05", dueDate="2026-12-08"))

    def test_observation_chronology_and_timezone(self):
        self.assertRefused("OBSERVATION_BEFORE_RELEASE", self.build, observed="2026-11-30T19:00:00+00:00")
        self.assertRefused("NAIVE_OBSERVATION", self.build, observed="2026-12-01T17:50:08")
        self.assertRefused("INVALID_OBSERVATION", self.build, observed="later")

    # ---- membership-level guard ----
    def test_unique_identity_guard(self):
        import test_nvd_scoped_publication_policy as nvd
        a, b = self.build(), self.build("CVE-2026-00002")
        other_cve = "CVE-2026-00077"
        distinct_nvd = dict(nvd.projection(), cve_id=other_cve, cve_ids=[other_cve], cves=[other_cve])
        kev.assert_unique_identities([a, b, distinct_nvd])  # distinct ids and CVEs
        self.assertRefused("DUPLICATE_OR_MISSING_ID", kev.assert_unique_identities, [a, dict(b, id=a["id"])])
        self.assertRefused("DUPLICATE_OR_MISSING_ID", kev.assert_unique_identities, [a, dict(b, id="")])
        self.assertRefused("DUPLICATE_OR_MISSING_ID", kev.assert_unique_identities, [a, {"id": None}])
        # same CVE represented by an NVD projection and a CISA projection is a duplicate card
        nvd_same = dict(nvd.projection(), cve_id=CVE, cve_ids=[CVE], cves=[CVE])
        self.assertRefused("DUPLICATE_CVE_ACROSS_RECORDS", kev.assert_unique_identities, [a, nvd_same])
        self.assertRefused("INVALID_MEMBER", kev.assert_unique_identities, [a, "x"])

    def test_namespaced_ids_do_not_collide_with_other_namespaces(self):
        import test_nvd_scoped_publication_policy as nvd
        self.assertNotEqual(self.build()["id"], nvd.projection()["id"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
