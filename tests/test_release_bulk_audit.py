"""Tests for ops/release_audit/bulk_candidate_audit.py (independent, read-only bulk candidate audit).

A synthetic stage is built with the REAL pinned policy/KEV/severity code so the happy path is a genuinely
valid candidate. Each corruption must trip the intended check, and the audit must never write to the stage.
"""
import contextlib
import copy
import datetime as dt
import hashlib
import io
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
for p in (REPO / "scripts", REPO / "ops" / "release_audit", HERE):
    sys.path.insert(0, str(p))
import bulk_candidate_audit as audit  # noqa: E402
import cisa_kev_projection as kev  # noqa: E402
import severity_epss_truth as truth  # noqa: E402
import tlp_policy as tlp  # noqa: E402
from test_cisa_kev_scoped_publication_policy import CATALOGUE  # noqa: E402

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 2, 3, 0, tzinfo=UTC)
GEN = "2026-12-02T02:08:41Z"
OBSERVED = "2026-12-02T02:07:20+00:00"
KEV_CVES = ("CVE-2026-00001", "CVE-2026-00002")
VECTORS = ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",   # CRITICAL
           "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",   # HIGH
           "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N",   # MEDIUM
           "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")   # LOW
N_NVD = 10
N_CUSTOMER = N_NVD + len(KEV_CVES)
POLICY = tlp.load_policy(REPO / "config" / "tlp_publication_policy.json")
LIVE_PINS = {rel: hashlib.sha256((REPO / rel).read_bytes()).hexdigest() for rel in audit.PINS}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(v):
    return audit.canon(v)


def raw_record(cve, vector=None):
    rec = {"id": cve, "published": "2026-11-27T10:15:07.443", "lastModified": "2026-11-28T08:00:00.000",
           "vulnStatus": "Analyzed", "metrics": {}}
    if vector:
        rec["metrics"]["cvssMetricV31"] = [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {
            "version": "3.1", "vectorString": vector, "baseScore": truth.cvss3_base_score(vector)}}]
    return rec


def nvd_row(i, vector):
    cve = "CVE-2026-%06d" % (100000 + i)
    rec = raw_record(cve, vector)
    score = truth.cvss3_base_score(vector) if vector else None
    band = truth.cvss_rating(score) if vector else None
    pub = "2026-11-27T10:15:07.443000+00:00"
    row = {
        "id": "intel--" + sha(cve.encode())[:16], "cve_id": cve, "cve_ids": [cve], "cves": [cve],
        "title": cve + " — NVD vulnerability record",
        "description": f"NVD lists {cve}. Review the linked vulnerability record and vendor guidance for affected products and remediation.",
        "source": "NIST NVD", "source_name": "NIST NVD", "feed_source": "nvd_cve",
        "source_url": "https://nvd.nist.gov/vuln/detail/" + cve,
        "published_at": pub, "publication_timestamp": pub, "timestamp": pub,
        "retrieval_timestamp": OBSERVED, "source_modified_at": "2026-11-28T08:00:00+00:00",
        "content_hash": sha(canon(rec)), "content_hash_scope": "canonical_nvd_record_sha256",
        "trust_score": 9.0, "evidence_count": 1, "corroboration_count": 0,
        "cvss_score": score, "cvss_version": "3.1" if vector else None, "cvss_vector": vector,
        "cvss_severity": band, "metric_validation": "CVSS31_ARITHMETIC_VERIFIED" if vector else "METRIC_REVIEW_REQUIRED",
        "risk_score": None, "severity": band, "epss_score": None, "kev_status": "unverified",
        "vuln_status": "Analyzed", "threat_type": "CVE", "iocs": [], "ioc_count": 0, "is_published": True,
    }
    return row, rec


def coverage_of(rows):
    return {
        "records": len(rows), "report_links": 0, "pdf_links": 0, "detection_ready": 0,
        "scored_cvss": sum(1 for r in rows if r.get("cvss_score") is not None),
        "high_critical": sum(1 for r in rows if r.get("severity") in ("HIGH", "CRITICAL")),
        "sources": dict(__import__("collections").Counter(r.get("source") for r in rows)),
    }


def build_stage(root, mutate=None, kev_nvd_records=True, embed_receipt_hash=True):
    """Write a valid synthetic stage under `root`; return (stage, ctx)."""
    stage = Path(root) / "stage"
    stage.mkdir()
    rows, raws = [], []
    for i in range(N_NVD):
        row, rec = nvd_row(i, VECTORS[i % 4] if i < N_NVD - 2 else None)
        rows.append(row)
        raws.append(rec)
    cat_raw = json.dumps(CATALOGUE).encode("utf-8")
    cat = kev.load_catalogue(cat_raw, sha(cat_raw))
    kev_rows = [kev.build_projection(cat, c, OBSERVED, nvd_vuln_status="Analyzed") for c in KEV_CVES]
    if kev_nvd_records:
        raws += [raw_record(c) for c in KEV_CVES]
    public = [tlp.materialize_nvd_public_classification(r, POLICY) for r in rows + kev_rows]
    legacy = [{"id": "intel--%016x" % (0xA000 + k), "feed_source": "legacy", "title": "legacy %d" % k, "tlp": "TLP:AMBER"}
              for k in range(3)]
    head = {"schema_version": "1.0", "generated_at": GEN, "count": len(public)}
    docs = {
        "canonical": dict(head, items=copy.deepcopy(public)),
        "latest": dict(head, items=[{k: r.get(k) for k in ("id", "cve_id", "title", "severity", "cvss_score")} for r in public]),
        "latest_pro": dict(head, items=[{k: r.get(k) for k in ("id", "cve_id", "title", "severity", "cvss_score", "description")}
                                        for r in public]),
        "top10": {"generated_at": GEN, "items": [{"id": r["id"], "title": r["title"]} for r in public[:3]]},
        "apex": {"generated_at": GEN, "items": [{"id": r["id"], "severity": r.get("severity")} for r in public[:5]]},
        "manifest": {"generated_at": GEN, "count": len(public)},
        "archive": {"generated_at": GEN, "items": copy.deepcopy(public) + legacy},
    }
    half = len(raws) // 2
    pages = {"nvd-01.json": {"vulnerabilities": [{"cve": r} for r in raws[:half]]},
             "nvd-02.json": {"vulnerabilities": [{"cve": r} for r in raws[half:]]}}
    ctx = types.SimpleNamespace(docs=docs, pages=pages, kev_raw=cat_raw, receipt_extra={}, legacy=legacy,
                                kev_rows=kev_rows, public=public)
    if mutate:
        mutate(ctx)
    files = {}

    def put(name, data):
        (stage / name).write_bytes(data)
        files[name] = {"sha256": sha(data), "bytes": len(data)}

    for n, d in ctx.docs.items():
        put("private-%s.json" % n, json.dumps(d, sort_keys=True).encode("utf-8"))
    for n, d in ctx.pages.items():
        put(n, json.dumps(d).encode("utf-8"))
    put("kev-current.json", ctx.kev_raw)
    canonical_rows = ctx.docs["canonical"]["items"]
    receipt = {
        "result": "SYNTHETIC_PRIVATE_GENERATION_VERIFIED_HOLD", "production_writes": 0, "publication_authorized": False,
        "release_eligible": False,
        "generated": {"simulated_generation": GEN, "customer_count": len(public)},
        "last_mile": {"archive": {"final_count": len(ctx.docs["archive"]["items"])}},
        "coverage": {"rehearsal": coverage_of(canonical_rows)},
        "kev_facts": [{"cve": r["cve_id"], "projection_sha256": kev.canonical_sha256(r)} for r in ctx.kev_rows],
        "files": files,
    }
    receipt.update(ctx.receipt_extra)
    if embed_receipt_hash:
        receipt["receipt_sha256"] = sha(canon(receipt))
    raw_receipt = json.dumps(receipt, indent=2).encode("utf-8")
    (stage / "receipt.json").write_bytes(raw_receipt)
    ctx.receipt = receipt
    ctx.receipt_digests = {"file_bytes": sha(raw_receipt), "canonical_json": sha(canon(receipt))}
    return stage, ctx


def run_audit(stage, baseline=None, expected=N_CUSTOMER, now=NOW, pins=None, baseline_canonical=None,
              expected_receipt_sha=None):
    with mock.patch.dict(audit.PINS, pins or LIVE_PINS, clear=True):
        return audit.audit(stage, REPO, baseline, expected, now, expected_receipt_sha, baseline_canonical)


def status(rep):
    return {c["id"]: c["status"] for c in rep.checks}


def write_baseline(root, extra_ids=()):
    items = [{"id": "intel--%016x" % (0xA000 + k), "feed_source": "legacy", "title": "legacy %d" % k, "tlp": "TLP:AMBER"}
             for k in range(3)]
    items.append({"id": "intel--b000000000000001", "feed_source": audit.OLD_KEV_FEED})
    items += [{"id": i, "feed_source": "legacy"} for i in extra_ids]
    p = Path(root) / "baseline.json"
    p.write_bytes(json.dumps({"items": items}).encode("utf-8"))
    return p


def write_baseline_with_revisions(root, ctx, mutate_old=None, n=3):
    """A baseline whose NVD rows are OLDER revisions of the candidate's rows (a legitimate refresh when untouched)."""
    nvd = [r for r in ctx.public if r.get("source") == "NIST NVD"][:n]
    old_rows = []
    for r in nvd:
        o = {k: v for k, v in r.items() if k not in audit.TLP_FIELDS}
        o.update(content_hash="e" * 64, source_modified_at="2026-11-27T12:00:00+00:00",
                 retrieval_timestamp="2026-11-30T10:00:00+00:00")
        old_rows.append(tlp.materialize_nvd_public_classification(o, POLICY))
    if mutate_old:
        mutate_old(old_rows)
    items = [{"id": "intel--%016x" % (0xA000 + k), "feed_source": "legacy", "title": "legacy %d" % k, "tlp": "TLP:AMBER"}
             for k in range(3)] + old_rows
    p = Path(root) / "baseline-revisions.json"
    p.write_bytes(json.dumps({"items": items}).encode("utf-8"))
    return p


def write_baseline_with_row(root, old_row):
    """Legacy archive rows (unchanged) plus ONE older version of an NVD row, so only that row differs."""
    items = [{"id": "intel--%016x" % (0xA000 + k), "feed_source": "legacy", "title": "legacy %d" % k, "tlp": "TLP:AMBER"}
             for k in range(3)] + [old_row]
    p = Path(root) / "baseline-one-row.json"
    p.write_bytes(json.dumps({"items": items}).encode("utf-8"))
    return p


def write_baseline_canonical(root, ctx, retained=5, displaced=7):
    """A published canonical object sharing `retained` ids with the candidate and `displaced` ids it lacks."""
    ids = [r["id"] for r in ctx.public][:retained] + ["intel--d%015x" % k for k in range(displaced)]
    p = Path(root) / "baseline-canonical.json"
    p.write_bytes(json.dumps([{"id": i} for i in ids]).encode("utf-8"))
    return p


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def build(self, mutate=None, **kw):
        return build_stage(self.root, mutate, **kw)

    def assertFails(self, rep, *ids):
        s = status(rep)
        for i in ids:
            self.assertEqual(s.get(i), "FAIL", "%s expected FAIL, got %s" % (i, s.get(i)))


class HappyPath(Base):
    def test_valid_candidate_passes_every_check(self):
        stage, ctx = self.build()
        rep = run_audit(stage, write_baseline(self.root), baseline_canonical=write_baseline_canonical(self.root, ctx))
        bad = {k: v for k, v in status(rep).items() if v != "PASS"}
        self.assertEqual(bad, {}, rep.checks)
        self.assertEqual(rep.verdict(), "BULK_AUDIT_PASS")
        self.assertEqual(rep.exit_code(), 0)
        for expected in ("A03_RECEIPT_FILES", "A04_RECEIPT_SELF_HASH", "A12_ROSTER", "A14_PROJECTION_TLP", "A15_SEVERITY",
                         "A16_KEV", "A17_NVD_FACTS", "A17B_NVD_CONTENT_HASH", "A18B_ARCHIVE_PRESERVATION", "A18C_CUSTOMER_DELTA",
                         "A19_COVERAGE", "A20_FRESHNESS", "A22_MARKINGS_SECRETS"):
            self.assertIn(expected, status(rep))
        self.assertEqual(set(rep.info["object_digests"]), set(audit.OBJECTS))

    def test_audit_never_writes_to_the_stage(self):
        stage, _ = self.build()

        def snap():
            return sorted((p.name, p.stat().st_mtime_ns, sha(p.read_bytes())) for p in stage.iterdir())
        before = snap()
        run_audit(stage, write_baseline(self.root))
        self.assertEqual(before, snap())

    def test_missing_baseline_is_unverified_not_pass(self):
        stage, _ = self.build()
        rep = run_audit(stage, None)
        self.assertEqual(status(rep)["A18B_ARCHIVE_PRESERVATION"], "UNVERIFIED")
        self.assertEqual(rep.exit_code(), 3)

    def test_kev_without_nvd_lifecycle_evidence_is_unverified(self):
        stage, _ = self.build(kev_nvd_records=False)
        rep = run_audit(stage, write_baseline(self.root))
        self.assertEqual(status(rep)["A16B_KEV_NVD_LIFECYCLE"], "UNVERIFIED")
        self.assertEqual(status(rep)["A16_KEV"], "PASS")
        self.assertEqual(rep.exit_code(), 3)


class Integrity(Base):
    def test_shipped_pins_match_this_checkout(self):
        """If this fails, a pinned file changed: re-review the audit and update PINS in the same change."""
        for rel, pin in audit.PINS.items():
            self.assertEqual(LIVE_PINS[rel], pin, "pinned file changed: %s -- update bulk_candidate_audit.PINS after review" % rel)

    def test_pin_drift_refuses_to_run(self):
        stage, _ = self.build()
        rep = run_audit(stage, pins=dict(LIVE_PINS, **{"scripts/tlp_policy.py": "0" * 64}))
        self.assertFails(rep, "A02_PINS")
        self.assertEqual(rep.exit_code(), 1)
        self.assertNotIn("A14_PROJECTION_TLP", status(rep))

    def test_tampered_object_after_receipt(self):
        stage, _ = self.build()
        f = stage / "private-canonical.json"
        f.write_bytes(f.read_bytes() + b" ")
        self.assertFails(run_audit(stage), "A03_RECEIPT_FILES")

    def test_receipt_self_hash(self):
        stage, ctx = self.build()
        r = json.loads((stage / "receipt.json").read_text())
        r["result"] = "SOMETHING_ELSE"
        (stage / "receipt.json").write_text(json.dumps(r))
        rep = run_audit(stage)
        self.assertFails(rep, "A04_RECEIPT_SELF_HASH")
        self.assertEqual(status(rep)["A03_RECEIPT_FILES"], "PASS")

    def test_production_writes_on_a_private_candidate(self):
        stage, _ = self.build(lambda c: c.receipt_extra.update(production_writes=1))
        self.assertFails(run_audit(stage), "A05_RECEIPT_STATE")

    def test_unlisted_file_in_stage(self):
        stage, _ = self.build()
        (stage / "notes.txt").write_text("x")
        self.assertFails(run_audit(stage), "A03_RECEIPT_FILES")

    def test_duplicate_json_key_is_refused(self):
        stage, _ = self.build()
        (stage / "private-latest.json").write_bytes(b'{"items":[],"items":[]}')
        self.assertFails(run_audit(stage), "A10_OBJECT_SET")

    @unittest.skipIf(os.name == "nt", "symlink creation needs privileges on Windows")
    def test_symlinked_stage_is_refused(self):
        stage, _ = self.build()
        link = self.root / "link"
        link.symlink_to(stage, target_is_directory=True)
        self.assertFails(run_audit(link), "A01_STAGE_SAFE")


class ReceiptDigest(Base):
    """The 88U receipt file embeds no digest; the generator printed it on the console."""

    def test_missing_digest_is_unverified_and_digests_are_reported(self):
        stage, ctx = self.build(embed_receipt_hash=False)
        rep = run_audit(stage)
        self.assertEqual(status(rep)["A04_RECEIPT_SELF_HASH"], "UNVERIFIED")
        self.assertEqual(rep.info["receipt_digests"], ctx.receipt_digests)

    def test_printed_digest_of_the_canonical_receipt_passes(self):
        stage, ctx = self.build(embed_receipt_hash=False)
        rep = run_audit(stage, expected_receipt_sha=ctx.receipt_digests["canonical_json"])
        self.assertEqual(status(rep)["A04_RECEIPT_SELF_HASH"], "PASS")

    def test_digest_of_the_file_bytes_passes_too(self):
        stage, ctx = self.build(embed_receipt_hash=False)
        rep = run_audit(stage, expected_receipt_sha=ctx.receipt_digests["file_bytes"])
        self.assertEqual(status(rep)["A04_RECEIPT_SELF_HASH"], "PASS")

    def test_wrong_printed_digest_fails(self):
        stage, _ = self.build(embed_receipt_hash=False)
        self.assertFails(run_audit(stage, expected_receipt_sha="0" * 64), "A04_RECEIPT_SELF_HASH")

    def test_tampered_receipt_no_longer_matches_the_printed_digest(self):
        stage, ctx = self.build(embed_receipt_hash=False)
        r = json.loads((stage / "receipt.json").read_text())
        r["result"] = "TAMPERED"
        (stage / "receipt.json").write_text(json.dumps(r))
        self.assertFails(run_audit(stage, expected_receipt_sha=ctx.receipt_digests["canonical_json"]), "A04_RECEIPT_SELF_HASH")

    def test_cli_rejects_a_malformed_expected_digest(self):
        stage, _ = self.build()
        buf = io.StringIO()
        with mock.patch.dict(audit.PINS, LIVE_PINS, clear=True), contextlib.redirect_stdout(buf):
            code = audit.main(["--stage", str(stage), "--repo", str(REPO), "--expected-receipt-sha256", "XYZ"])
        self.assertEqual(code, 2)


class Deltas(Base):
    def test_customer_delta_numbers(self):
        stage, ctx = self.build()
        rep = run_audit(stage, baseline_canonical=write_baseline_canonical(self.root, ctx, retained=5, displaced=7))
        self.assertEqual(status(rep)["A18C_CUSTOMER_DELTA"], "PASS")
        self.assertEqual(rep.info["customer_delta"], {
            "baseline_rows": 12, "candidate_rows": 12, "new_customer_rows": 7, "retained_customer_rows": 5,
            "displaced_customer_rows": 7})

    def test_customer_slots_must_be_preserved(self):
        stage, ctx = self.build()
        rep = run_audit(stage, baseline_canonical=write_baseline_canonical(self.root, ctx, retained=5, displaced=8))
        self.assertFails(rep, "A18C_CUSTOMER_DELTA")

    def test_customer_delta_is_unverified_without_a_baseline(self):
        stage, _ = self.build()
        self.assertEqual(status(run_audit(stage))["A18C_CUSTOMER_DELTA"], "UNVERIFIED")

    def test_archive_delta_breakdown(self):
        stage, ctx = self.build()
        rep = run_audit(stage, write_baseline(self.root))
        d = rep.info["archive_delta"]
        self.assertEqual((d["baseline_rows"], d["candidate_rows"]), (4, 15))
        self.assertEqual((d["added_customer_rows"], d["added_archive_only_rows"], d["removed_rows"]), (12, 0, 1))
        self.assertEqual(d["added_total"], 12)

    def test_archive_detail_characterises_added_and_changed_rows(self):
        def m(c):
            c.docs["archive"]["items"][-1]["title"] = "revised legacy title"     # a changed baseline row
            c.docs["archive"]["items"].append({"id": "intel--e000000000000001", "source": "Vendor", "feed_source": "legacy",
                                               "publication_state": "REVIEW_ONLY"})
            c.docs["archive"]["items"].append({"id": "intel--e000000000000002", "source": "Vendor", "feed_source": "legacy",
                                               "publication_state": "REVIEW_ONLY"})
        stage, _ = self.build(m)
        rep = run_audit(stage, write_baseline(self.root))
        d = rep.info["archive_delta_detail"]
        self.assertEqual(status(rep)["A18D_ARCHIVE_DELTA_DETAIL"], "PASS")
        self.assertEqual(d["archive_only_rows"], 2)
        self.assertEqual(d["archive_only_by_source"], {"Vendor": 2})
        self.assertEqual(d["archive_only_by_publication_state"], {"REVIEW_ONLY": 2})
        self.assertEqual(d["archive_only_policy_decisions"], {"denied:MISSING_LABEL": 2})
        self.assertEqual(d["changed_rows"], 1)
        self.assertEqual(d["changed_fields"], {"title": 1})
        self.assertEqual(d["changed_publication_state_transitions"], {"None -> None": 1})

    def test_archive_only_additions_are_counted_separately(self):
        def m(c):
            c.docs["archive"]["items"].append({"id": "intel--e000000000000001", "feed_source": "legacy"})
        stage, _ = self.build(m)
        d = run_audit(stage, write_baseline(self.root)).info["archive_delta"]
        self.assertEqual((d["added_customer_rows"], d["added_archive_only_rows"]), (12, 1))


class ArchiveRevisionRules(Base):
    def test_a_genuine_nvd_revision_refresh_passes(self):
        stage, ctx = self.build()
        rep = run_audit(stage, write_baseline_with_revisions(self.root, ctx))
        self.assertEqual(status(rep)["A18E_ARCHIVE_REVISION_RULES"], "PASS", rep.checks)
        d = rep.info["archive_delta_detail"]
        self.assertEqual(d["changed_rows"], 3)
        self.assertEqual(set(d["changed_fields"]), {"content_hash", "source_modified_at", "retrieval_timestamp"})

    def test_history_rewrite_in_a_non_revision_field_is_refused(self):
        def old(rows):
            rows[0]["title"] = "an older title"
        stage, ctx = self.build()
        rep = run_audit(stage, write_baseline_with_revisions(self.root, ctx, old))
        self.assertFails(rep, "A18E_ARCHIVE_REVISION_RULES")
        self.assertIn("non-revision field", json.dumps(rep.checks))

    def test_timestamps_may_not_move_backwards(self):
        def old(rows):
            rows[0]["source_modified_at"] = "2026-12-01T08:00:00+00:00"   # baseline is NEWER than the candidate
        stage, ctx = self.build()
        self.assertFails(run_audit(stage, write_baseline_with_revisions(self.root, ctx, old)), "A18E_ARCHIVE_REVISION_RULES")

    def test_content_change_requires_a_new_content_hash(self):
        stage, ctx = self.build()
        # baseline row identical in hash to the candidate but with different CVSS content
        base = write_baseline_with_revisions(self.root, ctx)
        doc = json.loads(base.read_text())
        cand = next(r for r in ctx.public if r["id"] == doc["items"][3]["id"])
        doc["items"][3]["content_hash"] = cand["content_hash"]
        doc["items"][3]["cvss_score"] = None if cand["cvss_score"] else 5.0
        base.write_text(json.dumps(doc))
        self.assertFails(run_audit(stage, base), "A18E_ARCHIVE_REVISION_RULES")

    def test_derived_severity_change_without_a_content_change_is_allowed(self):
        stage, ctx = self.build()
        row = next(r for r in ctx.public if r.get("severity"))
        base = write_baseline_with_row(self.root, dict(row, severity=None))   # the old policy forced null
        rep = run_audit(stage, base)
        self.assertEqual(status(rep)["A18E_ARCHIVE_REVISION_RULES"], "PASS", rep.checks)
        self.assertEqual(rep.info["archive_delta_detail"]["changed_without_content_hash_fieldsets"], {"severity": 1})

    def test_raw_nvd_field_change_without_a_new_hash_names_the_fields(self):
        stage, ctx = self.build()
        row = next(r for r in ctx.public if r.get("source") == "NIST NVD")
        base = write_baseline_with_row(self.root, dict(row, vuln_status="Awaiting Analysis"))
        rep = run_audit(stage, base)
        self.assertFails(rep, "A18E_ARCHIVE_REVISION_RULES")
        viol = next(c for c in rep.checks if c["id"] == "A18E_ARCHIVE_REVISION_RULES")["detail"]["violations"]
        self.assertEqual(len(viol), 1)
        self.assertIn("raw NVD field(s) ['vuln_status'] changed but content_hash did not", viol[0])

    def test_archive_only_row_must_be_an_approved_projection(self):
        def m(c):
            c.docs["archive"]["items"].append({"id": "intel--e000000000000001", "source": "Vendor", "feed_source": "legacy"})
        stage, _ = self.build(m)
        rep = run_audit(stage, write_baseline(self.root))
        self.assertFails(rep, "A18E_ARCHIVE_REVISION_RULES")

    def test_changed_legacy_row_is_refused(self):
        def m(c):
            c.docs["archive"]["items"][-1]["title"] = "rewritten"
        stage, _ = self.build(m)
        self.assertFails(run_audit(stage, write_baseline(self.root)), "A18E_ARCHIVE_REVISION_RULES")


class Content(Base):
    def test_duplicate_customer_id_and_count(self):
        def m(c):
            c.docs["canonical"]["items"].append(dict(c.docs["canonical"]["items"][0]))
        stage, _ = self.build(m)
        self.assertFails(run_audit(stage), "A12_ROSTER")

    def test_wrong_expected_count(self):
        stage, _ = self.build()
        self.assertFails(run_audit(stage, expected=500), "A06_EXPECTED_COUNT", "A12_ROSTER")

    def test_promoted_severity_is_rejected_everywhere(self):
        def m(c):
            medium = next(r for r in c.docs["canonical"]["items"] if r.get("severity") == "MEDIUM")
            medium["severity"] = "CRITICAL"
        stage, _ = self.build(m)
        self.assertFails(run_audit(stage), "A14_PROJECTION_TLP", "A15_SEVERITY")

    def test_kev_flag_must_be_boolean(self):
        def m(c):
            row = next(r for r in c.docs["canonical"]["items"] if r.get("source") == "CISA KEV")
            row["kev"] = "YES"
        stage, _ = self.build(m)
        self.assertFails(run_audit(stage), "A14_PROJECTION_TLP")

    def test_extra_field_is_denied_by_the_exact_projection(self):
        def m(c):
            for d in (c.docs["canonical"], c.docs["archive"]):
                d["items"][0]["report_url"] = "https://intel.cyberdudebivash.com/reports/2026/12/x.html"
        stage, _ = self.build(m)
        rep = run_audit(stage)
        self.assertFails(rep, "A14_PROJECTION_TLP")
        self.assertIn("extra=", json.dumps(rep.checks))

    def test_canonical_and_archive_must_agree(self):
        def m(c):
            c.docs["archive"]["items"][0]["title"] = "tampered"
        stage, _ = self.build(m)
        self.assertFails(run_audit(stage), "A14_PROJECTION_TLP")

    def test_nvd_fact_drift_against_the_captured_source(self):
        def m(c):
            c.pages["nvd-01.json"]["vulnerabilities"][0]["cve"]["lastModified"] = "2026-11-29T08:00:00.000"
        stage, _ = self.build(m)
        self.assertFails(run_audit(stage), "A17_NVD_FACTS")

    def test_cvss_not_in_source(self):
        def m(c):
            c.pages["nvd-01.json"]["vulnerabilities"][0]["cve"]["metrics"] = {}
        stage, _ = self.build(m)
        self.assertFails(run_audit(stage), "A17_NVD_FACTS")

    def test_kev_row_must_equal_the_rebuilt_projection(self):
        def m(c):
            row = next(r for r in c.docs["canonical"]["items"] if r.get("source") == "CISA KEV")
            row["kev_ransomware_use"] = "Known" if row["kev_ransomware_use"] == "Unknown" else "Unknown"
            for r in c.docs["archive"]["items"]:
                if r["id"] == row["id"]:
                    r.update(kev_ransomware_use=row["kev_ransomware_use"])
        stage, _ = self.build(m)
        self.assertFails(run_audit(stage), "A16_KEV")

    def test_baseline_history_must_be_preserved(self):
        stage, _ = self.build()
        base = write_baseline(self.root, extra_ids=["intel--c000000000000001"])
        rep = run_audit(stage, base)
        self.assertFails(rep, "A18B_ARCHIVE_PRESERVATION")

    def test_legacy_kev_rows_may_be_replaced(self):
        stage, _ = self.build()
        rep = run_audit(stage, write_baseline(self.root))
        self.assertEqual(status(rep)["A18B_ARCHIVE_PRESERVATION"], "PASS")

    def test_coverage_must_match_the_receipt(self):
        def m(c):
            c.receipt_extra["coverage"] = {"rehearsal": dict(coverage_of(c.docs["canonical"]["items"]), scored_cvss=999)}
        stage, _ = self.build(m)
        self.assertFails(run_audit(stage), "A19_COVERAGE")

    def test_stale_candidate_is_blocked_by_freshness(self):
        stage, _ = self.build()
        rep = run_audit(stage, now=NOW + dt.timedelta(hours=7))
        self.assertFails(rep, "A20_FRESHNESS")
        self.assertEqual(rep.exit_code(), 1)

    def test_freshness_headroom_is_reported(self):
        stage, _ = self.build()
        rep = run_audit(stage)
        head = rep.info["freshness"]["headroom_seconds"]
        self.assertTrue(0 < head < 6 * 3600)

    def test_restricted_marking_in_a_public_object(self):
        def m(c):
            c.docs["top10"]["items"][0]["note"] = "shared under TLP:AMBER"
        stage, _ = self.build(m)
        self.assertFails(run_audit(stage), "A22_MARKINGS_SECRETS")

    def test_marking_inside_the_internal_archive_is_not_a_public_leak(self):
        stage, _ = self.build()  # legacy archive rows carry TLP:AMBER by construction
        self.assertEqual(status(run_audit(stage))["A22_MARKINGS_SECRETS"], "PASS")

    def test_credential_shaped_string_anywhere(self):
        def m(c):
            c.docs["archive"]["items"][-1]["api_key"] = "abcdefghijklmnop1234"
        stage, _ = self.build(m)
        self.assertFails(run_audit(stage), "A22_MARKINGS_SECRETS")

    def test_top10_outside_the_roster(self):
        def m(c):
            c.docs["top10"]["items"].append({"id": "intel--ffffffffffffffff"})
        stage, _ = self.build(m)
        self.assertFails(run_audit(stage), "A13_TOP10_APEX_SUBSET")


class HostDeployment(Base):
    """The host runs the tool from a minimal git-archive extract with `python -I -B` -- never from the full repo."""

    EXTRACT = ("ops/release_audit/bulk_candidate_audit.py", "scripts/tlp_policy.py", "scripts/cisa_kev_projection.py",
               "scripts/severity_epss_truth.py", "scripts/public_freshness_contract.py",
               "config/tlp_publication_policy.json", "config/public_freshness_contract.json")

    def test_runs_from_a_minimal_extract_in_isolated_mode(self):
        import shutil
        import subprocess
        stage, ctx = self.build()
        base = write_baseline(self.root)
        canonical = write_baseline_canonical(self.root, ctx)
        extract = self.root / "extract"
        for rel in self.EXTRACT:
            (extract / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPO / rel, extract / rel)
        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "MAX_PUBLIC_MANIFEST_AGE_HOURS")}
        proc = subprocess.run(
            [sys.executable, "-I", "-B", str(extract / "ops/release_audit/bulk_candidate_audit.py"), "--stage", str(stage),
             "--repo", str(extract), "--baseline-archive", str(base), "--baseline-canonical", str(canonical),
             "--expected-count", str(N_CUSTOMER), "--now", NOW.isoformat()], capture_output=True, text=True, env=env, cwd=str(self.root), timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout[-1500:] + proc.stderr[-1500:])
        self.assertEqual(json.loads(proc.stdout)["verdict"], "BULK_AUDIT_PASS")

    def test_pinned_modules_cannot_reach_the_network(self):
        with mock.patch.dict(audit.PINS, LIVE_PINS, clear=True):
            mods, _, _ = audit.load_pinned_modules(REPO)
        with self.assertRaises(audit.AuditError):
            mods["severity_epss_truth"].safe_urlopen(object(), timeout=1)

    def test_loading_does_not_disturb_modules_already_imported(self):
        before = {k: sys.modules.get(k) for k in ("tlp_policy", "cisa_kev_projection", "severity_epss_truth", "cdb_safe_http")}
        with mock.patch.dict(audit.PINS, LIVE_PINS, clear=True):
            audit.load_pinned_modules(REPO)
        self.assertEqual(before, {k: sys.modules.get(k) for k in before})


class Helpers(unittest.TestCase):
    def test_find_rows_variants(self):
        rows = [{"id": "a"}, {"id": "b"}]
        self.assertEqual(audit.find_rows({"items": rows}), ("items", rows))
        self.assertEqual(audit.find_rows(rows), ("$", rows))
        self.assertEqual(audit.find_rows({"a": {"b": {"advisories": rows}}})[0], "a.b.advisories")
        self.assertEqual(audit.find_rows({"x": [1, 2]}), (None, None))
        self.assertEqual(audit.find_rows({"count": 3}), (None, None))

    def test_to_utc_handles_naive_nvd_times(self):
        self.assertEqual(audit.to_utc("2026-11-27T10:15:07.443"), dt.datetime(2026, 11, 27, 10, 15, 7, 443000, tzinfo=UTC))
        self.assertEqual(audit.to_utc("2026-11-27T10:15:07+00:00"), audit.to_utc("2026-11-27T10:15:07Z"))
        self.assertIsNone(audit.to_utc("nope"))
        self.assertIsNone(audit.to_utc(5))

    def test_strict_json(self):
        with self.assertRaises(audit.AuditError):
            audit.decode(b'{"a":1,"a":2}')
        with self.assertRaises(audit.AuditError):
            audit.decode(b'{"a":NaN}')
        with self.assertRaises(audit.AuditError):
            audit.decode(b"not json")


class Cli(Base):
    def run_cli(self, *argv):
        buf = io.StringIO()
        with mock.patch.dict(audit.PINS, LIVE_PINS, clear=True), contextlib.redirect_stdout(buf):
            code = audit.main(list(argv))
        return code, buf.getvalue()

    def test_pass_exit_zero_and_report_written_outside_stage(self):
        stage, ctx = self.build()
        base = write_baseline(self.root)
        canonical = write_baseline_canonical(self.root, ctx)
        report = self.root / "out" / "report.json"
        report.parent.mkdir()
        code, out = self.run_cli("--stage", str(stage), "--repo", str(REPO), "--baseline-archive", str(base),
                                 "--baseline-canonical", str(canonical), "--expected-count", str(N_CUSTOMER),
                                 "--now", NOW.isoformat(), "--report", str(report))
        self.assertEqual(code, 0, out)
        doc = json.loads(report.read_text())
        self.assertEqual(doc["verdict"], "BULK_AUDIT_PASS")
        self.assertEqual(doc["blocking"], [])

    def test_report_inside_stage_is_refused(self):
        stage, _ = self.build()
        code, _ = self.run_cli("--stage", str(stage), "--repo", str(REPO), "--report", str(stage / "report.json"))
        self.assertEqual(code, 2)
        self.assertFalse((stage / "report.json").exists())

    def test_existing_report_is_never_overwritten(self):
        stage, _ = self.build()
        existing = self.root / "report.json"
        existing.write_text("keep")
        code, _ = self.run_cli("--stage", str(stage), "--repo", str(REPO), "--report", str(existing))
        self.assertEqual(code, 2)
        self.assertEqual(existing.read_text(), "keep")

    def test_failure_exit_one_lists_blocking_checks(self):
        stage, _ = self.build()
        (stage / "extra.txt").write_text("x")
        code, out = self.run_cli("--stage", str(stage), "--repo", str(REPO), "--expected-count", str(N_CUSTOMER),
                                 "--now", NOW.isoformat())
        self.assertEqual(code, 1)
        self.assertIn("A03_RECEIPT_FILES", json.loads(out)["blocking"])

    def test_invalid_now_is_a_usage_error(self):
        stage, _ = self.build()
        code, _ = self.run_cli("--stage", str(stage), "--repo", str(REPO), "--now", "garbage")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
