#!/usr/bin/env python3
"""Independent, READ-ONLY audit of a private bulk release candidate (seven public objects).

Purpose. The certified host chain (candidate_verify / protected admission) only understands a
one-record swap per cycle. A bulk recovery release (hundreds of replaced rows) therefore needs an
independent check that does not share code or authorship with the generator. This tool recomputes
what it can from the hash-verified SOURCE files and the PINNED repo policy, and fails closed.

What it never does: write to the stage, touch the network, run subprocesses, publish, hold or read a
credential, change authority, or clear a claim. The only file it may create is --report FILE
(refused if it is inside the stage or already exists).

Reuse, not re-implementation. Policy decisions come from scripts/tlp_policy.py, KEV rows from
scripts/cisa_kev_projection.py, severity/CVSS arithmetic from scripts/severity_epss_truth.py and
freshness from scripts/public_freshness_contract.py. Those files are loaded from bytes whose SHA-256
matches PINS below; any drift refuses to run. Update PINS in the same reviewed change that changes a
pinned file.

Exit codes: 0 PASS; 1 at least one FAIL; 3 no FAIL but something could not be verified; 2 usage/IO.
"""
from __future__ import annotations

import argparse
import collections
import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import sys
import types
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

VERSION = "1.3.1"
UTC = dt.timezone.utc
OBJECTS = ("archive", "canonical", "latest_pro", "top10", "apex", "manifest", "latest")
CUSTOMER_OBJECTS = ("canonical", "latest", "latest_pro")
PUBLIC_MARKING_SCOPE = ("canonical", "latest", "latest_pro", "top10", "apex", "manifest")
ID_RE = re.compile(r"intel--[0-9a-f]{16}")
FEED_SOURCES = ("NIST NVD", "CISA KEV")
TLP_FIELDS = ("tlp", "tlp_assignment")
OLD_KEV_FEED = "cisa_kev_metadata_v1"
# An existing archive row may only change through an upstream NVD revision refresh. Anything else (title, description,
# source, kev flags, tlp, ...) would rewrite published history and is refused.
REVISION_FIELDS = frozenset({"content_hash", "source_modified_at", "retrieval_timestamp", "cvss_score", "cvss_version",
                             "cvss_vector", "cvss_severity", "metric_validation", "severity", "vuln_status"})
# RAW upstream NVD fields: covered by content_hash (sha256 of the canonical NVD record, reproduced by A17B), so a change
# to any of them must come with a new content_hash. `severity`, `cvss_severity` and `metric_validation` are DERIVED by
# the platform from those fields (severity_epss_truth / the projection validator); they may change when the platform's
# derivation rule changes (e.g. verified bands newly allowed in projections) without the NVD record changing, and stay
# bound by the policy decision that every added or changed row must pass.
CONTENT_FIELDS = frozenset({"source_modified_at", "cvss_score", "cvss_version", "cvss_vector", "vuln_status"})
MAX_OBJECT_BYTES = 128 * 1024 ** 2

# SHA-256 of the pinned repo files at main 3b80349bf (the bytes the 88U candidate was built against).
PINS = {
    "scripts/tlp_policy.py": "9c48e9c856687d382bed5d6e7fa751a0f1d70d53a24c4b2cad5e514fcffe3196",
    "scripts/cisa_kev_projection.py": "be5e92cf1d88b1925e8eb49cb64b06610590a7eb504c4ed531f4192dd86d32a6",
    "scripts/severity_epss_truth.py": "183b4d96dc35cd5479d81e5613cebd431030eb8be72f9eec87416b12d61f38e2",
    "scripts/public_freshness_contract.py": "d9daca547eb49a45eead257343a3653b56f7468c11cd3e5c3f070f41ad3b22b9",
    "config/tlp_publication_policy.json": "3cc89d80efefe0638949ce6139e6ae389646a6f01df288cfd45fdae29d7a1738",
    "config/public_freshness_contract.json": "a67c6f8f7a01db83bf22f7d6b3cf7d197cf2d317f455ae6a0bd175836e878b02",
}

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r'"(?:api[_-]?key|secret|password|access[_-]?token|private[_-]?key)"\s*:\s*"[^"]{12,}"', re.I),
)


class AuditError(ValueError):
    """A refusal to continue (unsafe path, unreadable input, pin drift)."""


# ----------------------------------------------------------------------------- primitives
def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def canon(v: Any) -> bytes:
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _pairs(items: List[tuple]) -> Dict[str, Any]:
    d = dict(items)
    if len(d) != len(items):
        raise AuditError("DUPLICATE_JSON_KEY")
    return d


def _reject(_name: str) -> Any:
    raise AuditError("NONFINITE_JSON_NUMBER")


def decode(b: bytes) -> Any:
    try:
        return json.loads(b.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_reject)
    except (UnicodeDecodeError, ValueError) as exc:
        if isinstance(exc, AuditError):
            raise
        raise AuditError("INVALID_JSON") from exc


def safe_path(p: Path) -> None:
    """Refuse symlinks / Windows reparse points anywhere on the path."""
    for q in (p, *p.parents):
        st = q.lstat()
        if q.is_symlink() or getattr(st, "st_file_attributes", 0) & 1024:
            raise AuditError("REPARSE_POINT_HOLD:" + q.name)


def read_file(p: Path, cap: int = MAX_OBJECT_BYTES) -> bytes:
    safe_path(p)
    if not p.is_file():
        raise AuditError("FILE_MISSING:" + p.name)
    with p.open("rb") as f:
        b = f.read(cap + 1)
    if not 0 < len(b) <= cap:
        raise AuditError("FILE_SIZE_HOLD:" + p.name)
    return b


def to_utc(s: Any) -> Optional[dt.datetime]:
    if not isinstance(s, str):
        return None
    try:
        d = dt.datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return (d if d.tzinfo else d.replace(tzinfo=UTC)).astimezone(UTC)


def find_rows(obj: Any) -> Tuple[Optional[str], Optional[List[Dict[str, Any]]]]:
    """Locate the main list of id-bearing records inside an object (top level or up to 3 levels down)."""
    best: Tuple[Optional[str], Optional[List[Dict[str, Any]]]] = (None, None)

    def good(v: Any) -> bool:
        if not isinstance(v, list) or not v:
            return False
        sample = v[:50]
        return all(isinstance(x, dict) for x in sample) and sum("id" in x for x in sample) >= max(1, int(len(sample) * 0.9))

    def walk(v: Any, path: str, depth: int) -> None:
        nonlocal best
        if good(v):
            if best[1] is None or len(v) > len(best[1]):
                best = (path or "$", v)
            return
        if isinstance(v, dict) and depth < 3:
            for k, x in v.items():
                walk(x, f"{path}.{k}" if path else str(k), depth + 1)

    walk(obj, "", 0)
    return best


@contextlib.contextmanager
def _scoped_modules(mods: Dict[str, types.ModuleType]):
    saved = {k: sys.modules.get(k) for k in mods}
    sys.modules.update(mods)
    try:
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


def load_pinned_modules(repo: Path) -> Tuple[Dict[str, types.ModuleType], Dict[str, Any], Dict[str, Any]]:
    """Execute the pinned repo modules from hash-verified bytes; return (modules, policy, freshness contract)."""
    sources: Dict[str, bytes] = {}
    drift = []
    for rel, pin in PINS.items():
        raw = read_file(repo / rel, 8 * 1024 ** 2)
        sources[rel] = raw
        if sha(raw) != pin:
            drift.append(rel)
    if drift:
        raise AuditError("PIN_DRIFT:" + ",".join(drift))
    os.environ.pop("MAX_PUBLIC_MANIFEST_AGE_HOURS", None)  # the contract file is the only authority
    mods: Dict[str, types.ModuleType] = {}
    for name in ("tlp_policy", "cisa_kev_projection", "severity_epss_truth", "public_freshness_contract"):
        rel = "scripts/%s.py" % name
        m = types.ModuleType(name)
        m.__file__ = str(repo / rel)
        mods[name] = m

    # severity_epss_truth imports a sibling network helper at module load (used only by its EPSS fetch, which the
    # audit never calls). Provide a stub so a minimal extract loads AND the no-network guarantee is enforced.
    def _no_network(*_a: Any, **_k: Any) -> Any:
        raise AuditError("NETWORK_DISABLED_IN_AUDIT")

    stub = types.ModuleType("cdb_safe_http")
    stub.safe_urlopen = _no_network  # type: ignore[attr-defined]
    scope = dict(mods, cdb_safe_http=stub)
    with _scoped_modules(scope):
        for name in ("tlp_policy", "cisa_kev_projection", "severity_epss_truth", "public_freshness_contract"):
            rel = "scripts/%s.py" % name
            exec(compile(sources[rel], str(repo / rel), "exec"), mods[name].__dict__)
    policy = mods["tlp_policy"].load_policy(repo / "config/tlp_publication_policy.json")
    contract = decode(sources["config/public_freshness_contract.json"])
    return mods, policy, contract


# ----------------------------------------------------------------------------- report
class Report:
    def __init__(self) -> None:
        self.checks: List[Dict[str, Any]] = []
        self.info: Dict[str, Any] = {}

    def add(self, cid: str, status: str, summary: str, **detail: Any) -> None:
        row: Dict[str, Any] = {"id": cid, "status": status, "summary": summary}
        if detail:
            row["detail"] = detail
        self.checks.append(row)

    def verdict(self) -> str:
        states = {c["status"] for c in self.checks}
        if "FAIL" in states:
            return "BULK_AUDIT_FAIL"
        if "UNVERIFIED" in states:
            return "BULK_AUDIT_UNVERIFIED"
        return "BULK_AUDIT_PASS"

    def exit_code(self) -> int:
        return {"BULK_AUDIT_PASS": 0, "BULK_AUDIT_FAIL": 1, "BULK_AUDIT_UNVERIFIED": 3}[self.verdict()]


def _first(items: Iterable[Any], n: int = 5) -> List[Any]:
    out = []
    for x in items:
        out.append(x)
        if len(out) >= n:
            break
    return out


# ----------------------------------------------------------------------------- checks
def check_receipt(rep: Report, stage: Path, expected_sha: Optional[str] = None) -> Optional[Dict[str, Any]]:
    try:
        raw_receipt = read_file(stage / "receipt.json", 4 * 1024 ** 2)
        receipt = decode(raw_receipt)
    except AuditError as exc:
        rep.add("A03_RECEIPT_FILES", "FAIL", "receipt.json unreadable: %s" % exc)
        return None
    files = receipt.get("files") if isinstance(receipt, dict) else None
    if not isinstance(files, dict) or not files:
        rep.add("A03_RECEIPT_FILES", "FAIL", "receipt has no files map")
        return None
    problems = []
    for name, meta in files.items():
        try:
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", name):
                raise AuditError("BAD_NAME")
            b = read_file(stage / name)
            if not (isinstance(meta, dict) and sha(b) == meta.get("sha256") and len(b) == meta.get("bytes")):
                problems.append("MISMATCH:" + name)
        except AuditError as exc:
            problems.append("%s:%s" % (exc, name))
    present = {p.name for p in stage.iterdir() if p.is_file()}
    unlisted = sorted(present - set(files) - {"receipt.json"})
    if unlisted:
        problems.append("UNLISTED:" + ",".join(unlisted))
    rep.add("A03_RECEIPT_FILES", "FAIL" if problems else "PASS",
            "%d files checked against the receipt; %d problem(s)" % (len(files), len(problems)), problems=problems[:20])
    # The receipt digest. Two real-world shapes: (a) the file embeds `receipt_sha256` (digest of the canonical body
    # without that field); (b) the generator prints the digest on its console and the file carries none (the 88U
    # receipt). For (b) the operator supplies the printed digest with --expected-receipt-sha256.
    digests = {"file_bytes": sha(raw_receipt), "canonical_json": sha(canon(receipt))}
    rep.info["receipt_digests"] = digests
    claimed = receipt.get("receipt_sha256")
    if isinstance(claimed, str):
        body = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
        try:
            same = sha(canon(body)) == claimed
        except (TypeError, ValueError):
            same = False
        rep.add("A04_RECEIPT_SELF_HASH", "PASS" if same else "FAIL",
                "receipt_sha256 %s sha256(canonical receipt without that field)" % ("equals" if same else "does NOT equal"))
    elif expected_sha:
        which = [k for k, v in digests.items() if v == expected_sha]
        rep.add("A04_RECEIPT_SELF_HASH", "PASS" if which else "FAIL",
                "receipt matches the expected digest (%s)" % which[0] if which
                else "receipt digest does NOT match --expected-receipt-sha256", digests=digests)
    else:
        rep.add("A04_RECEIPT_SELF_HASH", "UNVERIFIED",
                "the receipt file carries no receipt_sha256; compare these digests with the one the generator printed "
                "(re-run with --expected-receipt-sha256)", digests=digests)
    clean = receipt.get("production_writes") == 0 and receipt.get("publication_authorized") is False
    rep.add("A05_RECEIPT_STATE", "PASS" if clean else "FAIL",
            "receipt records no production writes and no publication authorization" if clean
            else "receipt shows production writes or publication authorization on a private candidate",
            production_writes=receipt.get("production_writes"), publication_authorized=receipt.get("publication_authorized"))
    return receipt


def load_objects(rep: Report, stage: Path) -> Dict[str, Any]:
    docs: Dict[str, Any] = {}
    problems, digests, shapes = [], {}, {}
    for n in OBJECTS:
        try:
            b = read_file(stage / ("private-%s.json" % n))
            digests[n] = {"sha256": sha(b), "bytes": len(b)}
            docs[n] = decode(b)
            path, rows = find_rows(docs[n])
            shapes[n] = {"top_level": type(docs[n]).__name__,
                         "keys": sorted(docs[n])[:25] if isinstance(docs[n], dict) else None,
                         "row_path": path, "rows": len(rows) if rows else 0,
                         "row_keys": sorted(rows[0])[:12] if rows else None}
        except AuditError as exc:
            problems.append("%s:%s" % (n, exc))
    rep.info["object_digests"] = digests
    rep.info["object_shapes"] = shapes
    rep.add("A10_OBJECT_SET", "FAIL" if problems else "PASS",
            "all seven objects present and strict JSON" if not problems else "object problem(s)", problems=problems)
    return docs


def rows_of(docs: Dict[str, Any], name: str) -> List[Dict[str, Any]]:
    if name not in docs:
        return []
    return find_rows(docs[name])[1] or []


def index_rows(rows: List[Dict[str, Any]]) -> Tuple[Dict[str, Dict[str, Any]], List[str]]:
    seen: Dict[str, Dict[str, Any]] = {}
    dupes: List[str] = []
    for r in rows:
        i = r.get("id")
        if i in seen:
            dupes.append(str(i))
        seen[i] = r
    return seen, dupes


def check_roster(rep: Report, docs: Dict[str, Any], expected: int) -> Dict[str, Dict[str, Any]]:
    idx: Dict[str, Dict[str, Dict[str, Any]]] = {}
    problems = []
    for n in CUSTOMER_OBJECTS:
        rows = rows_of(docs, n)
        d, dupes = index_rows(rows)
        idx[n] = d
        if len(rows) != expected:
            problems.append("%s rows %d != %d" % (n, len(rows), expected))
        if dupes:
            problems.append("%s duplicate ids %s" % (n, _first(dupes)))
        bad = [i for i in d if not (isinstance(i, str) and ID_RE.fullmatch(i))]
        if bad:
            problems.append("%s invalid ids %s" % (n, _first(bad)))
        container = docs.get(n)
        if isinstance(container, dict) and "count" in container and container["count"] != len(rows):
            problems.append("%s count field %r != %d" % (n, container["count"], len(rows)))
    sets = [set(idx[n]) for n in CUSTOMER_OBJECTS]
    if not (sets[0] == sets[1] == sets[2]):
        problems.append("customer objects do not carry the same id set")
    cves = [r.get("cve_id") for r in rows_of(docs, "canonical")]
    if len(set(cves)) != len(cves) or any(c is None for c in cves):
        problems.append("canonical cve_id missing or duplicated")
    rep.add("A12_ROSTER", "FAIL" if problems else "PASS",
            "%d unique customer rows, identical across canonical/latest/latest_pro" % expected if not problems
            else "roster problem(s)", problems=problems[:20])
    roster = set(idx["canonical"])
    sub = []
    for n in ("top10", "apex"):
        ids = {r.get("id") for r in rows_of(docs, n)}
        extra = sorted(i for i in ids if i not in roster)
        sub.append((n, len(ids), extra))
    hard = [s for s in sub if s[0] == "top10" and s[2]]
    soft = [s for s in sub if s[0] == "apex" and s[2]]
    if hard:
        rep.add("A13_TOP10_APEX_SUBSET", "FAIL", "top10 carries ids outside the roster", extra=_first(hard[0][2]))
    elif soft:
        rep.add("A13_TOP10_APEX_SUBSET", "UNVERIFIED", "apex carries ids outside the roster", extra=_first(soft[0][2]))
    else:
        rep.add("A13_TOP10_APEX_SUBSET", "PASS", "top10 and apex ids are all in the roster")
    return idx["canonical"]


def check_projection(rep: Report, tlp: Any, policy: Dict[str, Any], canonical: Dict[str, Dict[str, Any]],
                     archive: Dict[str, Dict[str, Any]]) -> None:
    bad: List[Dict[str, Any]] = []
    for i, row in canonical.items():
        why = None
        stripped = {k: v for k, v in row.items() if k not in TLP_FIELDS}
        if row.get("source") not in FEED_SOURCES:
            why = "SOURCE_NOT_APPROVED_PROJECTION"
        else:
            d = tlp.publication_decision(stripped, policy)
            if not (d["allowed"] and d["assignment"] == "policy_first_party_public_source"):
                fields = getattr(tlp, "_CISA_KEV_FIELDS" if row.get("source") == "CISA KEV" else "_NVD_METADATA_FIELDS", None)
                why = "POLICY_DENIED:" + d["reason_code"]
                if fields is not None:
                    extra, missing = sorted(set(stripped) - set(fields)), sorted(set(fields) - set(stripped))
                    if extra or missing:
                        why += " extra=%s missing=%s" % (extra[:6], missing[:6])
            elif tlp.materialize_nvd_public_classification(stripped, policy) != row:
                why = "MATERIALIZATION_MISMATCH"
            elif i not in archive or canon(archive[i]) != canon(row):
                why = "CANONICAL_ARCHIVE_MISMATCH"
        if why:
            bad.append({"id": i, "why": why})
    rep.add("A14_PROJECTION_TLP", "FAIL" if bad else "PASS",
            "every canonical row is a schema-exact approved projection (+tlp) identical to its archive row" if not bad
            else "%d row(s) fail the projection/TLP rule" % len(bad), failures=bad[:10])


def check_severity(rep: Report, truth: Any, docs: Dict[str, Any], canonical: Dict[str, Dict[str, Any]]) -> None:
    bad: List[str] = []
    for i, r in canonical.items():
        score, vec, sev = r.get("cvss_score"), r.get("cvss_vector"), r.get("severity")
        if r.get("source") == "CISA KEV":
            if sev is not None or score is not None:
                bad.append("%s: KEV row carries a metric/severity" % i)
        elif score is None:
            if sev is not None or vec is not None:
                bad.append("%s: unscored row carries severity/vector" % i)
        else:
            computed = truth.cvss3_base_score(vec or "")
            if isinstance(score, bool) or computed is None or abs(computed - float(score)) > 0.05:
                bad.append("%s: score does not equal its vector's base score" % i)
            elif sev != truth.cvss_rating(float(score)):
                bad.append("%s: severity %r is not the verified band" % (i, sev))
    for tier in ("latest", "latest_pro"):
        tier_idx, _ = index_rows(rows_of(docs, tier))
        for i, r in canonical.items():
            t = tier_idx.get(i, {})
            if t.get("severity") != r.get("severity") or t.get("cvss_score") != r.get("cvss_score"):
                bad.append("%s: %s severity/score differs from canonical" % (i, tier))
    rep.add("A15_SEVERITY", "FAIL" if bad else "PASS",
            "severity is exactly the verified CVSS band everywhere; unscored and KEV rows are unrated" if not bad
            else "%d severity problem(s)" % len(bad), failures=bad[:10])


def nvd_index(stage: Path, receipt: Dict[str, Any]) -> Tuple[Dict[str, Tuple[Dict[str, Any], Dict[str, Any]]], List[str]]:
    out: Dict[str, Tuple[Dict[str, Any], Dict[str, Any]]] = {}
    problems: List[str] = []
    for name in sorted(n for n in receipt.get("files", {}) if re.fullmatch(r"nvd-[0-9]{2}\.json", n)):
        try:
            page = decode(read_file(stage / name))
        except AuditError as exc:
            problems.append("%s:%s" % (name, exc))
            continue
        entries = page.get("vulnerabilities") if isinstance(page, dict) else page
        for e in entries if isinstance(entries, list) else []:
            cve = e.get("cve") if isinstance(e, dict) and isinstance(e.get("cve"), dict) else e
            cid = cve.get("id") if isinstance(cve, dict) else None
            if not isinstance(cid, str):
                continue
            if cid in out and canon(out[cid][1]) != canon(cve):
                problems.append("CONFLICTING_DUPLICATE:" + cid)
            out[cid] = (e if isinstance(e, dict) and "cve" in e else {"cve": cve}, cve)
    return out, problems


def check_nvd_facts(rep: Report, stage: Path, receipt: Dict[str, Any], canonical: Dict[str, Dict[str, Any]]) -> Dict[str, str]:
    raw_by_cve, problems = nvd_index(stage, receipt)
    statuses = {c: cve.get("vulnStatus") for c, (_, cve) in raw_by_cve.items()}
    rows = [r for r in canonical.values() if r.get("source") == "NIST NVD"]
    if not raw_by_cve:
        rep.add("A17_NVD_FACTS", "UNVERIFIED", "no NVD source pages available to recompute facts from", problems=problems)
        return statuses
    stats = collections.Counter()
    samples: List[str] = []
    scheme_hits = collections.Counter()
    for r in rows:
        c = r.get("cve_id")
        hit = raw_by_cve.get(c)
        if hit is None:
            stats["not_found"] += 1
            samples.append("%s: no captured NVD record" % c)
            continue
        entry, cve = hit
        for label, digest in (("canon(cve)", sha(canon(cve))), ("canon(entry)", sha(canon(entry)))):
            if r.get("content_hash") == digest:
                scheme_hits[label] += 1
        for field, rawkey in (("published_at", "published"), ("source_modified_at", "lastModified")):
            a, b = to_utc(r.get(field)), to_utc(cve.get(rawkey))
            if a is None or b is None or a != b:
                stats["time_mismatch"] += 1
                samples.append("%s: %s differs from source" % (c, field))
        if r.get("vuln_status") != cve.get("vulnStatus"):
            stats["status_mismatch"] += 1
            samples.append("%s: vuln_status differs from source" % c)
        if r.get("cvss_score") is not None:
            metrics = (cve.get("metrics") or {}).get("cvssMetricV31") or []
            ok = any(isinstance(m, dict) and (m.get("cvssData") or {}).get("vectorString") == r.get("cvss_vector")
                     and (m.get("cvssData") or {}).get("baseScore") == r.get("cvss_score") for m in metrics)
            if not ok:
                stats["cvss_mismatch"] += 1
                samples.append("%s: CVSS v3.1 vector/score not found in the source record" % c)
    hard = {k: v for k, v in stats.items() if v}
    rep.add("A17_NVD_FACTS", "FAIL" if hard or problems else "PASS",
            "%d NVD rows recomputed against the captured source pages" % len(rows) if not (hard or problems)
            else "NVD fact problem(s)", counts=hard, problems=problems[:10], failures=samples[:10])
    best = scheme_hits.most_common(1)
    if rows and best and best[0][1] == len(rows):
        rep.add("A17B_NVD_CONTENT_HASH", "PASS", "content_hash reproduced for every NVD row as sha256 of %s" % best[0][0])
    elif rows and best:
        rep.add("A17B_NVD_CONTENT_HASH", "FAIL", "content_hash reproduced for only %d of %d NVD rows" % (best[0][1], len(rows)))
    else:
        rep.add("A17B_NVD_CONTENT_HASH", "UNVERIFIED",
                "content_hash scheme could not be reproduced (the generator may canonicalise differently)")
    return statuses


def check_kev(rep: Report, mods: Dict[str, Any], stage: Path, receipt: Dict[str, Any],
              canonical: Dict[str, Dict[str, Any]], statuses: Dict[str, str]) -> None:
    kev, tlp = mods["cisa_kev_projection"], mods["tlp_policy"]
    rows = {r["cve_id"]: r for r in canonical.values() if r.get("source") == "CISA KEV"}
    try:
        raw = read_file(stage / "kev-current.json")
        catalogue = kev.load_catalogue(raw, sha(raw))
    except (AuditError, kev.KevSourceError) as exc:
        rep.add("A16_KEV", "FAIL", "cannot load the captured KEV catalogue: %s" % exc)
        return
    problems: List[str] = []
    unverified_lifecycle = []
    facts = {f.get("cve"): f for f in receipt.get("kev_facts", []) if isinstance(f, dict)}
    if facts and set(facts) != set(rows):
        problems.append("KEV rows %s differ from the receipt's kev_facts %s" % (sorted(rows), sorted(facts)))
    scheme_ok = 0
    for cve, row in rows.items():
        status = statuses.get(cve)
        if status is None:
            unverified_lifecycle.append(cve)
            status = "Analyzed"
        stripped = {k: v for k, v in row.items() if k not in TLP_FIELDS}
        try:
            expected = kev.build_projection(catalogue, cve, row.get("retrieval_timestamp"), nvd_vuln_status=status)
        except kev.KevSourceError as exc:
            problems.append("%s: %s" % (cve, exc))
            continue
        if stripped != expected:
            problems.append("%s: row differs from the projection rebuilt from the raw catalogue" % cve)
        if row.get("kev") is not True or row.get("kev_present") is not True:
            problems.append("%s: kev flags are not boolean true" % cve)
        if row.get("kev_catalogue_sha256") != sha(raw):
            problems.append("%s: kev_catalogue_sha256 is not the captured catalogue" % cve)
        if cve in facts and facts[cve].get("projection_sha256") == kev.canonical_sha256(expected):
            scheme_ok += 1
    rep.add("A16_KEV", "FAIL" if problems else "PASS",
            "%d KEV rows rebuilt byte-for-byte from the raw catalogue with the pinned builder" % len(rows) if not problems
            else "KEV problem(s)", problems=problems[:10], catalogue_version=catalogue["version"])
    if unverified_lifecycle:
        rep.add("A16B_KEV_NVD_LIFECYCLE", "UNVERIFIED",
                "no captured NVD record to confirm the lifecycle state of: %s" % ", ".join(sorted(unverified_lifecycle)))
    if facts and rows:
        rep.add("A16C_KEV_RECEIPT_DIGESTS", "PASS" if scheme_ok == len(rows) else "UNVERIFIED",
                "receipt projection_sha256 matched the rebuilt projection for %d of %d rows" % (scheme_ok, len(rows)))


def archive_detail(rep: Report, tlp: Any, policy: Dict[str, Any], base: Dict[str, Dict[str, Any]],
                   arch: Dict[str, Dict[str, Any]], roster: Dict[str, Dict[str, Any]]) -> None:
    """What the archive additions and changes actually are (facts for the owner; never a verdict by itself)."""
    only = sorted((set(arch) - set(base)) - set(roster))
    changed = [i for i, r in base.items() if i in arch and canon(arch[i]) != canon(r)]
    fields: collections.Counter = collections.Counter()
    transitions: collections.Counter = collections.Counter()
    for i in changed:
        old, new = base[i], arch[i]
        for k in set(old) | set(new):
            if old.get(k) != new.get(k):
                fields[k] += 1
        transitions["%s -> %s" % (old.get("publication_state"), new.get("publication_state"))] += 1

    def decisions(ids: Iterable[str]) -> Dict[str, int]:
        c: collections.Counter = collections.Counter()
        for i in ids:
            stripped = {k: v for k, v in arch[i].items() if k not in TLP_FIELDS}
            d = tlp.publication_decision(stripped, policy)
            c["allowed" if d["allowed"] else "denied:" + d["reason_code"]] += 1
        return dict(c)

    detail = {
        "archive_only_rows": len(only),
        "archive_only_by_source": dict(collections.Counter(str(arch[i].get("source") or arch[i].get("feed_source")) for i in only).most_common(10)),
        "archive_only_by_publication_state": dict(collections.Counter(str(arch[i].get("publication_state")) for i in only)),
        "archive_only_policy_decisions": decisions(only),
        "changed_rows": len(changed),
        "changed_fields": dict(fields.most_common(20)),
        "changed_publication_state_transitions": dict(transitions),
        "changed_policy_decisions": decisions(changed),
    }
    rep.info["archive_delta_detail"] = detail
    violations: List[str] = []
    no_hash_change: collections.Counter = collections.Counter()
    for i in only:
        r = arch[i]
        if r.get("source") not in FEED_SOURCES:
            violations.append("%s: archive-only row is not an approved NVD/KEV projection (source=%r)" % (i, r.get("source")))
    for k, n in detail["archive_only_policy_decisions"].items():
        if k != "allowed":
            violations.append("%d archive-only row(s) denied by policy (%s)" % (n, k))
    for k, n in detail["changed_policy_decisions"].items():
        if k != "allowed":
            violations.append("%d changed row(s) denied by policy (%s)" % (n, k))
    for i in changed:
        old, new = base[i], arch[i]
        diff = {k for k in set(old) | set(new) if old.get(k) != new.get(k)}
        if diff - REVISION_FIELDS:
            violations.append("%s: non-revision field(s) changed %s" % (i, sorted(diff - REVISION_FIELDS)[:5]))
        for k in ("source_modified_at", "retrieval_timestamp"):
            a, b = to_utc(old.get(k)), to_utc(new.get(k))
            if a is not None and b is not None and b < a:
                violations.append("%s: %s moved backwards" % (i, k))
        if "content_hash" not in diff:
            no_hash_change["+".join(sorted(diff))] += 1
        if diff & CONTENT_FIELDS and "content_hash" not in diff:
            violations.append("%s: raw NVD field(s) %s changed but content_hash did not" % (i, sorted(diff & CONTENT_FIELDS)))
    detail["changed_without_content_hash_fieldsets"] = dict(no_hash_change.most_common(10))
    rep.add("A18E_ARCHIVE_REVISION_RULES", "FAIL" if violations else "PASS",
            "archive history changed only by NVD revision refresh (allowed fields, forward timestamps, content_hash moves "
            "with raw NVD content); additions are policy-allowed approved projections" if not violations
            else "%d archive revision rule violation(s)" % len(violations), violations=violations[:15])
    rep.add("A18D_ARCHIVE_DELTA_DETAIL", "PASS",
            "%d archive-only additions and %d changed rows characterised (see archive_delta_detail; this is information, "
            "not a certification of archive integration)" % (len(only), len(changed)))


def check_archive(rep: Report, docs: Dict[str, Any], receipt: Dict[str, Any], roster: Dict[str, Dict[str, Any]],
                  baseline: Optional[Path], tlp: Any = None, policy: Optional[Dict[str, Any]] = None) -> Dict[str, Dict[str, Any]]:
    rows = rows_of(docs, "archive")
    arch, dupes = index_rows(rows)
    problems = []
    if dupes:
        problems.append("duplicate archive ids %s" % _first(dupes))
    missing = [i for i in roster if i not in arch]
    if missing:
        problems.append("roster ids missing from the archive %s" % _first(missing))
    final = ((receipt.get("last_mile") or {}).get("archive") or {}).get("final_count")
    if isinstance(final, int) and final != len(rows):
        problems.append("archive rows %d != receipt final_count %d" % (len(rows), final))
    status = "FAIL" if problems else "PASS"
    summary = "archive ids unique, contains the roster" + ("" if isinstance(final, int) else " (receipt carries no final_count)")
    rep.add("A18_ARCHIVE", status, summary if not problems else "archive problem(s)", problems=problems[:10], rows=len(rows))
    if baseline is None:
        rep.add("A18B_ARCHIVE_PRESERVATION", "UNVERIFIED", "no --baseline-archive supplied; history preservation not checked")
        return arch
    try:
        base_rows = find_rows(decode(read_file(baseline)))[1] or []
    except AuditError as exc:
        rep.add("A18B_ARCHIVE_PRESERVATION", "FAIL", "baseline archive unreadable: %s" % exc)
        return arch
    base, _ = index_rows(base_rows)
    old_kev = {i for i, r in base.items() if r.get("feed_source") == OLD_KEV_FEED}
    lost = sorted(i for i in base if i not in arch and i not in old_kev)
    changed = sum(1 for i, r in base.items() if i in arch and canon(arch[i]) != canon(r))
    added = set(arch) - set(base)
    rep.info["archive_delta"] = {
        "baseline_rows": len(base), "candidate_rows": len(arch), "added_total": len(added),
        "added_customer_rows": len(added & set(roster)), "added_archive_only_rows": len(added - set(roster)),
        "removed_rows": len(set(base) - set(arch)), "changed_rows": changed}
    rep.add("A18B_ARCHIVE_PRESERVATION", "FAIL" if lost else "PASS",
            "no baseline archive row was dropped (other than the %d legacy KEV rows being replaced)" % len(old_kev) if not lost
            else "%d baseline archive row(s) are missing from the candidate" % len(lost),
            lost=lost[:10], baseline_rows=len(base), changed_rows=changed, legacy_kev_rows=len(old_kev))
    if tlp is not None and policy is not None:
        archive_detail(rep, tlp, policy, base, arch, roster)
    return arch


def check_customer_delta(rep: Report, roster: Dict[str, Dict[str, Any]], baseline: Optional[Path]) -> None:
    """The exact n a bulk plan contract must express: new, retained and displaced customer rows."""
    if baseline is None:
        rep.add("A18C_CUSTOMER_DELTA", "UNVERIFIED", "no --baseline-canonical supplied; customer delta not computed")
        return
    try:
        base_rows = find_rows(decode(read_file(baseline)))[1] or []
    except AuditError as exc:
        rep.add("A18C_CUSTOMER_DELTA", "FAIL", "baseline canonical unreadable: %s" % exc)
        return
    base, dupes = index_rows(base_rows)
    new, kept, displaced = set(roster) - set(base), set(roster) & set(base), set(base) - set(roster)
    delta = {"baseline_rows": len(base), "candidate_rows": len(roster), "new_customer_rows": len(new),
             "retained_customer_rows": len(kept), "displaced_customer_rows": len(displaced)}
    rep.info["customer_delta"] = delta
    ok = not dupes and len(new) == len(displaced) and len(kept) + len(new) == len(roster)
    rep.add("A18C_CUSTOMER_DELTA", "PASS" if ok else "FAIL",
            "customer slots preserved: %d new = %d displaced, %d retained" % (len(new), len(displaced), len(kept)) if ok
            else "customer delta is inconsistent", **delta)


def check_coverage(rep: Report, receipt: Dict[str, Any], canonical: Dict[str, Dict[str, Any]]) -> None:
    rows = list(canonical.values())
    got = {
        "records": len(rows),
        "report_links": sum(1 for r in rows if r.get("report_url")),
        "pdf_links": sum(1 for r in rows if r.get("pdf_url")),
        "detection_ready": sum(1 for r in rows if any(r.get(k) for k in ("sigma_rule", "kql_query", "suricata_rule"))),
        "scored_cvss": sum(1 for r in rows if r.get("cvss_score") is not None),
        "high_critical": sum(1 for r in rows if r.get("severity") in ("HIGH", "CRITICAL")),
        "sources": dict(collections.Counter(r.get("source") for r in rows)),
    }
    rep.info["recomputed_coverage"] = got
    claimed = ((receipt.get("coverage") or {}).get("rehearsal"))
    if not isinstance(claimed, dict):
        rep.add("A19_COVERAGE", "UNVERIFIED", "receipt carries no coverage figures to compare with")
        return
    diff = {k: {"receipt": claimed.get(k), "recomputed": v} for k, v in got.items() if claimed.get(k) != v}
    rep.add("A19_COVERAGE", "FAIL" if diff else "PASS",
            "recomputed coverage equals the receipt's rehearsal figures" if not diff else "coverage differs from the receipt",
            differences=diff)


def check_freshness(rep: Report, mods: Dict[str, Any], contract: Dict[str, Any], docs: Dict[str, Any],
                    receipt: Dict[str, Any], now: dt.datetime) -> None:
    fc = mods["public_freshness_contract"]
    limit = contract["max_public_manifest_age_hours"]
    states, stamps = {}, set()
    for n in PUBLIC_MARKING_SCOPE + ("archive",):
        c = docs.get(n)
        if isinstance(c, dict) and "generated_at" in c:
            res = fc.classify_manifest_freshness(c["generated_at"], now, limit)
            states[n] = {"state": res["state"], "age_seconds": res["age_seconds"], "generated_at": c["generated_at"]}
            stamps.add(c["generated_at"])
    if not states:
        rep.add("A20_FRESHNESS", "FAIL", "no object carries generated_at")
        return
    not_fresh = {n: s for n, s in states.items() if s["state"] != fc.FRESH}
    ages = [s["age_seconds"] for s in states.values() if s["age_seconds"] is not None]
    headroom = int(limit * 3600 - max(ages)) if ages else None
    rep.info["freshness"] = {"limit_hours": limit, "headroom_seconds": headroom, "objects": states}
    rep.add("A20_FRESHNESS", "FAIL" if not_fresh else "PASS",
            "every object is fresh under the %sh contract (headroom %ss)" % (limit, headroom) if not not_fresh
            else "object(s) not fresh under the contract; the candidate must be regenerated before release",
            not_fresh=not_fresh)
    sim = (receipt.get("generated") or {}).get("simulated_generation")
    if len(stamps) > 1:
        rep.add("A20B_GENERATION_STAMPS", "UNVERIFIED", "objects carry different generated_at values", stamps=sorted(stamps)[:6])
    elif sim and stamps and sim not in stamps:
        rep.add("A20B_GENERATION_STAMPS", "UNVERIFIED", "object stamp differs from the receipt's simulated_generation")
    else:
        rep.add("A20B_GENERATION_STAMPS", "PASS", "one consistent generation stamp across objects and receipt")


def check_markings_and_secrets(rep: Report, tlp: Any, stage: Path, docs: Dict[str, Any]) -> None:
    problems: List[str] = []

    def strings(v: Any) -> Iterable[str]:
        # VALUES only: the materialized rows legitimately carry keys named `tlp` / `tlp_assignment`.
        if isinstance(v, str):
            yield v
        elif isinstance(v, dict):
            for x in v.values():
                yield from strings(x)
        elif isinstance(v, list):
            for x in v:
                yield from strings(x)

    for n in PUBLIC_MARKING_SCOPE:
        for s in strings(docs.get(n)):
            if "TLP" in s.upper():
                toks = set(tlp.scan_tlp_tokens(s))
                if toks - {"TLP:CLEAR"}:
                    problems.append("%s carries marking(s) %s" % (n, sorted(toks - {"TLP:CLEAR"})))
                    break
    for n in OBJECTS:
        try:
            text = read_file(stage / ("private-%s.json" % n)).decode("utf-8", "replace")
        except AuditError:
            continue
        for pat in SECRET_PATTERNS:
            m = pat.search(text)
            if m:
                problems.append("%s matches a secret pattern (%s)" % (n, pat.pattern[:28]))
                break
    rep.add("A22_MARKINGS_SECRETS", "FAIL" if problems else "PASS",
            "no restricted TLP marking in public objects and no credential-shaped strings in any object" if not problems
            else "marking/secret problem(s)", problems=problems[:10])


# ----------------------------------------------------------------------------- driver
def audit(stage: Path, repo: Path, baseline: Optional[Path] = None, expected: int = 500,
          now: Optional[dt.datetime] = None, expected_receipt_sha: Optional[str] = None,
          baseline_canonical: Optional[Path] = None) -> Report:
    rep = Report()
    now = now or dt.datetime.now(UTC)
    rep.info.update({"tool": {"name": "bulk_candidate_audit", "version": VERSION,
                              "sha256": sha(Path(__file__).read_bytes())},
                     "stage": str(stage), "audited_at": now.isoformat(), "expected_customer_rows": expected,
                     "pins": PINS})
    try:
        safe_path(stage)
        if not stage.is_dir():
            raise AuditError("STAGE_NOT_A_DIRECTORY")
        rep.add("A01_STAGE_SAFE", "PASS", "stage path has no symlink or reparse point")
    except (AuditError, OSError) as exc:
        rep.add("A01_STAGE_SAFE", "FAIL", "unsafe stage path: %s" % exc)
        return rep
    try:
        mods, policy, contract = load_pinned_modules(repo)
        rep.add("A02_PINS", "PASS", "six pinned repo files verified and loaded from their verified bytes")
    except (AuditError, OSError) as exc:
        rep.add("A02_PINS", "FAIL", "pinned repo files unavailable or drifted: %s" % exc)
        return rep
    receipt = check_receipt(rep, stage, expected_receipt_sha)
    if receipt is None:
        return rep
    claimed_count = (receipt.get("generated") or {}).get("customer_count")
    if claimed_count is not None and claimed_count != expected:
        rep.add("A06_EXPECTED_COUNT", "FAIL", "receipt customer_count %r != expected %d" % (claimed_count, expected))
    docs = load_objects(rep, stage)
    if len(docs) != len(OBJECTS):
        return rep
    canonical = check_roster(rep, docs, expected)
    archive_rows = check_archive(rep, docs, receipt, canonical, baseline, mods["tlp_policy"], policy)
    check_customer_delta(rep, canonical, baseline_canonical)
    check_projection(rep, mods["tlp_policy"], policy, canonical, archive_rows)
    check_severity(rep, mods["severity_epss_truth"], docs, canonical)
    statuses = check_nvd_facts(rep, stage, receipt, canonical)
    check_kev(rep, mods, stage, receipt, canonical, statuses)
    check_coverage(rep, receipt, canonical)
    check_freshness(rep, mods, contract, docs, receipt, now)
    check_markings_and_secrets(rep, mods["tlp_policy"], stage, docs)
    return rep


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only bulk release candidate audit")
    ap.add_argument("--stage", required=True, type=Path)
    ap.add_argument("--repo", required=True, type=Path, help="checkout/extract holding the pinned scripts/ and config/")
    ap.add_argument("--baseline-archive", type=Path, default=None, help="the currently published archive object")
    ap.add_argument("--baseline-canonical", type=Path, default=None, help="the currently published canonical object")
    ap.add_argument("--expected-receipt-sha256", default=None,
                    help="the receipt digest the generator printed (needed when the receipt file embeds none)")
    ap.add_argument("--expected-count", type=int, default=500)
    ap.add_argument("--now", default=None, help="ISO-8601 UTC time to audit freshness against (tests)")
    ap.add_argument("--report", type=Path, default=None, help="write the JSON report here (new file, outside the stage)")
    args = ap.parse_args(argv)
    now = to_utc(args.now) if args.now else None
    if args.now and now is None:
        print("invalid --now", file=sys.stderr)
        return 2
    if args.expected_receipt_sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", args.expected_receipt_sha256):
        print("--expected-receipt-sha256 must be 64 lowercase hex characters", file=sys.stderr)
        return 2
    stage, repo = args.stage.resolve(strict=False), args.repo.resolve(strict=False)
    if args.report is not None:
        rp = args.report.resolve(strict=False)
        if stage in rp.parents or rp.exists():
            print("--report must be a new file outside the stage", file=sys.stderr)
            return 2
    try:
        rep = audit(stage, repo, args.baseline_archive, args.expected_count, now,
                    args.expected_receipt_sha256, args.baseline_canonical)
    except OSError as exc:
        print("I/O error: %s" % exc, file=sys.stderr)
        return 2
    out = {"verdict": rep.verdict(), "summary": dict(collections.Counter(c["status"] for c in rep.checks)),
           "blocking": [c["id"] for c in rep.checks if c["status"] == "FAIL"],
           "unverified": [c["id"] for c in rep.checks if c["status"] == "UNVERIFIED"],
           "checks": rep.checks, **rep.info}
    text = json.dumps(out, indent=2, sort_keys=True, default=str)
    if args.report is not None:
        with args.report.open("x", encoding="utf-8") as f:
            f.write(text + "\n")
    print(text)
    return rep.exit_code()


if __name__ == "__main__":
    sys.exit(main())
