#!/usr/bin/env python3
"""
scripts/cisa_kev_projection.py
CYBERDUDEBIVASH(R) SENTINEL APEX -- trusted ingestion for the scoped CISA KEV projection
=========================================================================================
tlp_policy._cisa_kev_projection() only proves a record has the exact constrained SHAPE. It is not
source attestation. This module is the attestation step: it builds a projection ONLY from the raw
CISA Known Exploited Vulnerabilities catalogue bytes, after verifying them.

Fail-closed contract (every violation raises KevSourceError; nothing is coerced or defaulted):
  * raw catalogue bytes must hash to the pinned SHA-256 (the operator/receipt supplies the pin);
  * strict JSON: UTF-8, no duplicate keys, no NaN/Infinity, object root;
  * catalogue shape: catalogVersion YYYY.MM.DD, tz-aware dateReleased, vulnerabilities list of
    objects, optional `count` equal to the list length, no duplicate cveID anywhere;
  * the requested CVE must have EXACTLY ONE entry; membership is read from that entry, never inferred;
  * dateAdded/dueDate must be valid dates with dueDate >= dateAdded; ransomware flag must be an
    enumerated value; dateAdded must not be after dateReleased; observation must not precede release;
  * the caller must supply the CVE's current NVD lifecycle; REJECTED (or unknown) CVEs are refused;
  * CISA-authored prose (vulnerabilityName, shortDescription, requiredAction, notes) is never copied;
    title/description are fixed templates; every metric is null and uncertified;
  * the built record must pass tlp_policy._cisa_kev_projection (defence in depth).

Producers must also call assert_unique_identities() over the complete candidate membership so a CVE
can never appear twice (e.g. as both an NVD projection and a CISA projection) and ids never collide.
(c) 2026 CyberDudeBivash Pvt. Ltd.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import date, datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

import tlp_policy

NVD_ALLOWED_LIFECYCLE = ("Received", "Awaiting Analysis", "Deferred", "Analyzed", "Modified",
                         "Undergoing Analysis")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_VERSION = re.compile(r"[0-9]{4}\.[0-9]{2}\.[0-9]{2}")


class KevSourceError(ValueError):
    """The catalogue, entry or request cannot be attested; nothing may be published from it."""


def _no_dupes(pairs: List[tuple]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise KevSourceError("DUPLICATE_JSON_KEY")
        out[k] = v
    return out


def _reject_constant(name: str) -> Any:
    raise KevSourceError("NON_FINITE_JSON_NUMBER")


def canonical_sha256(value: Any) -> str:
    """sha256 of canonical JSON (sorted keys, compact, ASCII, no NaN) -- same convention as the review digests."""
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True, allow_nan=False).encode("ascii")).hexdigest()


def _aware(value: Any, label: str) -> datetime:
    try:
        ts = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise KevSourceError(f"INVALID_{label}") from exc
    if ts.tzinfo is None:
        raise KevSourceError(f"NAIVE_{label}")
    return ts.astimezone(timezone.utc)


def load_catalogue(raw: bytes, pinned_sha256: str) -> Dict[str, Any]:
    """Verify and strictly parse the raw catalogue. Returns {version, released, sha256, entries}."""
    if not isinstance(raw, (bytes, bytearray)) or not isinstance(pinned_sha256, str) or not _HEX64.fullmatch(pinned_sha256):
        raise KevSourceError("INVALID_PIN")
    digest = hashlib.sha256(bytes(raw)).hexdigest()
    if digest != pinned_sha256:
        raise KevSourceError("CATALOGUE_DIGEST_MISMATCH")
    try:
        doc = json.loads(bytes(raw).decode("utf-8"), object_pairs_hook=_no_dupes, parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        if isinstance(exc, KevSourceError):
            raise
        raise KevSourceError("INVALID_JSON") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise KevSourceError("INVALID_CATALOGUE_SHAPE")
    version = doc.get("catalogVersion")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise KevSourceError("INVALID_CATALOGUE_VERSION")
    released = _aware(doc.get("dateReleased"), "DATE_RELEASED")
    entries = doc["vulnerabilities"]
    if "count" in doc and (type(doc["count"]) is not int or doc["count"] != len(entries)):
        raise KevSourceError("CATALOGUE_COUNT_MISMATCH")
    seen: set = set()
    for e in entries:
        cve = e.get("cveID") if isinstance(e, dict) else None
        if not isinstance(cve, str) or not _CVE.fullmatch(cve):
            raise KevSourceError("INVALID_ENTRY_IDENTITY")
        if cve in seen:
            raise KevSourceError("DUPLICATE_CATALOGUE_ENTRY")
        seen.add(cve)
    return {"version": version, "released": released, "sha256": digest, "entries": entries}


def build_projection(catalogue: Dict[str, Any], cve: str, observed_utc: Any, *, nvd_vuln_status: str) -> Dict[str, Any]:
    """Build the one constrained customer record for `cve` from a verified catalogue."""
    if not isinstance(cve, str) or not _CVE.fullmatch(cve):
        raise KevSourceError("INVALID_CVE")
    if nvd_vuln_status not in NVD_ALLOWED_LIFECYCLE:
        # includes "Rejected" and anything unknown: a CVE we cannot show to be live is never published
        raise KevSourceError("CVE_LIFECYCLE_NOT_PUBLISHABLE")
    matches = [e for e in catalogue["entries"] if e.get("cveID") == cve]
    if len(matches) != 1:
        raise KevSourceError("NOT_A_CATALOGUE_MEMBER" if not matches else "AMBIGUOUS_CATALOGUE_MEMBERSHIP")
    entry = matches[0]
    added, due = entry.get("dateAdded"), entry.get("dueDate")
    if not (isinstance(added, str) and isinstance(due, str) and _DATE.fullmatch(added) and _DATE.fullmatch(due)):
        raise KevSourceError("INVALID_ENTRY_DATES")
    try:
        added_d, due_d = date.fromisoformat(added), date.fromisoformat(due)
    except ValueError as exc:
        raise KevSourceError("INVALID_ENTRY_DATES") from exc
    if due_d < added_d:
        raise KevSourceError("DUE_BEFORE_ADDED")
    ransomware = entry.get("knownRansomwareCampaignUse")
    if ransomware not in tlp_policy.CISA_KEV_RANSOMWARE_VALUES:
        raise KevSourceError("INVALID_RANSOMWARE_FLAG")
    released = catalogue["released"]
    observed = _aware(observed_utc, "OBSERVATION")
    if observed < released:
        raise KevSourceError("OBSERVATION_BEFORE_RELEASE")
    published = datetime(added_d.year, added_d.month, added_d.day, tzinfo=timezone.utc)
    if published > released:
        raise KevSourceError("ADDED_AFTER_CATALOGUE_RELEASE")

    entry_sha = canonical_sha256(entry)
    pub_iso = published.isoformat()
    item = {
        "id": tlp_policy.cisa_kev_identity(cve), "cve_id": cve, "cve_ids": [cve], "cves": [cve],
        "title": cve + " — CISA Known Exploited Vulnerabilities catalogue entry",
        "description": (f"CISA lists {cve} in the Known Exploited Vulnerabilities catalogue "
                        f"(added {added}; remediation due {due}). Review the linked catalogue entry "
                        "and vendor guidance for affected products and remediation."),
        "source": "CISA KEV", "source_name": "CISA KEV", "feed_source": "cisa_kev",
        "source_url": tlp_policy.CISA_KEV_CATALOGUE_URL + cve,
        "published_at": pub_iso, "publication_timestamp": pub_iso, "timestamp": pub_iso,
        "retrieval_timestamp": observed.isoformat(), "source_modified_at": released.isoformat(),
        "content_hash": entry_sha, "content_hash_scope": "canonical_cisa_kev_entry_sha256",
        "trust_score": 9.0, "evidence_count": 1, "corroboration_count": 0,
        "cvss_score": None, "cvss_version": None, "cvss_vector": None, "cvss_severity": None,
        "metric_validation": "METRIC_REVIEW_REQUIRED",
        "risk_score": None, "severity": None, "epss_score": None,
        "kev_status": "confirmed", "kev": "YES", "kev_present": True,
        "kev_date": added, "kev_due": due, "kev_catalogue_version": catalogue["version"],
        "kev_catalogue_sha256": catalogue["sha256"], "kev_entry_sha256": entry_sha,
        "kev_ransomware_use": ransomware,
        "threat_type": "CVE", "iocs": [], "ioc_count": 0, "is_published": True,
    }
    if not tlp_policy._cisa_kev_projection(item):  # defence in depth: builder and policy must agree
        raise KevSourceError("PROJECTION_REJECTED_BY_POLICY_SHAPE")
    return item


def assert_unique_identities(items: Iterable[Any]) -> None:
    """Whole-membership guard: no repeated record id and no CVE represented by more than one record."""
    ids: set = set()
    cves: set = set()
    for it in items:
        if not isinstance(it, dict):
            raise KevSourceError("INVALID_MEMBER")
        iid = it.get("id")
        if not isinstance(iid, str) or not iid or iid in ids:
            raise KevSourceError("DUPLICATE_OR_MISSING_ID")
        ids.add(iid)
        claimed = {c for c in ([it.get("cve_id")] + list(it.get("cve_ids") or [])) if isinstance(c, str) and c}
        if claimed & cves:
            raise KevSourceError("DUPLICATE_CVE_ACROSS_RECORDS")
        cves |= claimed
