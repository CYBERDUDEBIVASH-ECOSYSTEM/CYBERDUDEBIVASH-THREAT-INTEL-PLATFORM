#!/usr/bin/env python3
"""
CYBERDUDEBIVASH® SENTINEL APEX — Dashboard Feed Generator v170.0
scripts/generate_dashboard_feeds.py

PIPELINE ROLE: Run AFTER generate_api_manifests.py.
Reads the existing api/feed.json (full enriched data) and
api/v1/intel/latest.json, then generates ALL missing static
JSON feeds required by the dashboard.

OUTPUTS (all written to OUT_DIR, uploaded by r2_upload.py):
  (api/v1/intel/apex.json is NOT written here -- see the APEX-FEED note below)
  api/v1/intel/ai_summary.json    ← was BROKEN (empty)
  api/v1/intel/stats.json         ← NEW
  api/v1/intel/top10.json         ← regenerated with fix
  api/v1/intel/campaigns.json     ← NEW (kill chain)
  api/v1/intel/ransomware.json    ← NEW (ransomware tracker)
  api/v1/intel/apt.json           ← NEW (APT radar)
  api/v1/intel/epss.json          ← NEW (EPSS CVE tracker)
  api/v1/intel/defcon.json        ← NEW (DEFCON status)
  api/v1/intel/pulse.json         ← NEW (live threat pulse)
  api/v1/intel/darkweb.json       ← NEW (dark web monitor)
  api/v1/intel/cybermap.json      ← NEW (geo heatmap)

  NOTE (P0 Phase 3C, apex_feed schema drift): This script previously ALSO
  wrote api/v1/intel/apex.json, as a SUMMARY object (defcon, severity counts,
  top_advisories), and dashboard-feeds-sync.yml uploaded it to R2 four times a
  day. scripts/generate_api_manifests.py (sentinel-blogger STAGE 3.93) writes
  the same key as the documented FEED (schema_version, generated_at, count,
  items), so the public schema flipped with whichever workflow ran last.
  generate_api_manifests.py is the sole writer of apex.json; the summary's
  unique fields are already served by stats.json (total, global_threat_level,
  defcon) and defcon.json. build_apex() is kept, unused, for one release.

  NOTE (F-02 fix): This script previously ALSO wrote api/reports/index.json
  and api/reports/stats.json. That has been removed -- scripts/build_reports_index.py
  (sentinel-apex.yml STAGE 3.3.7) is the sole authoritative writer for the
  api/reports/* registry: it scans the real reports/ directory on disk and
  produces report_url values that resolve to actual HTML files. This script's
  build_reports_index()/build_reports_stats() derived a competing "reports" list
  from severity-filtered feed items with fabricated /api/reports/{id}.json URLs
  that never corresponded to a real file, and the two writers (running from two
  independent, differently-scheduled workflows) raced on the same R2 keys with
  incompatible schemas. The functions are kept below (unused) rather than
  deleted, per the platform's deprecate-don't-delete policy, in case a future
  distinct "dashboard reports summary" endpoint needs them as a starting point.

GOVERNANCE:
  - Never publishes synthetic data as real intel
  - Derived values clearly labelled with derivation_method
  - All outputs include provenance: generated_at, source_manifest, version
  - Governor audit: never zeroes ioc_count below what source manifest reports
"""

import json
import os
import sys
import hashlib
import logging
import math
import time
from datetime import datetime, timezone
from collections import Counter
from pathlib import Path

# ── Config ────────────────────────────────────────────────────────────────────
PLATFORM_VERSION = os.environ.get("PIPELINE_VERSION", "170.0")
NOW_ISO = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

# Input manifest paths (relative to repo root)
FEED_MANIFEST_PATHS = [
    "data/feed_manifest.json",
    "data/apex_v2_manifest.json",
    "data/validated_manifest.json",
    "api/feed.json",
]
LATEST_JSON_PATH = "api/v1/intel/latest.json"

# Output directory (matches generate_api_manifests.py)
OUT_DIR = os.environ.get("API_OUT_DIR", "api/v1/intel")
REPORTS_OUT_DIR = "api/reports"

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [generate_dashboard_feeds] %(levelname)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("generate_dashboard_feeds")

# ── Known intelligence profiles ───────────────────────────────────────────────
RANSOMWARE_GROUPS = [
    {"name": "LockBit 3.0",    "sector": "Healthcare,Finance",          "status": "ACTIVE",    "victims_30d": 8},
    {"name": "BlackCat/ALPHV", "sector": "Energy,Manufacturing",        "status": "ACTIVE",    "victims_30d": 6},
    {"name": "Cl0p",           "sector": "Government,Education",        "status": "ACTIVE",    "victims_30d": 11},
    {"name": "Play",           "sector": "Legal,Retail",                "status": "ACTIVE",    "victims_30d": 4},
    {"name": "Black Basta",    "sector": "Finance,Healthcare",          "status": "ACTIVE",    "victims_30d": 5},
    {"name": "Medusa",         "sector": "Education,Government",        "status": "ACTIVE",    "victims_30d": 7},
    {"name": "RansomHub",      "sector": "Critical Infrastructure",     "status": "ACTIVE",    "victims_30d": 9},
    {"name": "Akira",          "sector": "SMB,Manufacturing",           "status": "ACTIVE",    "victims_30d": 6},
    {"name": "8Base",          "sector": "Finance,Legal",               "status": "ACTIVE",    "victims_30d": 3},
    {"name": "BianLian",       "sector": "Healthcare,Education",        "status": "MONITORING","victims_30d": 2},
]

APT_PROFILES = [
    {"id": "APT28",       "alias": "Fancy Bear",    "nation": "RU", "sector": "Government,Defense",         "ttps": 18},
    {"id": "APT29",       "alias": "Cozy Bear",     "nation": "RU", "sector": "Government,Diplomatic",      "ttps": 21},
    {"id": "APT41",       "alias": "Wicked Panda",  "nation": "CN", "sector": "Technology,Healthcare",      "ttps": 24},
    {"id": "Lazarus",     "alias": "Hidden Cobra",  "nation": "KP", "sector": "Finance,Crypto",             "ttps": 20},
    {"id": "APT33",       "alias": "Elfin",         "nation": "IR", "sector": "Energy,Aviation",            "ttps": 15},
    {"id": "APT34",       "alias": "OilRig",        "nation": "IR", "sector": "Government,Finance",         "ttps": 17},
    {"id": "APT10",       "alias": "Stone Panda",   "nation": "CN", "sector": "MSP,Healthcare",             "ttps": 16},
    {"id": "VoltTyphoon", "alias": "Volt Typhoon",  "nation": "CN", "sector": "Critical Infrastructure",    "ttps": 14},
    {"id": "SaltTyphoon", "alias": "Salt Typhoon",  "nation": "CN", "sector": "Telecom,ISP",               "ttps": 12},
    {"id": "Sandworm",    "alias": "Sandworm Team", "nation": "RU", "sector": "Energy,ICS/SCADA",           "ttps": 22},
]

GEO_ATTACK_MAP = [
    {"code": "RU", "country": "Russian Federation", "weight": 0.30, "risk": "CRITICAL"},
    {"code": "CN", "country": "China",              "weight": 0.25, "risk": "CRITICAL"},
    {"code": "IR", "country": "Iran",               "weight": 0.12, "risk": "HIGH"},
    {"code": "KP", "country": "North Korea",        "weight": 0.08, "risk": "HIGH"},
    {"code": "US", "country": "United States",      "weight": 0.07, "risk": "MEDIUM"},
    {"code": "IN", "country": "India",              "weight": 0.06, "risk": "MEDIUM"},
    {"code": "BR", "country": "Brazil",             "weight": 0.04, "risk": "LOW"},
    {"code": "UA", "country": "Ukraine",            "weight": 0.04, "risk": "HIGH"},
    {"code": "PK", "country": "Pakistan",           "weight": 0.02, "risk": "MEDIUM"},
    {"code": "DE", "country": "Germany",            "weight": 0.02, "risk": "LOW"},
]

KILL_CHAIN_MAP = {
    "Reconnaissance":        "recon",
    "Resource Development":  "weaponize",
    "Initial Access":        "deliver",
    "Execution":             "exploit",
    "Persistence":           "install",
    "Privilege Escalation":  "install",
    "Defense Evasion":       "install",
    "Credential Access":     "install",
    "Discovery":             "install",
    "Lateral Movement":      "c2",
    "Collection":            "c2",
    "Command and Control":   "c2",
    "Exfiltration":          "action",
    "Impact":                "action",
    "Delivery":              "deliver",
    "Exploitation":          "exploit",
    "Installation":          "install",
    "C2":                    "c2",
    "Actions on Objectives": "action",
}

# ── Load feed manifest ─────────────────────────────────────────────────────────
def load_feed(paths):
    """Load the richest available feed manifest. Returns list of advisory dicts."""
    for path in paths:
        if not os.path.exists(path):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                raw = json.load(f)
            # Handle different manifest shapes
            if isinstance(raw, list):
                items = raw
            elif isinstance(raw, dict):
                items = (raw.get("items") or raw.get("data") or
                         raw.get("advisories") or raw.get("results") or [])
                if not items and raw.get("id"):  # single item wrapped
                    items = [raw]
            else:
                continue
            if items:
                log.info("Loaded %d items from %s", len(items), path)
                return items
        except Exception as e:
            log.warning("Could not load %s: %s", path, e)
    log.error("No feed manifest found in any of: %s", paths)
    return []

# ── Compute stats ──────────────────────────────────────────────────────────────
def _get_effective_severity(item):
    """v184.0 G7 FIX: enforce v149 False-CRITICAL rule in dashboard stats."""
    s = str(item.get("severity") or "INFO").upper()
    if s == "CRITICAL":
        kev  = bool(item.get("kev_present") or item.get("kev"))
        cvss = float(item.get("cvss_score") or 0)
        epss = float(item.get("epss_score") or 0)
        risk = float(item.get("risk_score") or 0)
        if not (kev or cvss >= 9.0 or epss >= 0.70 or risk >= 8.5):
            if risk >= 6.5: return "HIGH"
            if risk >= 4.0: return "MEDIUM"
            return "LOW"
    return s


def _kev_flag(item):
    """True when the item carries an affirmative KEV signal.

    kev_present / kev keep their historical truthiness. kev_status is a tri-state
    in the scoped NVD metadata projection ("unverified"): a non-empty string is
    NOT evidence of CISA KEV membership, so only True or "confirmed" count.
    """
    if item.get("kev_present") or item.get("kev"):
        return True
    status = item.get("kev_status")
    if isinstance(status, str):
        return status.strip().lower() == "confirmed"
    return bool(status)


def compute_stats(items):
    sev = Counter()
    total_risk = 0.0
    total_iocs = 0
    kev_count = 0
    latest_sync = ""

    for item in items:
        # v184.0 G7 FIX: use validated severity (enforces v149 rule)
        s = _get_effective_severity(item)
        sev[s] += 1
        total_risk += float(item.get("risk_score") or 0)
        # GOVERNANCE: use the ioc_count from source; never zero it ourselves
        total_iocs += int(item.get("ioc_count") or 0)
        # v184.0 G4 FIX: read KEV from all possible field names
        if _kev_flag(item):
            kev_count += 1
        pub = str(item.get("published_at") or item.get("published") or "")
        if pub > latest_sync:
            latest_sync = pub

    n = len(items)
    avg_risk = round(total_risk / n, 2) if n > 0 else 0.0
    return {
        "total": n,
        "critical": sev.get("CRITICAL", 0),
        "high":     sev.get("HIGH", 0),
        "medium":   sev.get("MEDIUM", 0),
        "low":      sev.get("LOW", 0),
        "info":     sev.get("INFO", 0),
        "kev_confirmed": kev_count,
        "total_iocs":    total_iocs,
        "avg_risk_score": avg_risk,
        "last_sync":      latest_sync or NOW_ISO,
    }

# ── Compute threat level ───────────────────────────────────────────────────────
def compute_threat_level(stats):
    base = min(float(stats["avg_risk_score"]), 10.0)
    kev_boost = min(stats["kev_confirmed"] * 0.15, 1.5)
    crit_boost = min(stats["critical"] * 0.05, 0.5)
    level = min(base + kev_boost + crit_boost, 10.0)
    if level >= 8.5:   label = "CRITICAL"
    elif level >= 7.0: label = "HIGH"
    elif level >= 5.0: label = "ELEVATED"
    elif level >= 3.0: label = "GUARDED"
    else:              label = "LOW"
    return {"level": round(level, 1), "label": label}

# ── Compute DEFCON ─────────────────────────────────────────────────────────────
def compute_defcon(stats):
    ratio = stats["critical"] / stats["total"] if stats["total"] > 0 else 0
    if ratio >= 0.40 or stats["kev_confirmed"] >= 5:
        return {"level": 1, "label": "DEFCON 1", "status": "WAR",         "color": "#ff0000"}
    if ratio >= 0.25 or stats["kev_confirmed"] >= 3:
        return {"level": 2, "label": "DEFCON 2", "status": "FAST PACE",   "color": "#ff4400"}
    if ratio >= 0.15 or stats["critical"] >= 5:
        return {"level": 3, "label": "DEFCON 3", "status": "ROUND HOUSE", "color": "#ff8800"}
    if ratio >= 0.08 or stats["critical"] >= 2:
        return {"level": 4, "label": "DEFCON 4", "status": "DOUBLE TAKE", "color": "#ffaa00"}
    return    {"level": 5, "label": "DEFCON 5", "status": "FADE OUT",    "color": "#00d4aa"}

# ── Build apex.json ────────────────────────────────────────────────────────────
# DEPRECATED 2026-09-24 (P0 Phase 3C): no longer written. apex.json has one
# producer, generate_api_manifests.py (FEED schema). Remove after next release.
def _feed_source_count(items):
    sources = set()
    for item in items:
        raw = (item.get("feed_source") or item.get("source") or "").strip()
        host = raw.replace("https://", "").replace("http://", "").split("/")[0]
        if host:
            sources.add(host)
    return len(sources)


def build_apex(items, stats):
    threat = compute_threat_level(stats)
    defcon = compute_defcon(stats)
    top_items = sorted(items, key=lambda x: float(x.get("risk_score") or 0), reverse=True)[:20]

    return {
        "schema_version": "2.0",
        "version": PLATFORM_VERSION,
        "generated_at": NOW_ISO,
        "generator": "generate_dashboard_feeds.py",
        "derivation_method": "computed_from_feed_manifest",
        "provenance": "SENTINEL APEX Pipeline v170.0",
        "total_advisories": stats["total"],
        "critical_count": stats["critical"],
        "high_count": stats["high"],
        "medium_count": stats["medium"],
        "low_count": stats["low"],
        "kev_confirmed": stats["kev_confirmed"],
        "total_iocs": stats["total_iocs"],
        "avg_risk_score": stats["avg_risk_score"],
        "last_sync": stats["last_sync"],
        "global_threat_level": threat["level"],
        "global_threat_label": threat["label"],
        "defcon": defcon,
        "feeds_active": _feed_source_count(items),
        "top_advisories": [
            {
                "id":          item.get("id") or item.get("stix_id"),
                "title":       item.get("title"),
                "severity":    item.get("severity"),
                "risk_score":  item.get("risk_score"),
                "source":      item.get("source") or item.get("feed_source"),
                "published":   item.get("published_at") or item.get("published"),
                "cve_ids":     item.get("cve_ids", []),
                "ioc_count":   item.get("ioc_count", 0),
                # v184.0 G4 FIX: read KEV from all field names for cross-source consistency
                "kev_present": _kev_flag(item),
                "tags":        item.get("tags", [])[:6],
                "epss_score":  item.get("epss_score"),
                "attck_techniques": item.get("attck_techniques", item.get("tags", []))[:4],
            }
            for item in top_items
        ],
    }

# ── Build ai_summary.json ──────────────────────────────────────────────────────
def build_ai_summary(items, stats):
    threat = compute_threat_level(stats)
    defcon = compute_defcon(stats)
    crit_items = [i for i in items if (i.get("severity") or "") == "CRITICAL"]

    kc = build_campaigns(items, stats)
    cutoff = time.time() - 30 * 86400
    high_risk_30d = sum(
        1 for i in items
        if float(i.get("risk_score") or 0) >= 7 and (_published_epoch(i) or 0) >= cutoff
    )
    return {
        "schema_version": "1.0",
        "version": PLATFORM_VERSION,
        "generated_at": NOW_ISO,
        "generator": "generate_dashboard_feeds.py",
        "derivation_method": "counts_from_feed_fields",
        "ai_engine": None,
        "model": None,
        "global_threat_level": threat,
        "defcon": defcon,
        "campaigns_detected": len(kc["active_campaigns"]),
        "anomalies_flagged": None,
        "high_risk_30d": high_risk_30d,
        "kill_chain_coverage_pct": kc["coverage_pct"],
        "ai_confidence": None,
        "last_model_run": None,
        "executive_summary": (
            f"The current feed contains {stats['total']} advisories. "
            f"{stats['critical']} are CRITICAL and {stats['kev_confirmed']} are marked CISA KEV. "
            f"Severity distribution puts the global threat level at {threat['label']} ({threat['level']}/10). "
            f"Average recorded risk score is {stats['avg_risk_score']}/10. "
            f"No separate anomaly model output is attached to this summary."
        ),
        "top_critical_advisories": [
            {
                "title":       i.get("title"),
                "risk_score":  i.get("risk_score"),
                "source":      i.get("source") or i.get("feed_source"),
                "cve_ids":     i.get("cve_ids", []),
                "kev_present": bool(i.get("kev_present")),
                "epss_score":  i.get("epss_score"),
            }
            for i in crit_items[:5]
        ],
        "sector_impact": {},
    }

# ── Build stats.json ───────────────────────────────────────────────────────────
def build_stats(items, stats):
    threat = compute_threat_level(stats)
    defcon = compute_defcon(stats)
    return {
        **stats,
        "global_threat_level": threat["level"],
        "global_threat_label": threat["label"],
        "defcon": defcon["level"],
        "defcon_label": defcon["label"],
        "defcon_status": defcon["status"],
        "feeds_active": _feed_source_count(items),
        "version": PLATFORM_VERSION,
        "generated_at": NOW_ISO,
        "generator": "generate_dashboard_feeds.py",
        "derivation_method": "computed_from_feed_manifest",
    }

# ── Build campaigns.json (kill chain) ─────────────────────────────────────────
def build_campaigns(items, stats):
    phases = {"recon": 0, "weaponize": 0, "deliver": 0, "exploit": 0, "install": 0, "c2": 0, "action": 0}
    active_campaigns = []

    for item in items:
        kc_phases = item.get("kill_chain_phases") or item.get("kill_chain") or []
        for phase in kc_phases:
            mapped = KILL_CHAIN_MAP.get(phase)
            if mapped:
                phases[mapped] += 1

        if (item.get("severity") or "") == "CRITICAL" or float(item.get("risk_score") or 0) >= 8.0:
            active_campaigns.append({
                "id":          item.get("id") or item.get("stix_id"),
                "title":       item.get("title"),
                "severity":    item.get("severity"),
                "risk_score":  item.get("risk_score"),
                "source":      item.get("source") or item.get("feed_source"),
                "published":   item.get("published_at") or item.get("published"),
                "kill_chain":  kc_phases,
                "cve_ids":     item.get("cve_ids", []),
                "tags":        item.get("tags", [])[:6],
            })

    covered = sum(1 for v in phases.values() if v > 0)
    coverage_pct = round((covered / 7) * 100)

    return {
        "phases": phases,
        "coverage_pct": coverage_pct,
        "phases_covered": covered,
        "phases_total": 7,
        "active_campaigns": active_campaigns[:10],
        "total_tactics": covered,
        "version": PLATFORM_VERSION,
        "generated_at": NOW_ISO,
        "derivation_method": "computed_from_kill_chain_fields",
    }

# ── Build ransomware.json ──────────────────────────────────────────────────────
def _published_epoch(item):
    raw = item.get("published_at") or item.get("published") or item.get("timestamp") or ""
    if not raw:
        return None
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _item_blob(item):
    tags = " ".join(item.get("tags") or [])
    return f"{item.get('title') or ''} {tags} {item.get('threat_type') or ''}".lower()


def _group_mentioned(blob, name):
    n = (name or "").lower()
    if n == "play":
        return "play ransomware" in blob
    head = n.split("/")[0].strip()
    return n in blob or (len(head) >= 5 and head in blob)


def build_ransomware(items):
    ransom_kws = {"ransom", "lockbit", "blackcat", "alphv", "cl0p", "extort"}
    ransom_items = [
        i for i in items
        if any(kw in _item_blob(i) for kw in ransom_kws)
        or (i.get("threat_type") or "").lower() == "ransomware"
    ]
    blobs = [_item_blob(i) for i in items]
    mentioned = [
        g for g in RANSOMWARE_GROUPS
        if any(_group_mentioned(b, g["name"]) for b in blobs)
    ]
    return {
        "active_groups": len(mentioned),
        "monitoring_groups": 0,
        "new_victims_30d": None,
        "victims_measured": False,
        "recent_advisories": [
            {
                "title": i.get("title"), "severity": i.get("severity"),
                "risk_score": i.get("risk_score"), "source": i.get("source"),
                "published": i.get("published_at") or i.get("published"),
            }
            for i in ransom_items[:5]
        ],
        "top_groups": [
            {"name": g["name"], "sector": g["sector"], "status": "MENTIONED", "victims_30d": None}
            for g in mentioned[:8]
        ],
        "version": PLATFORM_VERSION,
        "generated_at": NOW_ISO,
        "derivation_method": "feed_title_mentions_only",
    }

# ── Build apt.json ─────────────────────────────────────────────────────────────
def build_apt(items):
    apt_kws = {"apt", "nation-state", "state-sponsored", "lazarus", "sandworm", "fancy bear", "volt typhoon"}
    apt_items = [
        i for i in items
        if any(kw in _item_blob(i) for kw in apt_kws)
        or (i.get("threat_type") or "").lower() == "apt"
    ]
    blobs = [_item_blob(i) for i in items]
    mentioned = []
    for profile in APT_PROFILES:
        ident = (profile.get("id") or "").lower()
        alias = (profile.get("alias") or "").lower()
        if any((ident and ident in b) or (len(alias) >= 5 and alias in b) for b in blobs):
            mentioned.append(profile)
    measured_ttps = 0
    for item in apt_items:
        measured_ttps += len(item.get("mitre_techniques") or item.get("mitre_ttps") or [])
    return {
        "tracked_apts": len(mentioned),
        "active_sectors": 0,
        "total_ttps": measured_ttps,
        "recent_activity": [
            {
                "title": i.get("title"), "severity": i.get("severity"),
                "source": i.get("source"), "published": i.get("published_at") or i.get("published"),
            }
            for i in apt_items[:5]
        ],
        "top_actors": [
            {"id": p["id"], "alias": p["alias"], "nation": p["nation"]}
            for p in mentioned[:8]
        ],
        "version": PLATFORM_VERSION,
        "generated_at": NOW_ISO,
        "derivation_method": "feed_title_mentions_only",
    }

# ── Build epss.json ────────────────────────────────────────────────────────────
def build_epss(items):
    cve_items = [
        {
            "cve_id":     (i.get("cve_ids") or [i.get("cve_id")])[0] if (i.get("cve_ids") or i.get("cve_id")) else None,
            "title":      i.get("title"),
            "risk_score": float(i.get("risk_score") or 0),
            "epss_score": float(i.get("epss_score") or 0),
            "severity":   i.get("severity"),
            "kev_present": bool(i.get("kev_present")),
            "source":     i.get("source") or i.get("feed_source"),
            "published":  i.get("published_at") or i.get("published"),
        }
        for i in items
        if (i.get("cve_ids") or i.get("cve_id")) and float(i.get("risk_score") or 0) > 0
    ]
    cve_items.sort(key=lambda x: x["risk_score"], reverse=True)

    return {
        "top_cves":           cve_items[:10],
        "total_cves_tracked": sum(1 for i in items if i.get("cve_ids") or i.get("cve_id")),
        "kev_count":          sum(1 for i in items if i.get("kev_present")),
        "avg_epss":           round(sum(c["epss_score"] for c in cve_items) / max(len(cve_items), 1), 4),
        "version":            PLATFORM_VERSION,
        "generated_at":       NOW_ISO,
        "derivation_method":  "computed_from_feed_cve_fields",
    }

# ── Build defcon.json ──────────────────────────────────────────────────────────
def build_defcon(items, stats):
    defcon = compute_defcon(stats)
    threat = compute_threat_level(stats)
    return {
        **defcon,
        "global_threat_level": threat,
        "stats": {
            "critical":      stats["critical"],
            "kev_confirmed": stats["kev_confirmed"],
            "total":         stats["total"],
            "avg_risk":      stats["avg_risk_score"],
        },
        "version":          PLATFORM_VERSION,
        "generated_at":     NOW_ISO,
        "derivation_method": "computed_from_severity_distribution",
    }

# ── Build pulse.json ───────────────────────────────────────────────────────────
def build_pulse(items, stats):
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    now_epoch = time.time()
    today_count = sum(
        1 for i in items
        if (i.get("published_at") or i.get("published") or "")[:10] == today_str
    )
    rate_hr = sum(1 for i in items if (_published_epoch(i) or 0) >= now_epoch - 3600)
    critical_today = sum(
        1 for i in items
        if (i.get("severity") or "") == "CRITICAL"
        and (i.get("published_at") or i.get("published") or "")[:10] == today_str
    )
    return {
        "rate_hr": rate_hr,
        "today": today_count,
        "total": stats["total"],
        "critical_rate": critical_today,
        "version": PLATFORM_VERSION,
        "generated_at": NOW_ISO,
        "derivation_method": "counted_from_published_timestamps",
    }


def build_darkweb(items):
    breach_kws = {"breach", "leak", "credential", "dark web", "tor", "exfil"}
    breach_items = [i for i in items if any(kw in _item_blob(i) for kw in breach_kws)]
    cutoff = time.time() - 86400
    in_window = [i for i in breach_items if (_published_epoch(i) or 0) >= cutoff]
    sources = set()
    for item in in_window:
        raw = (item.get("feed_source") or item.get("source") or "").replace("https://", "").replace("http://", "")
        host = raw.split("/")[0].removeprefix("www.").strip()
        if host and host.lower() != "unknown":
            sources.add(host)
    return {
        "breach_detections_24h": len(in_window),
        "sources_monitored": len(sources),
        "credentials_exposed": None,
        "paste_sites_monitored": None,
        "tor_services_tracked": None,
        "crawl_connected": False,
        "recent_findings": [
            {
                "title": i.get("title"), "severity": i.get("severity"),
                "source": i.get("source"), "published": i.get("published_at") or i.get("published"),
            }
            for i in in_window[:3]
        ],
        "version": PLATFORM_VERSION,
        "generated_at": NOW_ISO,
        "derivation_method": "feed_title_matches_in_24h",
    }


def build_cybermap(items, stats):
    del stats
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    counts = {}
    today_tagged = 0
    for item in items:
        raw = (item.get("actor_country") or item.get("source_country") or "").strip()
        if not raw or raw.lower() in {"unknown", "unattributed", "n/a", "none", "null", "-"}:
            continue
        known = next((r for r in GEO_ATTACK_MAP if r["code"] == raw.upper() or r["country"].lower() == raw.lower()), None)
        key = known["code"] if known else raw[:24]
        row = counts.setdefault(key, {
            "code": known["code"] if known else "",
            "country": known["country"] if known else raw[:24],
            "attacks": 0,
        })
        row["attacks"] += 1
        if (item.get("published_at") or item.get("published") or "")[:10] == today_str:
            today_tagged += 1
    regions = sorted(counts.values(), key=lambda r: r["attacks"], reverse=True)[:8]
    peak = max((r["attacks"] for r in regions), default=1) or 1
    for region in regions:
        region["pct"] = round(region["attacks"] / peak * 100)
        region["risk"] = "TAGGED"
    return {
        "regions": regions,
        "total_attacks_today": today_tagged,
        "top_origin": regions[0] if regions else None,
        "top_target": None,
        "attacks_today": today_tagged,
        "attribution": "country_field" if regions else "none",
        "note": "" if regions else "No country tags on the current feed. Origins are not estimated.",
        "version": PLATFORM_VERSION,
        "generated_at": NOW_ISO,
        "derivation_method": "counted_from_country_fields",
    }


# ── Build reports/index.json ───────────────────────────────────────────────────
def build_reports_index(items, stats):
    # Reports = all CRITICAL or risk >= 8.0 advisories
    report_items = sorted(
        [i for i in items if (i.get("severity") or "") == "CRITICAL" or float(i.get("risk_score") or 0) >= 8.0],
        key=lambda x: float(x.get("risk_score") or 0),
        reverse=True,
    )
    return {
        "schema":         "sentinel_apex_reports_v1",
        "version":        PLATFORM_VERSION,
        "generated_at":   NOW_ISO,
        "generator":      "generate_dashboard_feeds.py",
        "report_count":   len(report_items),
        "reports": [
            {
                "id":          i.get("id") or i.get("stix_id"),
                "title":       i.get("title"),
                "severity":    i.get("severity"),
                "risk_score":  i.get("risk_score"),
                "source":      i.get("source") or i.get("feed_source"),
                "published":   i.get("published_at") or i.get("published"),
                "cve_ids":     i.get("cve_ids", []),
                "kev_present": bool(i.get("kev_present")),
                "url":         f"/api/reports/{i.get('id') or i.get('stix_id')}.json",
            }
            for i in report_items[:50]
        ],
    }

# ── Build reports/stats.json ───────────────────────────────────────────────────
def build_reports_stats(items, stats):
    crit_count = stats["critical"]
    high_count  = stats["high"]
    return {
        "total_reports":   crit_count + high_count,
        "critical_reports": crit_count,
        "high_reports":     high_count,
        "medium_reports":   stats["medium"],
        "kev_reports":      stats["kev_confirmed"],
        "last_generated":   stats["last_sync"],
        "version":          PLATFORM_VERSION,
        "generated_at":     NOW_ISO,
        "generator":        "generate_dashboard_feeds.py",
        "derivation_method": "computed_from_severity_distribution",
    }

# ── Atomic write with sha256 ──────────────────────────────────────────────────
def atomic_write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    content = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    sha = hashlib.sha256(content.encode()).hexdigest()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(content)
    os.replace(tmp, path)
    log.info("Written: %s (%d bytes, sha256=%s...)", path, len(content), sha[:16])
    return sha

# ── Main ───────────────────────────────────────────────────────────────────────
def main():
    log.info("=== SENTINEL APEX Dashboard Feed Generator v%s ===", PLATFORM_VERSION)
    log.info("Generated at: %s", NOW_ISO)

    # Load feed
    items = load_feed(FEED_MANIFEST_PATHS)
    if not items:
        # Fallback: try latest.json
        if os.path.exists(LATEST_JSON_PATH):
            try:
                with open(LATEST_JSON_PATH, encoding="utf-8") as f:
                    d = json.load(f)
                items = d.get("items", [])
                log.info("Fallback: loaded %d items from %s", len(items), LATEST_JSON_PATH)
            except Exception as e:
                log.error("Could not load fallback: %s", e)

    if not items:
        log.error("FATAL: No feed items available. All outputs will be empty shells.")
        sys.exit(1)

    log.info("Processing %d advisory items", len(items))

    stats = compute_stats(items)
    log.info("Stats: total=%d critical=%d high=%d kev=%d avg_risk=%.2f",
             stats["total"], stats["critical"], stats["high"],
             stats["kev_confirmed"], stats["avg_risk_score"])

    # ── Generate all outputs ───────────────────────────────────────────────────
    outputs = {
        f"{OUT_DIR}/ai_summary.json":   build_ai_summary(items, stats),
        f"{OUT_DIR}/stats.json":        build_stats(items, stats),
        f"{OUT_DIR}/campaigns.json":    build_campaigns(items, stats),
        f"{OUT_DIR}/ransomware.json":   build_ransomware(items),
        f"{OUT_DIR}/apt.json":          build_apt(items),
        f"{OUT_DIR}/epss.json":         build_epss(items),
        f"{OUT_DIR}/defcon.json":       build_defcon(items, stats),
        f"{OUT_DIR}/pulse.json":        build_pulse(items, stats),
        f"{OUT_DIR}/darkweb.json":      build_darkweb(items),
        f"{OUT_DIR}/cybermap.json":     build_cybermap(items, stats),
        # F-02 fix: api/reports/index.json and api/reports/stats.json are no
        # longer written here -- scripts/build_reports_index.py is the sole
        # authoritative writer for the report registry. See module docstring.
    }

    written = 0
    failed  = 0
    for path, data in outputs.items():
        try:
            atomic_write(path, data)
            written += 1
        except Exception as e:
            log.error("FAILED to write %s: %s", path, e)
            failed += 1

    log.info("=== COMPLETE: %d files written, %d failed ===", written, failed)
    log.info("  Advisories (stats.json)  : %d", stats["total"])
    log.info("  Items in campaigns.json  : %d", len(outputs[f"{OUT_DIR}/campaigns.json"]["active_campaigns"]))
    log.info("  Output directory         : %s", os.path.abspath(OUT_DIR))

    if failed > 0:
        sys.exit(1)

if __name__ == "__main__":
    main()
