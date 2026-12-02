"""Public freshness probe (no credentials) + threshold classification driven by the freshness contract SSOT."""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional

MAX_BODY = 256 * 1024
FRESH, TRIGGER, WARN, CRITICAL, EXPIRED, UNKNOWN = "fresh", "trigger", "warn", "critical", "expired", "unknown"


@dataclass
class Health:
    http_status: Optional[int]
    age_seconds: Optional[float]
    generated_at: Optional[str]
    advisory_count: Optional[int]
    error: str = ""


def contract_max_age_seconds(repo: Path, rel: str) -> float:
    doc = json.loads((Path(repo) / rel).read_text(encoding="utf-8"))
    return float(doc["max_public_manifest_age_hours"]) * 3600.0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # a redirect on a health probe is suspicious: surface it, never follow
        return None


def probe(url: str, now: datetime, timeout: float = 15.0,
          opener: Optional[Callable[..., Any]] = None) -> Health:
    if not url.startswith("https://"):
        return Health(None, None, None, None, "health url must be https")
    req = urllib.request.Request(url, headers={"User-Agent": "cdb-local-factory/1.0", "Accept": "application/json"})
    status, body = None, b""
    try:
        op = opener or urllib.request.build_opener(_NoRedirect()).open
        with op(req, timeout=timeout) as resp:
            status = resp.status
            body = resp.read(MAX_BODY + 1)
    except urllib.error.HTTPError as exc:  # the gateway answers 503 with a JSON body when stale: still informative
        status = exc.code
        try:
            body = exc.read(MAX_BODY + 1)
        except OSError:
            body = b""
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return Health(None, None, None, None, f"unreachable: {type(exc).__name__}")
    if len(body) > MAX_BODY:
        return Health(status, None, None, None, "response too large")
    try:
        doc = json.loads(body.decode("utf-8"))
    except ValueError:
        return Health(status, None, None, None, "non-JSON response")
    intel = doc.get("intelligence") if isinstance(doc, dict) else None
    intel = intel if isinstance(intel, dict) else (doc if isinstance(doc, dict) else {})
    gen = intel.get("generated_at") if isinstance(intel.get("generated_at"), str) else None
    age = None
    if gen:
        try:
            ts = datetime.fromisoformat(gen.replace("Z", "+00:00"))
            if ts.tzinfo is not None:
                age = max(0.0, (now - ts.astimezone(timezone.utc)).total_seconds())
        except ValueError:
            age = None
    if age is None and isinstance(intel.get("age_seconds"), (int, float)) and not isinstance(intel.get("age_seconds"), bool):
        age = float(intel["age_seconds"])
    count = intel.get("advisory_count")
    return Health(status, age, gen, count if isinstance(count, int) and not isinstance(count, bool) else None)


def classify(age_seconds: Optional[float], max_age_seconds: float, wd: Dict[str, int]) -> str:
    """Thresholds are minutes BEFORE the limit (exact integers; the contract treats age == max as still fresh)."""
    if age_seconds is None:
        return UNKNOWN
    if age_seconds > max_age_seconds:
        return EXPIRED
    remaining = max_age_seconds - age_seconds
    if remaining <= wd["critical_minutes_before_limit"] * 60:
        return CRITICAL
    if remaining <= wd["warn_minutes_before_limit"] * 60:
        return WARN
    if remaining <= wd["trigger_minutes_before_limit"] * 60:
        return TRIGGER
    return FRESH
