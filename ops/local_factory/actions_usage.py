"""GitHub Actions run-volume circuit breaker: a READ-ONLY signal for the local factory.

Why: GitHub disabled Actions for this account twice after run volume rose 3-4x above baseline. The workflow files fix the
worst case (ops/actions_budget/actions_budget_audit.py); this module watches the REAL volume so a burst (for example a run
of pull requests) is seen and alerted hours before GitHub acts.

What it does: two `gh api` GET calls (runs created in the last 24 h and in the last hour; `per_page=1` so only the
`total_count` is returned) and a threshold classification against `runtime_guard` in config/actions_budget.json (single source
of truth for the cap). It never writes anything, never disables a workflow and never reads a secret value: enforcement
(`gh workflow disable ...`) is deliberately left to the owner and is printed in the alert text.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

OK, WARN, CRITICAL = "ok", "warn", "critical"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_COUNT_LINE = re.compile(r"^\d{1,9}$")


class UsageConfigError(ValueError):
    """The runtime_guard section is missing or invalid."""


@dataclass
class Sample:
    total_24h: Optional[int]
    total_1h: Optional[int]
    error: str = ""


def load_limits(budget_path: Path) -> Dict[str, Any]:
    """Validated `runtime_guard` from the single-source-of-truth budget file."""
    try:
        raw = json.loads(Path(budget_path).read_text(encoding="utf-8"))["runtime_guard"]
        cap, warn, crit, burst = (raw["daily_run_cap"], raw["warn_fraction"], raw["critical_fraction"], raw["hourly_burst_limit"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise UsageConfigError(f"runtime_guard unreadable in {budget_path}: {exc.__class__.__name__}") from exc
    if type(cap) is not int or type(burst) is not int or not 1 <= cap <= 100000 or not 1 <= burst <= cap:
        raise UsageConfigError("runtime_guard: daily_run_cap and hourly_burst_limit must be integers, 1 <= burst <= cap")
    if not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (warn, crit)) or not 0 < warn < crit <= 1:
        raise UsageConfigError("runtime_guard: 0 < warn_fraction < critical_fraction <= 1")
    return {"daily_run_cap": cap, "warn_fraction": float(warn), "critical_fraction": float(crit), "hourly_burst_limit": burst}


def _count(run: Callable[..., Any], repo: str, since: datetime, env: Dict[str, str], cwd: Optional[str],
           timeout_s: float) -> Tuple[Optional[int], str]:
    argv = ["gh", "api", "-X", "GET", f"repos/{repo}/actions/runs",
            "-f", f"created=>={since.strftime('%Y-%m-%dT%H:%M:%SZ')}", "-f", "per_page=1", "--jq", ".total_count"]
    r = run(argv, timeout_s, cwd=cwd, env=env)
    if r.error:
        return None, str(r.error)[:200]
    if r.timed_out:
        return None, f"gh timed out after {int(timeout_s)}s"
    if r.exit_code != 0:
        return None, f"gh exit {r.exit_code}: {(r.tail or '').strip()[-160:]}"
    for line in reversed((r.tail or "").splitlines()):
        if _COUNT_LINE.match(line.strip()):
            return int(line.strip()), ""
    return None, "gh returned no run count"


def sample(run: Callable[..., Any], repo: str, now: datetime, env: Dict[str, str], cwd: Optional[str] = None,
           timeout_s: float = 45.0) -> Sample:
    if not REPO_RE.match(repo or ""):
        return Sample(None, None, "actions_usage.repo is not configured")
    day, err = _count(run, repo, now - timedelta(hours=24), env, cwd, timeout_s)
    if err:
        return Sample(None, None, err)
    hour, err = _count(run, repo, now - timedelta(hours=1), env, cwd, timeout_s)
    if err:
        return Sample(day, None, err)
    return Sample(day, hour, "")


def classify(s: Sample, limits: Dict[str, Any]) -> Tuple[str, bool, Dict[str, Any]]:
    """(state, burst, numbers). `burst` is independent of the daily state: a short spike is what trips an account."""
    cap = limits["daily_run_cap"]
    warn_at, crit_at = int(cap * limits["warn_fraction"]), int(cap * limits["critical_fraction"])
    d = s.total_24h or 0
    state = CRITICAL if d >= crit_at else WARN if d >= warn_at else OK
    burst = (s.total_1h or 0) >= limits["hourly_burst_limit"]
    return state, burst, {"runs_24h": d, "runs_1h": s.total_1h, "cap": cap, "warn_at": warn_at, "critical_at": crit_at,
                          "percent_of_cap": round(100.0 * d / cap, 1), "hourly_burst_limit": limits["hourly_burst_limit"]}
