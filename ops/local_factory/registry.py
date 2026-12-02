"""Strict job registry (single source of truth for what the factory may run).

Security properties enforced here, before anything runs:
* commands are argv lists (never a shell string); unknown keys anywhere are rejected;
* only ${REPO} ${PYTHON} ${DATA} placeholders exist; an ENABLED job may not contain a template marker (@@);
* scheduled-task steps may only name CDB-APEX-* tasks (the SENTINEL APEX namespace; not CDB-SOC-*);
* a job of class "publish" must declare requires_authority (the release-authority gate cannot be skipped).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Tuple

SCHEMA = "cdb_factory_registry/1"
JOB_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
TASK_NAME = re.compile(r"^CDB-APEX-[A-Za-z0-9-]{1,60}$")
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
PLACEHOLDER = re.compile(r"\$\{([A-Z_]+)\}")
ALLOWED_PLACEHOLDERS = {"REPO", "PYTHON", "DATA"}
BUILTINS = {"watchdog", "verify_live_freshness", "task_health", "actions_usage"}
LANES = ("fast", "cycle")
TIERS = ("P0", "P1", "P2")
CLASSES = ("read_only", "generate", "publish")
MIN_INTERVAL_MINUTES = 5
TEMPLATE_MARK = "@@"


class RegistryError(ValueError):
    """The registry is invalid; nothing is scheduled."""


@dataclass(frozen=True)
class Step:
    id: str
    kind: str                                  # command | scheduled_task | builtin
    argv: Tuple[str, ...] = ()
    task_name: str = ""
    builtin: str = ""
    timeout_s: int = 900
    retries: int = 0
    hold_exit_codes: Tuple[int, ...] = ()
    hold_markers: Tuple[str, ...] = ()
    env_passthrough: Tuple[str, ...] = ()


@dataclass(frozen=True)
class Job:
    id: str
    description: str
    tier: str
    klass: str
    lane: str
    enabled: bool
    interval_minutes: int
    lock_group: str
    timeout_s: int
    steps: Tuple[Step, ...]
    max_consecutive_failures: int = 3
    backoff_minutes: Tuple[int, ...] = (10, 30, 60)
    requires_authority: bool = False


@dataclass(frozen=True)
class Registry:
    settings: Dict[str, Any]
    jobs: Tuple[Job, ...]

    def job(self, job_id: str) -> Job:
        for j in self.jobs:
            if j.id == job_id:
                return j
        raise RegistryError(f"unknown job: {job_id}")


def _only(d: Dict[str, Any], allowed: set, where: str) -> None:
    if not isinstance(d, dict):
        raise RegistryError(f"{where}: must be an object")
    extra = set(d) - allowed
    if extra:
        raise RegistryError(f"{where}: unknown keys {sorted(extra)}")


def _int(d: Dict[str, Any], key: str, default: int, lo: int, hi: int, where: str) -> int:
    v = d.get(key, default)
    if type(v) is not int or not lo <= v <= hi:
        raise RegistryError(f"{where}.{key}: must be an integer in [{lo}, {hi}]")
    return v


def _expand(value: str, ctx: Dict[str, str], where: str) -> str:
    def sub(m):
        name = m.group(1)
        if name not in ALLOWED_PLACEHOLDERS:
            raise RegistryError(f"{where}: placeholder ${{{name}}} is not allowed")
        if not ctx.get(name):
            raise RegistryError(f"{where}: ${{{name}}} is not configured")
        return ctx[name]
    return PLACEHOLDER.sub(sub, value)


def _step(raw: Dict[str, Any], ctx: Dict[str, str], enabled: bool, where: str) -> Step:
    _only(raw, {"id", "kind", "argv", "task_name", "builtin", "timeout_s", "retries",
                "hold_exit_codes", "hold_markers", "env_passthrough"}, where)
    sid = raw.get("id")
    if not isinstance(sid, str) or not JOB_ID.match(sid):
        raise RegistryError(f"{where}.id: invalid")
    kind = raw.get("kind")
    if kind not in ("command", "scheduled_task", "builtin"):
        raise RegistryError(f"{where}.kind: must be command|scheduled_task|builtin")
    timeout_s = _int(raw, "timeout_s", 900, 5, 6 * 3600, where)
    retries = _int(raw, "retries", 0, 0, 5, where)
    holds = raw.get("hold_exit_codes", [])
    if not isinstance(holds, list) or not all(type(x) is int and 1 <= x <= 255 for x in holds):
        raise RegistryError(f"{where}.hold_exit_codes: list of ints 1..255")
    markers = raw.get("hold_markers", [])
    if not isinstance(markers, list) or not all(isinstance(x, str) and 3 <= len(x) <= 64 for x in markers):
        raise RegistryError(f"{where}.hold_markers: list of short strings")
    env = raw.get("env_passthrough", [])
    if not isinstance(env, list) or not all(isinstance(x, str) and ENV_NAME.match(x) for x in env):
        raise RegistryError(f"{where}.env_passthrough: list of ENV_NAMES")
    argv: Tuple[str, ...] = ()
    task = builtin = ""
    if kind == "command":
        a = raw.get("argv")
        if not isinstance(a, list) or not a or not all(isinstance(x, str) and x for x in a):
            raise RegistryError(f"{where}.argv: non-empty list of strings (no shell strings)")
        if enabled and any(TEMPLATE_MARK in x for x in a):
            raise RegistryError(f"{where}.argv: contains an unfilled template marker ({TEMPLATE_MARK}); cannot be enabled")
        argv = tuple(a) if not enabled else tuple(_expand(x, ctx, where) for x in a)
    elif kind == "scheduled_task":
        task = raw.get("task_name", "")
        if not isinstance(task, str) or not TASK_NAME.match(task):
            raise RegistryError(f"{where}.task_name: must match CDB-APEX-* (SENTINEL APEX tasks only)")
    else:
        builtin = raw.get("builtin", "")
        if builtin not in BUILTINS:
            raise RegistryError(f"{where}.builtin: must be one of {sorted(BUILTINS)}")
    return Step(sid, kind, argv, task, builtin, timeout_s, retries, tuple(holds), tuple(markers), tuple(env))


def _job(raw: Dict[str, Any], ctx: Dict[str, str], idx: int) -> Job:
    where = f"jobs[{idx}]"
    _only(raw, {"id", "description", "tier", "class", "lane", "enabled", "interval_minutes", "lock_group",
                "timeout_s", "steps", "max_consecutive_failures", "backoff_minutes", "requires_authority"}, where)
    jid = raw.get("id")
    if not isinstance(jid, str) or not JOB_ID.match(jid):
        raise RegistryError(f"{where}.id: invalid")
    where = f"job {jid}"
    if raw.get("tier") not in TIERS or raw.get("class") not in CLASSES or raw.get("lane") not in LANES:
        raise RegistryError(f"{where}: tier/class/lane invalid")
    enabled = raw.get("enabled", False)
    if type(enabled) is not bool:
        raise RegistryError(f"{where}.enabled: boolean")
    lock_group = raw.get("lock_group", jid)
    if not isinstance(lock_group, str) or not JOB_ID.match(lock_group):
        raise RegistryError(f"{where}.lock_group: invalid")
    requires_authority = raw.get("requires_authority", False)
    if type(requires_authority) is not bool:
        raise RegistryError(f"{where}.requires_authority: boolean")
    if raw["class"] == "publish" and not requires_authority:
        raise RegistryError(f"{where}: a publish-class job must set requires_authority=true")
    steps_raw = raw.get("steps")
    if not isinstance(steps_raw, list) or not steps_raw or len(steps_raw) > 12:
        raise RegistryError(f"{where}.steps: 1..12 steps")
    steps = tuple(_step(s, ctx, enabled, f"{where}.steps[{i}]") for i, s in enumerate(steps_raw))
    if len({s.id for s in steps}) != len(steps):
        raise RegistryError(f"{where}.steps: duplicate step ids")
    backoff = raw.get("backoff_minutes", [10, 30, 60])
    if not isinstance(backoff, list) or not backoff or not all(type(x) is int and 1 <= x <= 1440 for x in backoff):
        raise RegistryError(f"{where}.backoff_minutes: list of 1..1440")
    desc = raw.get("description", "")
    if not isinstance(desc, str) or not desc:
        raise RegistryError(f"{where}.description: required")
    return Job(jid, desc, raw["tier"], raw["class"], raw["lane"], enabled,
               _int(raw, "interval_minutes", 240, MIN_INTERVAL_MINUTES, 7 * 1440, where), lock_group,
               _int(raw, "timeout_s", 3600, 10, 12 * 3600, where), steps,
               _int(raw, "max_consecutive_failures", 3, 1, 20, where), tuple(backoff), requires_authority)


def _settings(raw: Dict[str, Any]) -> Dict[str, Any]:
    _only(raw, {"health_url", "freshness_contract", "watchdog", "authority", "extra_stop_files", "alerts",
                "watched_tasks", "actions_usage"}, "settings")
    url = raw.get("health_url", "")
    if not isinstance(url, str) or not url.startswith("https://"):
        raise RegistryError("settings.health_url: must be https://")
    wd = raw.get("watchdog", {})
    _only(wd, {"trigger_minutes_before_limit", "warn_minutes_before_limit", "critical_minutes_before_limit"}, "settings.watchdog")
    t, w, c = (wd.get("trigger_minutes_before_limit", 90), wd.get("warn_minutes_before_limit", 60),
               wd.get("critical_minutes_before_limit", 30))
    if not all(type(x) is int for x in (t, w, c)) or not 1 <= c < w < t <= 240:
        raise RegistryError("settings.watchdog: integers with 1 <= critical < warn < trigger <= 240 (minutes before the freshness limit)")
    auth = raw.get("authority", {})
    _only(auth, {"path", "mode_key", "allow_modes"}, "settings.authority")
    modes = auth.get("allow_modes", [])
    if not isinstance(modes, list) or not all(isinstance(x, str) and x for x in modes):
        raise RegistryError("settings.authority.allow_modes: list of strings (empty = deny everything)")
    stops = raw.get("extra_stop_files", [])
    if not isinstance(stops, list) or not all(isinstance(x, str) for x in stops):
        raise RegistryError("settings.extra_stop_files: list of paths")
    alerts = raw.get("alerts", {})
    _only(alerts, {"repeat_warn_minutes", "repeat_critical_minutes"}, "settings.alerts")
    watched = raw.get("watched_tasks", [])
    if not isinstance(watched, list):
        raise RegistryError("settings.watched_tasks: list")
    for i, w_ in enumerate(watched):
        _only(w_, {"name", "max_age_minutes", "ok_results"}, f"settings.watched_tasks[{i}]")
        okr = w_.get("ok_results", [0])
        if not isinstance(okr, list) or not okr or not all(type(x) is int and 0 <= x <= 0xFFFFFFFF for x in okr):
            raise RegistryError(f"settings.watched_tasks[{i}].ok_results: non-empty list of exit codes 0..4294967295")
        if not TASK_NAME.match(str(w_.get("name", ""))) or type(w_.get("max_age_minutes")) is not int or w_["max_age_minutes"] < 5:
            raise RegistryError(f"settings.watched_tasks[{i}]: name CDB-APEX-* and max_age_minutes >= 5")
    au = raw.get("actions_usage", {})
    _only(au, {"repo", "budget_file"}, "settings.actions_usage")
    au_repo, au_budget = au.get("repo", ""), au.get("budget_file", "config/actions_budget.json")
    if au_repo and not re.match(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$", str(au_repo)):
        raise RegistryError("settings.actions_usage.repo: owner/name")
    if (not isinstance(au_budget, str) or not au_budget or au_budget.startswith(("/", "\\")) or ".." in au_budget.replace("\\", "/").split("/")
            or re.match(r"^[A-Za-z]:", au_budget)):
        raise RegistryError("settings.actions_usage.budget_file: a relative path inside the repository")
    return {"health_url": url, "freshness_contract": raw.get("freshness_contract", "config/public_freshness_contract.json"),
            "actions_usage": {"repo": au_repo, "budget_file": au_budget},
            "watchdog": {"trigger_minutes_before_limit": t, "warn_minutes_before_limit": w, "critical_minutes_before_limit": c},
            "authority": {"path": auth.get("path", ""), "mode_key": auth.get("mode_key", "mode"), "allow_modes": list(modes)},
            "extra_stop_files": list(stops),
            "alerts": {"repeat_warn_minutes": alerts.get("repeat_warn_minutes", 60),
                       "repeat_critical_minutes": alerts.get("repeat_critical_minutes", 30)},
            "watched_tasks": list(watched)}


def parse_registry(doc: Any, ctx: Dict[str, str]) -> Registry:
    if not isinstance(doc, dict):
        raise RegistryError("registry must be a JSON object")
    _only(doc, {"schema", "settings", "jobs"}, "registry")
    if doc.get("schema") != SCHEMA:
        raise RegistryError(f"schema must be {SCHEMA}")
    jobs_raw = doc.get("jobs")
    if not isinstance(jobs_raw, list) or not jobs_raw:
        raise RegistryError("jobs: non-empty list")
    jobs = tuple(_job(j, ctx, i) for i, j in enumerate(jobs_raw))
    if len({j.id for j in jobs}) != len(jobs):
        raise RegistryError("jobs: duplicate ids")
    return Registry(_settings(doc.get("settings", {})), jobs)


def _no_dupes(pairs):
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise RegistryError(f"duplicate JSON key: {k}")
        out[k] = v
    return out


def load_registry(path: Path, ctx: Dict[str, str]) -> Registry:
    try:
        raw = Path(path).read_bytes()
        if len(raw) > 512 * 1024:
            raise RegistryError("registry file too large")
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dupes)
    except (OSError, ValueError) as exc:
        if isinstance(exc, RegistryError):
            raise
        raise RegistryError(f"cannot read registry: {exc}") from exc
    return parse_registry(doc, ctx)
