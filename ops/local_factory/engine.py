"""Scheduling engine: stateless ticks with catch-up, single-flight jobs, bounded retries, HOLD parking,
freshness watchdog and live verification. Orchestration only: it triggers certified components, reads
release authority read-only (default-deny) and never publishes or writes credentials."""
from __future__ import annotations

import json
import os
import socket
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import actions_usage as usage_mod, controls, health as health_mod
from .alerts import Notifier
from .locking import FileLock
from .procs import ProcResult, build_env, run_argv
from .redact import redact
from .registry import Job, Registry, Step
from .store import JobState, Store, iso
from .winsched import TaskControl

TIER_ORDER = {"P0": 0, "P1": 1, "P2": 2}
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
STATUS_SUCCESS, STATUS_FAILED, STATUS_HOLD, STATUS_TIMEOUT, STATUS_STOPPED = "SUCCESS", "FAILED", "HOLD", "TIMEOUT", "STOPPED"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class Services:
    clock: Callable[[], datetime] = utcnow
    sleep: Callable[[float], None] = lambda s: __import__("time").sleep(s)
    run: Callable[..., ProcResult] = run_argv
    taskctl: Optional[TaskControl] = None
    probe: Callable[..., health_mod.Health] = health_mod.probe
    notifier: Optional[Notifier] = None
    host: str = field(default_factory=socket.gethostname)
    pid: int = field(default_factory=os.getpid)


@dataclass
class RunResult:
    job_id: str
    status: str
    reason: str = ""
    steps: List[Dict[str, Any]] = field(default_factory=list)


class Engine:
    def __init__(self, registry: Registry, store: Store, data_dir: Path, repo: Path, svc: Services, dry_run: bool = False):
        self.reg, self.store, self.data, self.repo, self.svc, self.dry_run = registry, store, Path(data_dir), Path(repo), svc, dry_run
        self.data.mkdir(parents=True, exist_ok=True)
        if svc.notifier is None:
            a = registry.settings["alerts"]
            svc.notifier = Notifier(store, self.journal, a["repeat_warn_minutes"], a["repeat_critical_minutes"])
        if svc.taskctl is None:
            svc.taskctl = TaskControl()

    # ------------------------------------------------------------------ journal
    def journal(self, event: str, fields: Dict[str, Any]) -> None:
        now = self.svc.clock()
        line = redact(json.dumps({"ts": iso(now), "event": event, **fields}, default=str), 20000)
        d = self.data / "journal"
        d.mkdir(parents=True, exist_ok=True)
        with open(d / f"{now:%Y-%m-%d}.jsonl", "a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    # ------------------------------------------------------------------ due logic
    def due(self, job: Job, now: datetime) -> Tuple[bool, str]:
        st = self.store.state(job.id)
        if not job.enabled:
            return False, "disabled"
        if st.parked:
            return False, f"parked: {st.parked_reason}"
        if st.next_attempt_after and now < st.next_attempt_after:
            return False, f"backoff until {iso(st.next_attempt_after)}"
        if st.last_success_at is None:
            return True, "never succeeded"
        if now - st.last_success_at >= timedelta(minutes=job.interval_minutes):
            return True, "interval elapsed"
        return False, "not yet due"

    def tick(self, lane: str) -> Dict[str, Any]:
        now = self.svc.clock()
        report: Dict[str, Any] = {"lane": lane, "at": iso(now), "dry_run": self.dry_run, "jobs": []}
        stop = controls.stop_requested(self.data, None, self.reg.settings["extra_stop_files"])
        if stop:
            self.journal("tick_stopped", {"lane": lane, "stop_file": stop})
            report["stopped"] = stop
            return report
        jobs = [j for j in self.reg.jobs if j.lane == lane]
        jobs.sort(key=lambda j: (TIER_ORDER[j.tier], j.id))
        for job in jobs:
            ok, why = self.due(job, now)
            entry = {"job": job.id, "due": ok, "why": why}
            if ok and not self.dry_run:
                res = self.execute(job, "schedule")
                entry["result"] = {"status": res.status, "reason": res.reason}
            report["jobs"].append(entry)
        self.store.kv_set(f"last_tick_{lane}", {"at": iso(now), "jobs": len(report["jobs"])}, now)
        return report

    def run_job(self, job_id: str, trigger: str = "manual") -> RunResult:
        return self.execute(self.reg.job(job_id), trigger)

    # ------------------------------------------------------------------ execution
    def _lock(self, name: str) -> FileLock:
        return FileLock(self.data / "locks" / f"{name}.lock")

    def execute(self, job: Job, trigger: str) -> RunResult:
        now = self.svc.clock()
        stop = controls.stop_requested(self.data, job.id, self.reg.settings["extra_stop_files"])
        if stop:
            self.store.record_skip(job.id, trigger, "SKIPPED_STOP", stop, now)
            return RunResult(job.id, "SKIPPED_STOP", stop)
        job_lock, group_lock = self._lock(f"job-{job.id}"), self._lock(f"group-{job.lock_group}")
        if not job_lock.try_acquire():
            self.journal("skip_locked", {"job": job.id})
            return RunResult(job.id, "SKIPPED_LOCKED", "another run of this job is active")
        if not group_lock.try_acquire():
            job_lock.release()
            self.journal("skip_group_locked", {"job": job.id, "group": job.lock_group})
            return RunResult(job.id, "SKIPPED_LOCKED", f"lock group {job.lock_group} is busy")
        try:
            for rid in self.store.stale_running(job.id):  # we hold the lock => no live runner exists
                self.store.finish_run(rid, STATUS_FAILED, "stale: runner ended without finishing", [], now)
            if job.requires_authority:
                allowed, why = controls.authority_decision(self.reg.settings["authority"])
                if not allowed:
                    self.store.record_skip(job.id, trigger, "SKIPPED_AUTHORITY", why, now)
                    self.journal("blocked_by_authority", {"job": job.id, "why": why})
                    self.svc.notifier.notify(f"authority-blocked:{job.id}", "info", f"{job.id} not run: release authority",
                                             f"{why}. The scheduler never changes authority; the owner must.", now)
                    return RunResult(job.id, "SKIPPED_AUTHORITY", why)
                self.svc.notifier.resolve(f"authority-blocked:{job.id}")
            run_id = self.store.start_run(job.id, trigger, now, self.svc.host, self.svc.pid)
            self.journal("run_start", {"job": job.id, "run": run_id, "trigger": trigger})
            res = self._run_steps(job, now)
            self.store.finish_run(run_id, res.status, res.reason, res.steps, self.svc.clock())
            self._apply_outcome(job, res, now)
            self.journal("run_end", {"job": job.id, "run": run_id, "status": res.status, "reason": res.reason,
                                     "steps": [{"id": x["id"], "outcome": x["outcome"], "detail": x["detail"]} for x in res.steps]})
            return res
        finally:
            group_lock.release()
            job_lock.release()

    def _run_steps(self, job: Job, started: datetime) -> RunResult:
        deadline = started + timedelta(seconds=job.timeout_s)
        results: List[Dict[str, Any]] = []
        for step in job.steps:
            if controls.stop_requested(self.data, job.id, self.reg.settings["extra_stop_files"]):
                return RunResult(job.id, STATUS_STOPPED, f"STOP requested before step {step.id}", results)
            attempts = 0
            while True:
                remaining = (deadline - self.svc.clock()).total_seconds()
                if remaining <= 0:
                    return RunResult(job.id, STATUS_TIMEOUT, f"job deadline reached before step {step.id}", results)
                attempts += 1
                t0 = self.svc.clock()
                outcome, detail, tail = self._run_step(job, step, min(step.timeout_s, remaining))
                results.append({"id": step.id, "kind": step.kind, "outcome": outcome, "attempt": attempts, "detail": detail[:300],
                                "tail": redact(tail[-600:]), "seconds": round((self.svc.clock() - t0).total_seconds(), 1)})
                if outcome == "ok":
                    break
                if outcome == "hold":
                    return RunResult(job.id, STATUS_HOLD, f"HOLD at step {step.id}: {detail}", results)
                if attempts > step.retries:
                    status = STATUS_TIMEOUT if outcome == "timeout" else STATUS_FAILED
                    return RunResult(job.id, status, f"step {step.id}: {detail}", results)
                self.svc.sleep(min(30 * 2 ** (attempts - 1), 120))
        return RunResult(job.id, STATUS_SUCCESS, "", results)

    def _run_step(self, job: Job, step: Step, timeout_s: float) -> Tuple[str, str, str]:
        if step.kind == "command":
            r = self.svc.run(list(step.argv), timeout_s, cwd=str(self.repo), env=build_env(step.env_passthrough))
            if r.error:
                return "fail", r.error, ""
            if r.timed_out:
                return "timeout", f"timed out after {int(timeout_s)}s", r.tail
            if r.exit_code in step.hold_exit_codes or any(m in r.tail for m in step.hold_markers):
                return "hold", f"exit {r.exit_code} matched a HOLD rule (evidence must be preserved; no automatic retry)", r.tail
            if r.exit_code == 0:
                return "ok", "exit 0", r.tail
            return "fail", f"exit {r.exit_code}", r.tail
        if step.kind == "scheduled_task":
            o = self.svc.taskctl.run_and_wait(step.task_name, timeout_s, self.svc.clock, self.svc.sleep)
            if o.ok:
                return "ok", f"{step.task_name} result 0", ""
            return ("timeout" if o.timed_out else "fail"), o.error, ""
        return self._builtin(step)

    # ------------------------------------------------------------------ builtins
    def _builtin(self, step: Step) -> Tuple[str, str, str]:
        if step.builtin == "watchdog":
            return self._watchdog()
        if step.builtin == "verify_live_freshness":
            return self._verify_live()
        if step.builtin == "actions_usage":
            return self._actions_usage()
        return self._task_health()

    def _max_age(self) -> float:
        return health_mod.contract_max_age_seconds(self.repo, self.reg.settings["freshness_contract"])

    def _probe(self) -> Tuple[health_mod.Health, str, float]:
        now = self.svc.clock()
        h = self.svc.probe(self.reg.settings["health_url"], now)
        max_age = self._max_age()
        state = health_mod.classify(h.age_seconds, max_age, self.reg.settings["watchdog"]) if not h.error else health_mod.UNKNOWN
        self.store.kv_set("health", {"http": h.http_status, "age_seconds": h.age_seconds, "generated_at": h.generated_at,
                                     "advisory_count": h.advisory_count, "state": state, "error": h.error}, now)
        return h, state, max_age

    def _watchdog(self) -> Tuple[str, str, str]:
        now = self.svc.clock()
        h, state, max_age = self._probe()
        n = self.svc.notifier
        if h.error:
            n.notify("prod-unreachable", "warn", "Cannot probe production health from this host", h.error, now)
            return "ok", f"probe error: {h.error}", ""
        n.resolve("prod-unreachable")
        if state == health_mod.FRESH:
            for k in ("freshness", "freshness-blocked"):
                n.resolve(k)
            return "ok", f"fresh (age {int(h.age_seconds)}s of {int(max_age)}s)", ""
        if state == health_mod.UNKNOWN:
            n.notify("freshness-unknown", "warn", "Production health has no usable generated_at", f"http={h.http_status}", now)
            return "ok", "no usable generated_at", ""
        publishers = [j for j in self.reg.jobs if j.klass == "publish"]
        enabled = [j for j in publishers if j.enabled]
        forced, blockers = [], []
        if not enabled:
            blockers.append("no publish job is enabled: this host is not publishing")
        for j in enabled:
            st = self.store.state(j.id)
            if st.parked:
                blockers.append(f"{j.id} is parked ({st.parked_reason})")
                continue
            stop = controls.stop_requested(self.data, j.id, self.reg.settings["extra_stop_files"])
            if stop:
                blockers.append(f"{j.id} blocked by STOP file {stop}")
                continue
            if j.requires_authority:
                ok, why = controls.authority_decision(self.reg.settings["authority"])
                if not ok:
                    blockers.append(f"{j.id} blocked: {why}")
                    continue
            self.store.force_due(j.id)
            forced.append(j.id)
        if state == health_mod.TRIGGER:
            detail = f"age {int(h.age_seconds)}s >= trigger; forced due: {forced or 'none'}; blockers: {blockers or 'none'}"
            if blockers:
                n.notify("freshness-blocked", "warn", "Feed is aging and the publish cycle cannot start", "; ".join(blockers), now)
            return "ok", detail, ""
        sev = "warn" if state == health_mod.WARN else "critical"
        title = ("Customer API is failing closed (feed older than the freshness limit)" if state == health_mod.EXPIRED
                 else f"Feed freshness {state.upper()}: {int(h.age_seconds / 60)} min old")
        body = (f"age={int(h.age_seconds)}s limit={int(max_age)}s http={h.http_status} generated_at={h.generated_at}. "
                f"Forced due: {forced or 'none'}. Blockers: {'; '.join(blockers) or 'none'}.")
        n.notify("freshness", sev, title, body, now)
        if blockers:
            n.notify("freshness-blocked", "critical" if state in (health_mod.CRITICAL, health_mod.EXPIRED) else "warn",
                     "Stale feed and the publish cycle cannot start", "; ".join(blockers), now)
        return "ok", f"{state}: age {int(h.age_seconds)}s; forced={forced}; blockers={blockers}", ""

    def _actions_usage(self) -> Tuple[str, str, str]:
        """Read-only GitHub Actions run-volume circuit breaker. Alerts only: it never disables a workflow and never fails
        (a monitor that parks itself after a bad day would go blind exactly when it is needed)."""
        cfg, now, n = self.reg.settings["actions_usage"], self.svc.clock(), self.svc.notifier
        if not cfg["repo"]:
            return "ok", "actions_usage.repo not configured", ""
        try:
            limits = usage_mod.load_limits(self.repo / cfg["budget_file"])
        except usage_mod.UsageConfigError as exc:
            n.notify("actions-usage-config", "warn", "Actions usage guard has no valid runtime_guard budget", str(exc)[:300], now)
            return "ok", f"budget unreadable: {exc}"[:200], ""
        n.resolve("actions-usage-config")
        s = usage_mod.sample(self.svc.run, cfg["repo"], now, build_env(("GH_TOKEN", "GITHUB_TOKEN")), cwd=str(self.repo))
        if s.error:
            n.notify("actions-usage-unavailable", "warn", "Cannot read GitHub Actions run counts from this host", s.error, now)
            return "ok", f"usage unavailable: {s.error}"[:200], ""
        n.resolve("actions-usage-unavailable")
        state, burst, nums = usage_mod.classify(s, limits)
        fix = ("Owner action: stop the volume now (merge or close pending pull requests, and for each non-essential workflow run "
               "`gh workflow disable <file> --repo " + cfg["repo"] + "`). The factory never disables workflows itself.")
        body = (f"{nums['runs_24h']} workflow runs in 24 h = {nums['percent_of_cap']}% of the {nums['cap']}/day cap "
                f"(warn {nums['warn_at']}, critical {nums['critical_at']}); {nums['runs_1h']} in the last hour "
                f"(burst limit {nums['hourly_burst_limit']}).")
        if state == usage_mod.OK:
            n.resolve("actions-usage")
        else:
            n.notify("actions-usage", "critical" if state == usage_mod.CRITICAL else "warn",
                     f"GitHub Actions usage {state.upper()}: {nums['percent_of_cap']}% of the daily run cap", f"{body} {fix}", now)
        if burst:
            n.notify("actions-burst", "critical", f"GitHub Actions burst: {nums['runs_1h']} runs in the last hour", f"{body} {fix}", now)
        else:
            n.resolve("actions-burst")
        return "ok", f"{state}: {nums['runs_24h']}/{nums['cap']} in 24h, {nums['runs_1h']} in 1h" + (" BURST" if burst else ""), ""

    def _verify_live(self) -> Tuple[str, str, str]:
        h, state, max_age = self._probe()
        if h.error:
            return "fail", f"cannot verify live endpoint: {h.error}", ""
        if h.http_status != 200:
            return "fail", f"live health returned HTTP {h.http_status}", ""
        if state != health_mod.FRESH:
            return "fail", f"live feed is not fresh after publish ({state}, age {h.age_seconds})", ""
        if not h.advisory_count:
            return "fail", "live feed reports no advisories", ""
        return "ok", f"live feed fresh: age {int(h.age_seconds)}s, {h.advisory_count} advisories", ""

    def _task_health(self) -> Tuple[str, str, str]:
        tc, now = self.svc.taskctl, self.svc.clock()
        if not tc.available():
            return "ok", "not applicable on this platform", ""
        try:
            tasks = {t["name"]: t for t in tc.list_tasks()}
        except (RuntimeError, ValueError, KeyError, OSError) as exc:
            self.svc.notifier.notify("task-listing", "warn", "Cannot list CDB-APEX tasks", str(exc)[:300], now)
            return "ok", f"listing failed: {exc}"[:200], ""
        self.svc.notifier.resolve("task-listing")
        problems = []
        for w in self.reg.settings["watched_tasks"]:
            t, key = tasks.get(w["name"]), f"task:{w['name']}"
            issue = None
            if t is None:
                issue = "task not found"
            elif not t["enabled"]:
                issue = "task is disabled"
            elif t["last_result"] not in (set(w.get("ok_results", [0])) | {267009, 267011}):  # 267009/267011 = running / never run
                issue = f"last result {t['last_result']} (0x{t['last_result'] & 0xFFFFFFFF:X}); allowed: {sorted(set(w.get('ok_results', [0])))}"
            elif t["last_run"] is None or now - t["last_run"] > timedelta(minutes=w["max_age_minutes"]):
                issue = f"no run within {w['max_age_minutes']} min"
            if issue:
                problems.append(f"{w['name']}: {issue}")
                self.svc.notifier.notify(key, "warn", f"Scheduled task problem: {w['name']}", issue, now)
            else:
                self.svc.notifier.resolve(key)
        return "ok", ("; ".join(problems) or "all watched tasks healthy"), ""

    # ------------------------------------------------------------------ outcome bookkeeping
    def _apply_outcome(self, job: Job, res: RunResult, started: datetime) -> None:
        now, st = self.svc.clock(), self.store.state(job.id)
        n = self.svc.notifier
        if res.status == STATUS_SUCCESS:
            self.store.update_state(job.id, consecutive_failures=0, parked=False, parked_reason="", next_attempt_after=None,
                                    last_success_at=started, last_status=res.status, last_finished_at=now)
            n.resolve(f"job-failed:{job.id}")
            n.resolve(f"job-parked:{job.id}")
            return
        if res.status == STATUS_STOPPED:
            self.store.update_state(job.id, last_status=res.status, last_finished_at=now)
            return
        fails = st.consecutive_failures + 1
        if res.status == STATUS_HOLD:
            self.store.update_state(job.id, consecutive_failures=fails, parked=True, parked_reason=res.reason[:300],
                                    last_status=res.status, last_finished_at=now)
            n.notify(f"job-parked:{job.id}", "critical", f"{job.id} HOLD - needs a human", res.reason, now)
            return
        backoff = job.backoff_minutes[min(fails - 1, len(job.backoff_minutes) - 1)]
        fields: Dict[str, Any] = dict(consecutive_failures=fails, next_attempt_after=now + timedelta(minutes=backoff),
                                      last_status=res.status, last_finished_at=now)
        if fails >= job.max_consecutive_failures:
            fields.update(parked=True, parked_reason=f"{fails} consecutive failures: {res.reason[:200]}")
            n.notify(f"job-parked:{job.id}", "critical", f"{job.id} parked after {fails} failures", res.reason, now)
        else:
            n.notify(f"job-failed:{job.id}", "warn", f"{job.id} {res.status} (attempt {fails}/{job.max_consecutive_failures})",
                     f"{res.reason}. Next try in {backoff} min.", now)
        self.store.update_state(job.id, **fields)

    # ------------------------------------------------------------------ status / reset
    def status(self) -> Dict[str, Any]:
        now = self.svc.clock()
        jobs = []
        for j in self.reg.jobs:
            st = self.store.state(j.id)
            ok, why = self.due(j, now)
            blocked = None
            if j.requires_authority and j.enabled:
                allowed, why_a = controls.authority_decision(self.reg.settings["authority"])
                blocked = None if allowed else why_a
            jobs.append({"id": j.id, "tier": j.tier, "class": j.klass, "lane": j.lane, "enabled": j.enabled,
                         "interval_minutes": j.interval_minutes, "due": ok, "due_reason": why, "blocked_by_authority": blocked,
                         "parked": st.parked, "parked_reason": st.parked_reason, "consecutive_failures": st.consecutive_failures,
                         "last_status": st.last_status, "last_success_at": iso(st.last_success_at) if st.last_success_at else None,
                         "last_steps": self.store.last_steps(j.id), "recent": self.store.recent_runs(j.id, 3)})
        return {"at": iso(now), "stop": controls.stop_requested(self.data, None, self.reg.settings["extra_stop_files"]),
                "health": self.store.kv_get("health"), "last_tick_fast": self.store.kv_get("last_tick_fast"),
                "last_tick_cycle": self.store.kv_get("last_tick_cycle"), "jobs": jobs}

    def reset(self, job_id: str) -> None:
        self.reg.job(job_id)
        self.store.update_state(job_id, consecutive_failures=0, parked=False, parked_reason="", next_attempt_after=None)
        self.journal("reset", {"job": job_id})
