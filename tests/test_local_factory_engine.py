"""Local factory engine: due/catch-up, single-flight, retries/backoff, HOLD, STOP, authority, watchdog,
live verification, task health, CLI and the shipped registry. Deterministic: fake clock/runner/probe."""
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
from local_factory import alerts, cli, health, registry  # noqa: E402
from local_factory.engine import Engine, Services  # noqa: E402
from local_factory.locking import FileLock  # noqa: E402
from local_factory.procs import ProcResult  # noqa: E402
from local_factory.store import Store  # noqa: E402
from local_factory.winsched import TaskControl, TaskOutcome  # noqa: E402

T0 = datetime(2026, 12, 2, 0, 0, tzinfo=timezone.utc)


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, **kw):
        self.t += timedelta(**kw)

    def sleep(self, seconds):
        self.t += timedelta(seconds=seconds)


class Runner:
    """Scripted command runner. Entries: ProcResult, or a callable(argv)->ProcResult for side effects."""
    def __init__(self, *script, clock=None, each_takes=0):
        self.script, self.calls, self.clock, self.each_takes = list(script), [], clock, each_takes

    def __call__(self, argv, timeout_s, cwd=None, env=None):
        self.calls.append({"argv": list(argv), "timeout_s": timeout_s, "cwd": cwd, "env": env})
        if self.clock and self.each_takes:
            self.clock.advance(seconds=self.each_takes)
        item = self.script.pop(0) if self.script else ok()
        return item(argv) if callable(item) else item


def ok(tail="done"):
    return ProcResult(0, False, tail, 0.1)


def fail(code=1, tail="boom"):
    return ProcResult(code, False, tail, 0.1)


class FakeTasks:
    def __init__(self, outcomes=(), tasks=(), available=True, list_error=None):
        self.outcomes, self.tasks, self._avail, self.list_error, self.ran = list(outcomes), list(tasks), available, list_error, []

    def available(self):
        return self._avail

    def run_and_wait(self, name, timeout_s, now, sleep, poll_s=5.0):
        self.ran.append(name)
        return self.outcomes.pop(0) if self.outcomes else TaskOutcome(True, 0)

    def list_tasks(self):
        if self.list_error:
            raise RuntimeError(self.list_error)
        return self.tasks


def cmd(step_id="s1", **kw):
    return {"id": step_id, "kind": "command", "argv": ["${PYTHON}", "work.py"], **kw}


def mkjob(jid="demo-job", **kw):
    base = {"id": jid, "description": "d", "tier": "P1", "class": "generate", "lane": "cycle", "enabled": True,
            "interval_minutes": 60, "lock_group": jid, "timeout_s": 3600, "steps": [cmd()]}
    base.update(kw)
    return base


def build(tmp_path, jobs=None, run=None, tasks=None, probe=None, clock=None, authority_mode=None, allow=(), env=None, watched=None):
    clock = clock or Clock()
    repo = tmp_path / "repo"
    (repo / "config").mkdir(parents=True, exist_ok=True)
    (repo / "config" / "public_freshness_contract.json").write_text(json.dumps({"max_public_manifest_age_hours": 6}))
    auth = tmp_path / "authority.json"
    if authority_mode is not None:
        auth.write_text(json.dumps({"mode": authority_mode}))
    doc = {"schema": registry.SCHEMA, "jobs": jobs or [mkjob()],
           "settings": {"health_url": "https://example.test/api/health",
                        "authority": {"path": str(auth), "mode_key": "mode", "allow_modes": list(allow)},
                        "extra_stop_files": [],
                        "watched_tasks": watched or [{"name": "CDB-APEX-GUARDIAN-V1", "max_age_minutes": 15}]}}
    reg = registry.parse_registry(doc, {"REPO": str(repo), "PYTHON": "py", "DATA": str(tmp_path / "data")})
    st = Store(tmp_path / "state.sqlite3")
    sent = []
    svc = Services(clock=clock, sleep=clock.sleep, run=run or Runner(), taskctl=tasks or FakeTasks(), probe=probe or (lambda u, n: health.Health(200, 100.0, "x", 500)),
                   host="h", pid=1)
    data = tmp_path / "data"
    eng = Engine(reg, st, data, repo, svc)
    svc.notifier = alerts.Notifier(st, eng.journal, 60, 30, env=env or {"TELEGRAM_OPS_BOT_TOKEN": "t", "TELEGRAM_OPS_CHAT_ID": "c"},
                                   sender=lambda tok, chat, text: sent.append(text) or True)
    eng.sent, eng.clock, eng.tmp = sent, clock, tmp_path
    return eng


# ---------------------------------------------------------------------------------- due / catch-up
def test_never_run_job_is_due_then_waits_for_its_interval(tmp_path):
    e = build(tmp_path)
    assert e.due(e.reg.job("demo-job"), e.clock())[0]
    assert e.tick("cycle")["jobs"][0]["result"]["status"] == "SUCCESS"
    e.clock.advance(minutes=30)
    assert e.tick("cycle")["jobs"][0]["due"] is False
    e.clock.advance(minutes=31)
    assert e.tick("cycle")["jobs"][0]["result"]["status"] == "SUCCESS"


def test_long_outage_catches_up_with_one_run_not_a_backlog(tmp_path):
    runner = Runner()
    e = build(tmp_path, run=runner)
    e.tick("cycle")
    e.clock.advance(days=3)  # laptop asleep / powered off: 72 missed intervals
    e.tick("cycle")
    e.tick("cycle")
    assert len(runner.calls) == 2, "exactly one catch-up run after the outage"


def test_dry_run_and_lane_filter_and_tier_order(tmp_path):
    jobs = [mkjob("low-tier", tier="P2"), mkjob("top-tier", tier="P0"), mkjob("fast-one", lane="fast")]
    runner = Runner()
    e = build(tmp_path, jobs=jobs, run=runner)
    e.dry_run = True
    rep = e.tick("cycle")
    assert [j["job"] for j in rep["jobs"]] == ["top-tier", "low-tier"] and runner.calls == []
    e.dry_run = False
    e.tick("cycle")
    assert [c["argv"][1] for c in runner.calls] == ["work.py", "work.py"] and len(runner.calls) == 2


def test_commands_run_in_the_repo_with_a_clean_environment(tmp_path):
    runner = Runner()
    e = build(tmp_path, run=runner, jobs=[mkjob(steps=[cmd(env_passthrough=["ALLOWED_VAR"])])])
    e.run_job("demo-job")
    call = runner.calls[0]
    assert call["argv"] == ["py", "work.py"] and call["cwd"] == str(e.repo)
    assert "TELEGRAM_OPS_BOT_TOKEN" not in call["env"] and "AWS_SECRET_ACCESS_KEY" not in call["env"]


# ---------------------------------------------------------------------------------- locking / STOP / authority
def test_single_flight_and_lock_groups(tmp_path):
    runner = Runner()
    e = build(tmp_path, run=runner, jobs=[mkjob("job-a", lock_group="shared-grp"), mkjob("job-b", lock_group="shared-grp")])
    held = FileLock(e.data / "locks" / "job-job-a.lock")
    assert held.try_acquire()
    assert e.run_job("job-a").status == "SKIPPED_LOCKED"
    held.release()
    grp = FileLock(e.data / "locks" / "group-shared-grp.lock")
    assert grp.try_acquire()
    assert e.run_job("job-b").status == "SKIPPED_LOCKED" and runner.calls == []
    grp.release()
    assert e.run_job("job-b").status == "SUCCESS"


def test_stop_files_global_job_and_mid_run(tmp_path):
    runner = Runner()
    e = build(tmp_path, run=runner, jobs=[mkjob(steps=[cmd("s1"), cmd("s2")])])
    (e.data / "STOP").write_text("")
    assert "stopped" in e.tick("cycle") and runner.calls == []
    (e.data / "STOP").unlink()
    (e.data / "STOP-demo-job").write_text("")
    assert e.run_job("demo-job").status == "SKIPPED_STOP"
    (e.data / "STOP-demo-job").unlink()
    runner.script = [lambda argv: ((e.data / "STOP-demo-job").write_text(""), ok())[1]]
    res = e.run_job("demo-job")
    assert res.status == "STOPPED" and len(runner.calls) == 1
    assert e.store.state("demo-job").consecutive_failures == 0, "an operator STOP is not a failure"


def test_publish_job_is_blocked_by_authority_without_counting_a_failure(tmp_path):
    runner = Runner()
    pub = mkjob("pub-job", **{"class": "publish"}, requires_authority=True)
    e = build(tmp_path, jobs=[pub], run=runner, authority_mode="deny_all", allow=["guarded_release"])
    res = e.run_job("pub-job")
    assert res.status == "SKIPPED_AUTHORITY" and runner.calls == []
    st = e.store.state("pub-job")
    assert st.consecutive_failures == 0 and not st.parked
    assert any("release authority" in s for s in e.sent)
    (e.tmp / "authority.json").write_text(json.dumps({"mode": "guarded_release"}))
    assert e.run_job("pub-job").status == "SUCCESS" and len(runner.calls) == 1
    st = e.status()["jobs"][0]
    assert st["blocked_by_authority"] is None


def test_authority_gate_is_default_deny_when_unconfigured(tmp_path):
    pub = mkjob("pub-job", **{"class": "publish"}, requires_authority=True)
    e = build(tmp_path, jobs=[pub], authority_mode=None)  # file missing
    assert e.run_job("pub-job").status == "SKIPPED_AUTHORITY"


# ---------------------------------------------------------------------------------- failures, retries, HOLD
def test_failure_backoff_then_parking_and_reset(tmp_path):
    runner = Runner(fail(), fail(), fail(), ok())
    e = build(tmp_path, run=runner, jobs=[mkjob(max_consecutive_failures=3, backoff_minutes=[10, 30])])
    assert e.tick("cycle")["jobs"][0]["result"]["status"] == "FAILED"
    st = e.store.state("demo-job")
    assert st.consecutive_failures == 1 and st.next_attempt_after == T0 + timedelta(minutes=10)
    e.clock.advance(minutes=5)
    assert "backoff" in e.tick("cycle")["jobs"][0]["why"]
    e.clock.advance(minutes=6)
    assert e.tick("cycle")["jobs"][0]["result"]["status"] == "FAILED"
    assert e.store.state("demo-job").next_attempt_after == e.clock() + timedelta(minutes=30)
    e.clock.advance(minutes=31)
    e.tick("cycle")
    st = e.store.state("demo-job")
    assert st.parked and st.consecutive_failures == 3
    assert any("parked after 3 failures" in s for s in e.sent)
    e.clock.advance(days=1)
    assert "parked" in e.tick("cycle")["jobs"][0]["why"], "a parked job never retries on its own"
    e.reset("demo-job")
    assert e.tick("cycle")["jobs"][0]["result"]["status"] == "SUCCESS"
    assert e.store.state("demo-job").consecutive_failures == 0


def test_step_retries_are_bounded_and_back_off(tmp_path):
    runner = Runner(fail(), fail(), ok())
    e = build(tmp_path, run=runner, jobs=[mkjob(steps=[cmd(retries=2)])])
    t0 = e.clock()
    res = e.run_job("demo-job")
    assert res.status == "SUCCESS" and len(runner.calls) == 3 and e.clock() - t0 == timedelta(seconds=30 + 60)
    runner2 = Runner(fail(), fail(), fail(), fail())
    e2 = build(tmp_path / "b", run=runner2, jobs=[mkjob(steps=[cmd(retries=2)])])
    assert e2.run_job("demo-job").status == "FAILED" and len(runner2.calls) == 3


def test_hold_by_exit_code_or_marker_parks_immediately_without_retry(tmp_path):
    for i, result in enumerate((fail(2, "x"), fail(1, "PHASE_X_HOLD - PRESERVE EVIDENCE"))):
        runner = Runner(result)
        e = build(tmp_path / str(i), run=runner, jobs=[mkjob(steps=[cmd(retries=3, hold_exit_codes=[2], hold_markers=["PRESERVE EVIDENCE"])])])
        res = e.run_job("demo-job")
        assert res.status == "HOLD" and len(runner.calls) == 1
        st = e.store.state("demo-job")
        assert st.parked and "HOLD" in st.parked_reason
        assert any("needs a human" in s for s in e.sent)


def test_timeout_job_deadline_and_stale_running_recovery(tmp_path):
    clock = Clock()
    e = build(tmp_path, clock=clock, run=Runner(ProcResult(None, True, "partial", 5.0)))
    assert e.run_job("demo-job").status == "TIMEOUT"
    e2 = build(tmp_path / "d", jobs=[mkjob(timeout_s=100, steps=[cmd("s1"), cmd("s2")])], clock=Clock(),
               run=Runner(clock=None))
    e2.svc.run = Runner(lambda argv: (e2.clock.advance(seconds=200), ok())[1])
    res = e2.run_job("demo-job")
    assert res.status == "TIMEOUT" and "deadline" in res.reason and len(e2.svc.run.calls) == 1
    e3 = build(tmp_path / "s")
    rid = e3.store.start_run("demo-job", "schedule", e3.clock(), "h", 1)  # a crashed runner left this RUNNING
    assert e3.run_job("demo-job").status == "SUCCESS"
    assert e3.store._db.execute("SELECT status,reason FROM runs WHERE id=?", (rid,)).fetchone()["status"] == "FAILED"


def test_success_after_failure_resolves_alerts_and_resets_state(tmp_path):
    e = build(tmp_path, run=Runner(fail(), ok()))
    e.run_job("demo-job")
    assert e.store.alert_row("job-failed:demo-job")
    e.clock.advance(hours=1)
    e.run_job("demo-job")
    assert e.store.alert_row("job-failed:demo-job") is None and e.store.state("demo-job").consecutive_failures == 0


# ---------------------------------------------------------------------------------- scheduled-task steps
def test_scheduled_task_steps(tmp_path):
    steps = [{"id": "t1", "kind": "scheduled_task", "task_name": "CDB-APEX-NVD-INGEST-V1"},
             {"id": "t2", "kind": "scheduled_task", "task_name": "CDB-APEX-KEV-DELTA-V1"}]
    tasks = FakeTasks([TaskOutcome(True, 0), TaskOutcome(False, 1, error="task result 1")])
    e = build(tmp_path, jobs=[mkjob(steps=steps)], tasks=tasks)
    res = e.run_job("demo-job")
    assert tasks.ran == ["CDB-APEX-NVD-INGEST-V1", "CDB-APEX-KEV-DELTA-V1"] and res.status == "FAILED" and "task result 1" in res.reason
    e2 = build(tmp_path / "t", jobs=[mkjob(steps=steps[:1])], tasks=FakeTasks([TaskOutcome(False, timed_out=True, error="slow")]))
    assert e2.run_job("demo-job").status == "TIMEOUT"


def test_task_control_is_windows_only_and_name_restricted(tmp_path):
    tc = TaskControl(windows_only=True)
    if sys.platform != "win32":
        assert tc.run_and_wait("CDB-APEX-NVD-INGEST-V1", 5, Clock(), lambda s: None).error == "scheduled_task steps require Windows"
    assert "only CDB-APEX" in TaskControl(ps=lambda s, t: "{}").run_and_wait("CDB-SOC-Worker", 5, Clock(), lambda s: None).error
    with pytest.raises(ValueError):
        TaskControl(ps=lambda s, t: "{}").info("evil; rm")


def test_task_control_waits_for_the_real_completion_signal():
    clock, state = Clock(), {"polls": 0, "started": False}

    def ps(script, task):
        if "Start-ScheduledTask" in script:
            state["started"] = True
            return ""
        state["polls"] += 1
        running = state["started"] and state["polls"] < 3
        return json.dumps({"Name": task, "State": "Running" if running else "Ready", "Enabled": True,
                           "LastRun": (clock() + timedelta(seconds=1)).isoformat() if state["started"] else None,
                           "LastResult": 0, "NextRun": None, "Missed": 0})
    out = TaskControl(ps=ps).run_and_wait("CDB-APEX-NVD-INGEST-V1", 600, clock, clock.sleep)
    assert out.ok and out.last_result == 0 and state["polls"] >= 3


# ---------------------------------------------------------------------------------- watchdog
def prod(age, status=503, count=500):
    return lambda url, now: health.Health(status, age, "2026-11-30T09:39:48Z", count)


def wd_jobs(enabled=True, parked=False):
    return [mkjob("freshness-watchdog", tier="P0", **{"class": "read_only"}, lane="fast", interval_minutes=10,
                  steps=[{"id": "probe", "kind": "builtin", "builtin": "watchdog"}]),
            mkjob("pub-cycle", tier="P0", **{"class": "publish"}, requires_authority=True, enabled=enabled)]


def test_watchdog_fresh_is_quiet_and_resolves_alerts(tmp_path):
    e = build(tmp_path, jobs=wd_jobs(), probe=prod(1000.0, 200), authority_mode="guarded_release", allow=["guarded_release"])
    e.store.alert_mark("freshness", "critical", e.clock())
    assert e.run_job("freshness-watchdog").status == "SUCCESS"
    assert e.sent == [] and e.store.alert_row("freshness") is None
    assert e.store.kv_get("health")["state"] == "fresh"


def test_watchdog_at_trigger_forces_the_cycle_due_without_crying_wolf(tmp_path):
    e = build(tmp_path, jobs=wd_jobs(), probe=prod(16300.0, 200), authority_mode="guarded_release", allow=["guarded_release"])
    e.store.update_state("pub-cycle", last_success_at=e.clock())  # succeeded "just now": normally not due
    assert e.due(e.reg.job("pub-cycle"), e.clock())[0] is False
    e.run_job("freshness-watchdog")
    assert e.due(e.reg.job("pub-cycle"), e.clock())[0] is True and e.sent == []


@pytest.mark.parametrize("age,sev", [(18100.0, "WARN"), (19900.0, "CRITICAL"), (30000.0, "failing closed")])
def test_watchdog_escalates_with_the_exact_blockers(tmp_path, age, sev):
    e = build(tmp_path, jobs=wd_jobs(), probe=prod(age), authority_mode="deny_all", allow=["guarded_release"])
    e.run_job("freshness-watchdog")
    text = " ".join(e.sent)
    assert sev in text.upper() or sev in text, text
    assert "release authority" in text or "authority mode 'deny_all'" in text, "blocker must be named"


def test_watchdog_names_missing_or_parked_publishers(tmp_path):
    e = build(tmp_path, jobs=wd_jobs(enabled=False), probe=prod(30000.0))
    e.run_job("freshness-watchdog")
    assert "not publishing" in " ".join(e.sent)
    e2 = build(tmp_path / "p", jobs=wd_jobs(), probe=prod(30000.0), authority_mode="guarded_release", allow=["guarded_release"])
    e2.store.update_state("pub-cycle", parked=True, parked_reason="HOLD at step x")
    e2.run_job("freshness-watchdog")
    assert "parked" in " ".join(e2.sent)


def test_watchdog_probe_failure_alerts_but_does_not_fail_or_force(tmp_path):
    e = build(tmp_path, jobs=wd_jobs(), probe=lambda u, n: health.Health(None, None, None, None, "unreachable: URLError"),
              authority_mode="guarded_release", allow=["guarded_release"])
    assert e.run_job("freshness-watchdog").status == "SUCCESS"
    assert any("Cannot probe production" in s for s in e.sent)
    assert e.store.state("pub-cycle").last_success_at is None and e.store.state("pub-cycle").next_attempt_after is None


# ---------------------------------------------------------------------------------- live verification + task health
def verify_job():
    return mkjob("verify-job", steps=[{"id": "live", "kind": "builtin", "builtin": "verify_live_freshness"}])


@pytest.mark.parametrize("probe,expect", [
    (lambda u, n: health.Health(200, 600.0, "x", 500), "SUCCESS"),
    (lambda u, n: health.Health(200, 20000.0, "x", 500), "FAILED"),
    (lambda u, n: health.Health(503, 600.0, "x", 500), "FAILED"),
    (lambda u, n: health.Health(200, 600.0, "x", 0), "FAILED"),
    (lambda u, n: health.Health(None, None, None, None, "unreachable"), "FAILED")])
def test_verify_live_freshness_is_a_real_customer_check(tmp_path, probe, expect):
    assert build(tmp_path, jobs=[verify_job()], probe=probe).run_job("verify-job").status == expect


def th_job():
    return mkjob("task-health", lane="fast", **{"class": "read_only"}, steps=[{"id": "tasks-check", "kind": "builtin", "builtin": "task_health"}])


def test_task_health_flags_disabled_failing_and_stale_tasks(tmp_path):
    def task(**kw):
        base = {"name": "CDB-APEX-GUARDIAN-V1", "state": "Ready", "enabled": True, "last_run": T0 - timedelta(minutes=3),
                "last_result": 0, "next_run": None, "missed": 0}
        base.update(kw)
        return base
    for tasks, needle in [([task(enabled=False)], "disabled"), ([task(last_result=1)], "last result 1"),
                          ([task(last_run=T0 - timedelta(hours=2))], "no run within 15"), ([], "not found")]:
        e = build(tmp_path / needle.replace(" ", "_"), jobs=[th_job()], tasks=FakeTasks(tasks=tasks))
        assert e.run_job("task-health").status == "SUCCESS"
        assert any(needle in s for s in e.sent), (needle, e.sent)
    healthy = build(tmp_path / "ok", jobs=[th_job()], tasks=FakeTasks(tasks=[task()]))
    healthy.run_job("task-health")
    assert healthy.sent == []
    na = build(tmp_path / "na", jobs=[th_job()], tasks=FakeTasks(available=False))
    assert na.run_job("task-health").status == "SUCCESS" and na.sent == []
    err = build(tmp_path / "err", jobs=[th_job()], tasks=FakeTasks(list_error="access denied"))
    err.run_job("task-health")
    assert any("Cannot list" in s for s in err.sent)


# ---------------------------------------------------------------------------------- status / journal / CLI / shipped registry
def test_status_and_journal_redaction(tmp_path):
    e = build(tmp_path, run=Runner(fail(1, "token=abcdef123456789 leaked")))
    e.run_job("demo-job")
    s = e.status()
    assert s["jobs"][0]["last_status"] == "FAILED" and s["jobs"][0]["recent"][0]["status"] == "FAILED"
    journal = "".join(p.read_text() for p in (e.data / "journal").glob("*.jsonl"))
    assert "abcdef123456789" not in journal and "run_end" in journal
    runs = json.dumps(e.store.recent_runs("demo-job"))
    assert "abcdef123456789" not in runs


def run_cli(tmp_path, *args):
    return subprocess.run([sys.executable, "-I", str(ROOT / "ops" / "local_factory" / "cli.py"), "--data", str(tmp_path / "d"), *args],
                          capture_output=True, text=True, timeout=120)


def test_cli_validate_status_dry_run_selftest_and_errors(tmp_path):
    v = run_cli(tmp_path, "validate")
    assert v.returncode == 0 and "freshness-watchdog" in v.stdout
    t = run_cli(tmp_path, "tick", "--lane", "fast", "--dry-run")
    assert t.returncode == 0 and json.loads(t.stdout)["dry_run"] is True
    assert json.loads(run_cli(tmp_path, "status").stdout)["jobs"]
    assert "SELFTEST_PASS" in run_cli(tmp_path, "selftest").stdout
    assert run_cli(tmp_path, "run", "no-such-job").returncode == 2
    bad = tmp_path / "bad.json"
    bad.write_text('{"schema": "nope"}')
    b = subprocess.run([sys.executable, "-I", str(ROOT / "ops" / "local_factory" / "cli.py"), "--data", str(tmp_path / "d"),
                        "--registry", str(bad), "validate"], capture_output=True, text=True)
    assert b.returncode == 2 and "REGISTRY_INVALID" in b.stderr


def test_a_failing_job_never_fails_the_tick_process(tmp_path):
    reg = tmp_path / "r.json"
    reg.write_text(json.dumps({"schema": registry.SCHEMA, "settings": {"health_url": "https://example.test/h"}, "jobs": [
        mkjob("always-fails", steps=[{"id": "fail-step", "kind": "command", "argv": [sys.executable, "-c", "raise SystemExit(7)"]}])]}))
    p = subprocess.run([sys.executable, "-I", str(ROOT / "ops" / "local_factory" / "cli.py"), "--data", str(tmp_path / "d"),
                        "--registry", str(reg), "tick", "--lane", "cycle"], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0 and json.loads(p.stdout)["jobs"][0]["result"]["status"] == "FAILED"


def test_shipped_registry_is_safe_by_default():
    reg = registry.load_registry(ROOT / "config" / "factory" / "jobs.json",
                                 {"REPO": str(ROOT), "PYTHON": sys.executable, "DATA": "/tmp/d"})
    assert reg.settings["authority"]["allow_modes"] == [], "ships deny-all: the owner must opt in"
    for j in reg.jobs:
        if j.klass == "publish":
            assert j.requires_authority and not j.enabled, f"{j.id}: publish jobs ship disabled and gated"
        assert j.interval_minutes >= registry.MIN_INTERVAL_MINUTES
        if j.enabled:
            assert all(registry.TEMPLATE_MARK not in a for s in j.steps for a in s.argv)
    enabled = {j.id for j in reg.jobs if j.enabled}
    assert {"freshness-watchdog", "automation-task-health"} <= enabled
    assert all(j.klass == "read_only" for j in reg.jobs if j.enabled), "shipped enabled jobs must be read-only"
    assert all(w["name"].startswith("CDB-APEX-") for w in reg.settings["watched_tasks"])
    # apex_freshness_monitor_v1_0_1.py mirrors PRODUCTION state in its exit code: 0 fresh, 2 warning (>=4 h), 3 outage/stale.
    # Those mean "the monitor ran and reported", so they are OK for task health; 1/4/5 mean the monitor itself is unhealthy.
    fm = next(w for w in reg.settings["watched_tasks"] if w["name"] == "CDB-APEX-INTEL-FRESHNESS-V1")
    assert set(fm["ok_results"]) == {0, 2, 3} and not {1, 4, 5} & set(fm["ok_results"])
    # publish trigger aligned with that monitor's 14,400 s intervention threshold (4 h = 120 min before the 6 h limit)
    assert reg.settings["watchdog"]["trigger_minutes_before_limit"] == 120


def test_every_factory_file_is_tracked_not_gitignored():
    """Regression: .gitignore `_*.py` silently dropped __init__.py/__main__.py from a clean checkout/archive."""
    import shutil
    if not shutil.which("git") or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    files = [p for p in (ROOT / "ops" / "local_factory").rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    files += [p for p in (ROOT / "config" / "factory").rglob("*") if p.is_file()]
    assert files
    ignored = [str(p.relative_to(ROOT)) for p in files
               if subprocess.run(["git", "check-ignore", "-q", str(p)], cwd=str(ROOT)).returncode == 0]
    assert not ignored, f"files excluded by .gitignore (missing from clones/archives): {ignored}"
    assert not [p for p in files if p.name.startswith("_")], "avoid underscore-named files: .gitignore excludes _*.py"


def test_step_detail_is_visible_so_a_quiet_success_can_be_audited(tmp_path):
    """Regression (found on the Windows host): task_health returns SUCCESS even when listing the tasks fails,
    so the failure must be visible in run output, journal and status -- not only in an alert."""
    err = build(tmp_path, jobs=[th_job()], tasks=FakeTasks(list_error="Get-ScheduledTask: access denied"))
    res = err.run_job("task-health")
    assert res.status == "SUCCESS" and "listing failed" in res.steps[0]["detail"]
    st = err.status()["jobs"][0]
    assert st["last_steps"][0]["outcome"] == "ok" and "access denied" in st["last_steps"][0]["detail"]
    journal = "".join(p.read_text() for p in (err.data / "journal").glob("*.jsonl"))
    assert "access denied" in journal and '"steps"' in journal
    good = build(tmp_path / "g", jobs=[th_job()], tasks=FakeTasks(tasks=[{"name": "CDB-APEX-GUARDIAN-V1", "state": "Ready", "enabled": True,
              "last_run": T0 - timedelta(minutes=2), "last_result": 0, "next_run": None, "missed": 0}]))
    good.run_job("task-health")
    assert good.status()["jobs"][0]["last_steps"][0]["detail"] == "all watched tasks healthy"


def test_task_health_ok_results_lets_an_expected_nonzero_exit_through_but_nothing_else(tmp_path):
    """A monitor task may exit non-zero BY DESIGN (e.g. 3 = "feed stale"); that must be configurable per task,
    without masking a genuine failure code."""
    def task(code):
        return [{"name": "CDB-APEX-GUARDIAN-V1", "state": "Ready", "enabled": True, "last_run": T0 - timedelta(minutes=2),
                 "last_result": code, "next_run": None, "missed": 0}]
    strict = build(tmp_path / "a", jobs=[th_job()], tasks=FakeTasks(tasks=task(3)))
    strict.run_job("task-health")
    assert any("last result 3" in s for s in strict.sent) and "last result 3" in strict.status()["jobs"][0]["last_steps"][0]["detail"]
    w = [{"name": "CDB-APEX-GUARDIAN-V1", "max_age_minutes": 15, "ok_results": [0, 3]}]
    lenient = build(tmp_path / "b", jobs=[th_job()], tasks=FakeTasks(tasks=task(3)), watched=w)
    lenient.run_job("task-health")
    assert lenient.sent == []
    other = build(tmp_path / "c", jobs=[th_job()], tasks=FakeTasks(tasks=task(1)), watched=w)
    other.run_job("task-health")
    assert any("last result 1" in s for s in other.sent), "an unlisted exit code is still a problem"


@pytest.mark.parametrize("bad", ["3", [-1], [2**33], [True], [3.5], 3])
def test_registry_rejects_malformed_ok_results(bad):
    from local_factory import registry as reg
    d = {"schema": reg.SCHEMA, "settings": {"health_url": "https://x.test/h", "watched_tasks": [
        {"name": "CDB-APEX-GUARDIAN-V1", "max_age_minutes": 15, "ok_results": bad}]},
         "jobs": [mkjob()]}
    with pytest.raises(reg.RegistryError, match="ok_results"):
        reg.parse_registry(d, {"REPO": "/r", "PYTHON": "/p", "DATA": "/d"})
