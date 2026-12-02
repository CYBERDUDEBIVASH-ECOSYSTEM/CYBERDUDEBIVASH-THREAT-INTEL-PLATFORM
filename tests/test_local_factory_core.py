"""Local factory scheduler: registry, locks, process execution, redaction, controls, health, alerts, store.
No network, no Windows, no production access."""
import copy
import json
import os
import sys
import time
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ops"))
from local_factory import alerts, controls, health, procs, redact, registry, store  # noqa: E402
from local_factory.locking import FileLock  # noqa: E402

CTX = {"REPO": "/repo", "PYTHON": "/py", "DATA": "/data"}
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)


def job(**over):
    base = {"id": "demo-job", "description": "d", "tier": "P1", "class": "read_only", "lane": "fast", "enabled": True,
            "interval_minutes": 30, "steps": [{"id": "s1", "kind": "command", "argv": ["${PYTHON}", "x.py"]}]}
    base.update(over)
    return base


def doc(*jobs, **settings):
    return {"schema": registry.SCHEMA, "settings": {"health_url": "https://example.test/api/health", **settings},
            "jobs": list(jobs) or [job()]}


# ----------------------------------------------------------------------------- registry
def test_registry_valid_and_placeholders_expand():
    reg = registry.parse_registry(doc(), CTX)
    assert reg.jobs[0].steps[0].argv == ("/py", "x.py")
    assert reg.job("demo-job").lock_group == "demo-job"


@pytest.mark.parametrize("mutate,msg", [
    (lambda d: d.update(extra=1), "unknown keys"),
    (lambda d: d["jobs"][0].update(shell="cmd /c x"), "unknown keys"),
    (lambda d: d["jobs"][0].update(id="Bad Id"), "invalid"),
    (lambda d: d["jobs"][0].update(interval_minutes=1), "interval_minutes"),
    (lambda d: d["jobs"][0].update(lane="turbo"), "lane"),
    (lambda d: d["jobs"][0]["steps"][0].update(argv="python x.py"), "argv"),
    (lambda d: d["jobs"][0]["steps"][0].update(argv=["${HOME}/x"]), "not allowed"),
    (lambda d: d["jobs"][0]["steps"][0].update(argv=["a@@b"]), "template marker"),
    (lambda d: d["jobs"][0].update(steps=[{"id": "task1", "kind": "scheduled_task", "task_name": "CDB-SOC-Worker-Task"}]), "CDB-APEX"),
    (lambda d: d["jobs"][0].update(steps=[{"id": "task1", "kind": "scheduled_task", "task_name": "CDB-APEX-X; rm -rf"}]), "CDB-APEX"),
    (lambda d: d["jobs"][0].update(steps=[{"id": "bi1", "kind": "builtin", "builtin": "run_anything"}]), "builtin"),
    (lambda d: d["jobs"][0].update(**{"class": "publish"}), "requires_authority"),
    (lambda d: d["jobs"][0]["steps"][0].update(env_passthrough=["lower"]), "env_passthrough"),
    (lambda d: d["jobs"].append(copy.deepcopy(d["jobs"][0])), "duplicate"),
    (lambda d: d["settings"].update(health_url="http://insecure.test"), "https"),
    (lambda d: d["settings"].update(watchdog={"trigger_minutes_before_limit": 10, "warn_minutes_before_limit": 20, "critical_minutes_before_limit": 30}), "critical < warn"),
])
def test_registry_rejects_unsafe_or_malformed(mutate, msg):
    d = copy.deepcopy(doc())
    mutate(d)
    with pytest.raises(registry.RegistryError, match=msg):
        registry.parse_registry(d, CTX)


def test_disabled_template_may_keep_markers_but_enabled_may_not():
    t = job(enabled=False, steps=[{"id": "s1", "kind": "command", "argv": ["@@FILL_ME@@"]}])
    assert registry.parse_registry(doc(t), CTX).jobs[0].enabled is False
    with pytest.raises(registry.RegistryError, match="template marker"):
        registry.parse_registry(doc(dict(t, enabled=True)), CTX)


def test_publish_job_with_authority_is_accepted_and_duplicate_json_keys_rejected(tmp_path):
    ok = job(**{"class": "publish"}, requires_authority=True)
    assert registry.parse_registry(doc(ok), CTX).jobs[0].requires_authority
    p = tmp_path / "r.json"
    p.write_text('{"schema":"x","schema":"y","jobs":[]}')
    with pytest.raises(registry.RegistryError, match="duplicate JSON key"):
        registry.load_registry(p, CTX)


# ----------------------------------------------------------------------------- locking
def test_file_lock_is_exclusive_and_releasable(tmp_path):
    a, b = FileLock(tmp_path / "x.lock"), FileLock(tmp_path / "x.lock")
    assert a.try_acquire() and a.try_acquire()  # idempotent for the holder
    assert not b.try_acquire()
    a.release()
    assert b.try_acquire()
    b.release()
    with pytest.raises(BlockingIOError):
        with FileLock(tmp_path / "y.lock"):
            with FileLock(tmp_path / "y.lock"):
                pass


# ----------------------------------------------------------------------------- procs
def test_run_argv_success_timeout_and_unstartable():
    ok = procs.run_argv([sys.executable, "-c", "print('hello')"], 20)
    assert (ok.exit_code, ok.timed_out) == (0, False) and "hello" in ok.tail
    t0 = time.monotonic()
    slow = procs.run_argv([sys.executable, "-c", "import time; time.sleep(60)"], 1)
    assert slow.timed_out and slow.exit_code is None and time.monotonic() - t0 < 15
    assert procs.run_argv(["/definitely/not/a/binary"], 5).error.startswith("cannot start")
    with pytest.raises(ValueError):
        procs.run_argv("python -c 1", 5)  # shell strings are refused


@pytest.mark.skipif(os.name == "nt", reason="posix process-group check")
def test_timeout_kills_the_whole_process_tree(tmp_path):
    marker = tmp_path / "child_alive"
    code = ("import subprocess,sys,time;"
            f"subprocess.Popen([sys.executable,'-c',\"import time,pathlib;time.sleep(3);pathlib.Path(r'{marker}').write_text('x')\"]);"
            "time.sleep(60)")
    procs.run_argv([sys.executable, "-c", code], 1)
    time.sleep(4.5)
    assert not marker.exists(), "child outlived the killed parent"


def test_environment_is_an_allowlist_and_secrets_never_leak_by_default():
    base = {"PATH": "/bin", "TELEGRAM_OPS_BOT_TOKEN": "secret", "AWS_SECRET_ACCESS_KEY": "s", "HOME": "/h", "CUSTOM_OK": "1"}
    env = procs.build_env(base=base)
    assert "TELEGRAM_OPS_BOT_TOKEN" not in env and "AWS_SECRET_ACCESS_KEY" not in env and env["PATH"] == "/bin"
    env = procs.build_env(["CUSTOM_OK"], base)
    assert env["CUSTOM_OK"] == "1" and env["PYTHONUTF8"] == "1"
    out = procs.run_argv([sys.executable, "-c", "import os;print(os.environ.get('MY_SECRET','absent'))"], 20,
                         env=procs.build_env(base={"PATH": os.environ.get("PATH", ""), "MY_SECRET": "x"}))
    assert "absent" in out.tail


def test_output_tail_is_bounded():
    r = procs.run_argv([sys.executable, "-c", "print('A'*200000)"], 30)
    assert len(r.tail) <= procs.TAIL_BYTES + 8


# ----------------------------------------------------------------------------- redact
@pytest.mark.parametrize("secret", [
    "Bearer abcdefghijklmnopqrstuv", "123456789:AAEhBOweik6ad6PsWJFNefsJQ4Tz5wxYzAB", "AKIAABCDEFGHIJKLMNOP",
    "ghp_abcdefghijklmnopqrstuvwxyz0123", "api_key=supersecretvalue99", "password: hunter2hunter2",
])
def test_redaction_removes_secrets(secret):
    out = redact.redact(f"before {secret} after")
    assert secret.split("=")[-1].split(":")[-1].strip() not in out or "REDACTED" in out
    assert "REDACTED" in out


def test_redaction_truncates_and_preserves_plain_text():
    assert redact.redact("plain status ok") == "plain status ok"
    assert "truncated" in redact.redact("x" * 9000, limit=100)


# ----------------------------------------------------------------------------- controls
def test_stop_files(tmp_path):
    assert controls.stop_requested(tmp_path, "j") is None
    (tmp_path / "STOP-j").write_text("")
    assert controls.stop_requested(tmp_path, "j").endswith("STOP-j")
    assert controls.stop_requested(tmp_path, "other") is None
    (tmp_path / "STOP").write_text("")
    assert controls.stop_requested(tmp_path, "other").endswith("STOP")
    ext = tmp_path / "elsewhere" / "STOP"
    ext.parent.mkdir()
    (tmp_path / "STOP").unlink()
    assert controls.stop_requested(tmp_path, None, [str(ext)]) is None
    ext.write_text("")
    assert controls.stop_requested(tmp_path, None, [str(ext)]) == str(ext)


def test_authority_is_default_deny_and_read_only(tmp_path):
    f = tmp_path / "authority-state.json"
    cfg = {"path": str(f), "mode_key": "mode", "allow_modes": []}
    assert controls.authority_decision(cfg)[0] is False  # missing file
    f.write_text("not json")
    assert controls.authority_decision(cfg)[0] is False
    f.write_text(json.dumps({"mode": "deny_all"}))
    assert controls.authority_decision(dict(cfg, allow_modes=["guarded_release"]))[0] is False
    f.write_text(json.dumps({"mode": "guarded_release"}))
    assert controls.authority_decision(cfg)[0] is False, "empty allow_modes must deny everything"
    before = (f.read_bytes(), f.stat().st_mtime_ns)
    ok, why = controls.authority_decision(dict(cfg, allow_modes=["guarded_release"]))
    assert ok and "guarded_release" in why
    assert (f.read_bytes(), f.stat().st_mtime_ns) == before, "authority file must never be modified"
    f.write_text(json.dumps({"mode": ["guarded_release"]}))
    assert controls.authority_decision(dict(cfg, allow_modes=["guarded_release"]))[0] is False
    f.write_text(" " * (controls.MAX_AUTHORITY_BYTES + 1))
    assert controls.authority_decision(dict(cfg, allow_modes=["x"]))[0] is False
    assert controls.authority_decision({"path": "", "allow_modes": ["x"]})[0] is False


# ----------------------------------------------------------------------------- health
WD = {"trigger_minutes_before_limit": 90, "warn_minutes_before_limit": 60, "critical_minutes_before_limit": 30}
MAXAGE = 21600.0


@pytest.mark.parametrize("age,expected", [
    (None, health.UNKNOWN), (0, health.FRESH), (16199, health.FRESH), (16200, health.TRIGGER), (17999, health.TRIGGER),
    (18000, health.WARN), (19800, health.CRITICAL), (21600, health.CRITICAL), (21601, health.EXPIRED), (999999, health.EXPIRED)])
def test_classify_thresholds(age, expected):
    assert health.classify(age, MAXAGE, WD) == expected


class _Resp:
    def __init__(self, status, body):
        self.status, self._b = status, body

    def read(self, n=-1):
        return self._b[:n] if n and n > 0 else self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def opener_for(status, body):
    def op(req, timeout=0):
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, "x", {}, __import__("io").BytesIO(body))
        return _Resp(status, body)
    return op


def test_probe_parses_the_real_503_stale_response_and_prefers_generated_at():
    body = json.dumps({"status": "degraded", "intelligence": {"status": "stale", "generated_at": "2026-11-30T09:39:48Z",
                                                                "age_seconds": 1, "advisory_count": 500}}).encode()
    h = health.probe("https://x.test/h", NOW, opener=opener_for(503, body))
    assert h.http_status == 503 and h.advisory_count == 500 and not h.error
    assert h.age_seconds == pytest.approx((NOW - datetime(2026, 11, 30, 9, 39, 48, tzinfo=timezone.utc)).total_seconds())


def test_probe_falls_back_to_age_seconds_and_reports_bad_inputs():
    h = health.probe("https://x.test/h", NOW, opener=opener_for(200, json.dumps({"age_seconds": 120.0}).encode()))
    assert h.age_seconds == 120.0
    assert health.probe("http://x.test/h", NOW).error == "health url must be https"
    assert health.probe("https://x.test/h", NOW, opener=opener_for(200, b"<html>")).error == "non-JSON response"
    assert health.probe("https://x.test/h", NOW, opener=opener_for(200, b"{" + b" " * health.MAX_BODY)).error == "response too large"

    def boom(req, timeout=0):
        raise urllib.error.URLError("dns")
    assert health.probe("https://x.test/h", NOW, opener=boom).error.startswith("unreachable")


def test_contract_max_age_reads_the_ssot_json(tmp_path):
    (tmp_path / "c.json").write_text(json.dumps({"max_public_manifest_age_hours": 6}))
    assert health.contract_max_age_seconds(tmp_path, "c.json") == 21600.0
    real = Path(__file__).resolve().parents[1]
    assert health.contract_max_age_seconds(real, "config/public_freshness_contract.json") == 21600.0


# ----------------------------------------------------------------------------- store + alerts
def make_store(tmp_path):
    return store.Store(tmp_path / "state.sqlite3")


def test_store_state_roundtrip_force_due_and_guards(tmp_path):
    s = make_store(tmp_path)
    assert s.state("j").consecutive_failures == 0 and not s.state("j").parked
    s.update_state("j", consecutive_failures=2, parked=True, parked_reason="r", last_success_at=NOW, next_attempt_after=NOW)
    st = s.state("j")
    assert (st.consecutive_failures, st.parked, st.parked_reason, st.last_success_at) == (2, True, "r", NOW)
    s.force_due("j")
    st = s.state("j")
    assert st.last_success_at is None and st.next_attempt_after is None and st.parked, "force_due must not unpark"
    with pytest.raises(ValueError):
        s.update_state("j", bogus=1)
    assert s.integrity_check() == "ok"
    assert s._db.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    s.kv_set("k", {"a": 1}, NOW)
    assert s.kv_get("k") == {"a": 1} and s.kv_get("missing") is None
    s.close()


def test_store_refuses_a_newer_schema(tmp_path):
    s = make_store(tmp_path)
    s._db.execute("UPDATE meta SET value='99' WHERE key='schema_version'")
    s.close()
    with pytest.raises(RuntimeError, match="newer"):
        make_store(tmp_path)


def make_notifier(tmp_path, env, sent):
    s = make_store(tmp_path)
    journal = []
    n = alerts.Notifier(s, lambda e, f: journal.append((e, f)), 60, 30, env=env,
                        sender=lambda tok, chat, text: sent.append((tok, chat, text)) or True)
    return n, journal


def test_alert_dedupe_escalation_repeat_and_resolve(tmp_path):
    sent = []
    n, journal = make_notifier(tmp_path, {"TELEGRAM_OPS_BOT_TOKEN": "t", "TELEGRAM_OPS_CHAT_ID": "c"}, sent)
    assert n.notify("k", "warn", "T", "b", NOW) is True
    assert n.notify("k", "warn", "T", "b", NOW + timedelta(minutes=10)) is False  # deduped
    assert n.notify("k", "critical", "T", "b", NOW + timedelta(minutes=11)) is True  # escalation
    assert n.notify("k", "critical", "T", "b", NOW + timedelta(minutes=20)) is False
    assert n.notify("k", "critical", "T", "b", NOW + timedelta(minutes=45)) is True  # repeat after 30 min
    n.resolve("k")
    assert n.notify("k", "warn", "T", "b", NOW + timedelta(minutes=46)) is True  # fresh after resolve
    assert len(sent) == 4 and all(ev == "alert" for ev, _ in journal)


def test_alerts_use_only_the_ops_channel_and_redact(tmp_path):
    sent = []
    env = {"TELEGRAM_BOT_TOKEN": "PUBLIC", "TELEGRAM_CHAT_ID": "PUBLICCHAT"}  # the public channel must never be used
    n, journal = make_notifier(tmp_path, env, sent)
    n.notify("a", "warn", "T", "b", NOW)
    assert sent == [] and journal[0][1]["channel_configured"] is False and journal[0][1]["delivered"] is False
    sent2 = []
    n2, _ = make_notifier(tmp_path / "b", {"TELEGRAM_OPS_BOT_TOKEN": "OPS", "TELEGRAM_OPS_CHAT_ID": "OPSCHAT",
                                           "TELEGRAM_BOT_TOKEN": "PUBLIC"}, sent2)
    n2.notify("a", "warn", "T", "leak Bearer abcdefghijklmnopqrstuv end", NOW)
    assert sent2[0][:2] == ("OPS", "OPSCHAT") and "abcdefghijklmnopqrstuv" not in sent2[0][2]
    src = (Path(__file__).resolve().parents[1] / "ops" / "local_factory" / "alerts.py").read_text(encoding="utf-8")
    assert "TELEGRAM_BOT_TOKEN" not in src.replace("TELEGRAM_OPS_BOT_TOKEN", "") and "TELEGRAM_CHAT_ID" not in src.replace("TELEGRAM_OPS_CHAT_ID", "")
