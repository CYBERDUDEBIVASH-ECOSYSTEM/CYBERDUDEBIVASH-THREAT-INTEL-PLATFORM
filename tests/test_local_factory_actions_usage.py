"""GitHub Actions run-volume circuit breaker (read-only, alert-only): parsing, thresholds, the engine builtin, the shipped
registry. Deterministic: fake clock and scripted `gh` runner; nothing here touches the network or GitHub."""
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "ops"))
sys.path.insert(0, str(HERE))
from local_factory import actions_usage as au, registry  # noqa: E402
from local_factory.procs import ProcResult  # noqa: E402
from test_local_factory_engine import Runner, build, fail, mkjob, ok  # noqa: E402

LIMITS = {"daily_run_cap": 150, "warn_fraction": 0.5, "critical_fraction": 0.8, "hourly_burst_limit": 40}
REPO = "Example-Org/example-repo"


def guard_job():
    return mkjob("actions-usage-guard", **{"class": "read_only", "lane": "fast", "interval_minutes": 60,
                                           "steps": [{"id": "usage", "kind": "builtin", "builtin": "actions_usage", "timeout_s": 60}]})


def guard(tmp_path, *script, limits=LIMITS, repo=REPO):
    runner = Runner(*script)
    e = build(tmp_path, jobs=[guard_job()], run=runner)
    e.reg.settings["actions_usage"] = {"repo": repo, "budget_file": "config/actions_budget.json"}
    if limits is not None:
        (e.tmp / "repo" / "config" / "actions_budget.json").write_text(json.dumps({"runtime_guard": limits}))
    return e, runner


# ------------------------------------------------------------------------------------------------ limits
def test_load_limits_accepts_the_shipped_budget():
    got = au.load_limits(ROOT / "config" / "actions_budget.json")
    assert got["daily_run_cap"] >= 1 and 0 < got["warn_fraction"] < got["critical_fraction"] <= 1


@pytest.mark.parametrize("bad", [
    {}, {"daily_run_cap": 0, "warn_fraction": .5, "critical_fraction": .8, "hourly_burst_limit": 1},
    {"daily_run_cap": 150.0, "warn_fraction": .5, "critical_fraction": .8, "hourly_burst_limit": 40},
    {"daily_run_cap": True, "warn_fraction": .5, "critical_fraction": .8, "hourly_burst_limit": 1},
    {"daily_run_cap": 150, "warn_fraction": .9, "critical_fraction": .8, "hourly_burst_limit": 40},
    {"daily_run_cap": 150, "warn_fraction": 0, "critical_fraction": .8, "hourly_burst_limit": 40},
    {"daily_run_cap": 150, "warn_fraction": .5, "critical_fraction": 1.5, "hourly_burst_limit": 40},
    {"daily_run_cap": 150, "warn_fraction": .5, "critical_fraction": .8, "hourly_burst_limit": 151},
    {"daily_run_cap": 150, "warn_fraction": "x", "critical_fraction": .8, "hourly_burst_limit": 40},
])
def test_load_limits_rejects_invalid_budgets(tmp_path, bad):
    f = tmp_path / "b.json"
    f.write_text(json.dumps({"runtime_guard": bad}))
    with pytest.raises(au.UsageConfigError):
        au.load_limits(f)


def test_load_limits_rejects_missing_or_garbled_files(tmp_path):
    with pytest.raises(au.UsageConfigError):
        au.load_limits(tmp_path / "missing.json")
    (tmp_path / "g.json").write_text("{not json")
    with pytest.raises(au.UsageConfigError):
        au.load_limits(tmp_path / "g.json")


# ------------------------------------------------------------------------------------------------ classification
@pytest.mark.parametrize("day,state", [(0, au.OK), (74, au.OK), (75, au.WARN), (119, au.WARN), (120, au.CRITICAL), (900, au.CRITICAL)])
def test_daily_thresholds(day, state):
    assert au.classify(au.Sample(day, 0), LIMITS)[0] == state


@pytest.mark.parametrize("hour,burst", [(0, False), (39, False), (40, True), (200, True)])
def test_hourly_burst_is_independent_of_the_daily_state(hour, burst):
    st, b, nums = au.classify(au.Sample(10, hour), LIMITS)
    assert st == au.OK and b is burst and nums["runs_1h"] == hour


# ------------------------------------------------------------------------------------------------ the probe
def test_probe_makes_exactly_two_read_only_gets_with_correct_windows(tmp_path, monkeypatch):
    monkeypatch.setenv("TELEGRAM_OPS_BOT_TOKEN", "alert-secret")
    monkeypatch.setenv("CDB_BACKUP_ENCRYPTION_KEY", "backup-secret")
    monkeypatch.setenv("GH_TOKEN", "read-only-gh-token")
    e, runner = guard(tmp_path, ok("12\n"), ok("3\n"))
    res = e.run_job("actions-usage-guard")
    assert res.status == "SUCCESS" and len(runner.calls) == 2
    now = e.clock()
    for call, hours in zip(runner.calls, (24, 1)):
        argv = call["argv"]
        assert argv[:5] == ["gh", "api", "-X", "GET", f"repos/{REPO}/actions/runs"]
        assert "per_page=1" in argv and ".total_count" in argv
        assert not set(argv) & {"POST", "PUT", "PATCH", "DELETE", "disable", "enable", "workflow", "run"}
        created = [a for a in argv if a.startswith("created=>=")][0]
        assert created == "created=>=" + (now - __import__("datetime").timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    # the subprocess environment is the factory allowlist plus GH_TOKEN/GITHUB_TOKEN only: no other credential reaches `gh`
    env = runner.calls[0]["env"]
    assert env.get("GH_TOKEN") == "read-only-gh-token"
    assert not {"TELEGRAM_OPS_BOT_TOKEN", "CDB_BACKUP_ENCRYPTION_KEY"} & set(env)


def test_a_stray_banner_line_does_not_break_parsing(tmp_path):
    e, _ = guard(tmp_path, ok("A new release of gh is available\n42\n"), ok("7"))
    assert e.run_job("actions-usage-guard").steps[0]["detail"].startswith("ok: 42/150 in 24h, 7 in 1h")


# ------------------------------------------------------------------------------------------------ engine behaviour
def test_quiet_day_sends_no_alert(tmp_path):
    e, _ = guard(tmp_path, ok("20"), ok("2"))
    assert e.run_job("actions-usage-guard").status == "SUCCESS" and e.sent == []


def test_warn_alerts_with_the_owner_action_and_never_disables_anything(tmp_path):
    e, runner = guard(tmp_path, ok("80"), ok("5"))
    assert e.run_job("actions-usage-guard").status == "SUCCESS"
    assert len(e.sent) == 1 and "[WARN]" in e.sent[0] and "53.3%" in e.sent[0]
    assert f"gh workflow disable <file> --repo {REPO}" in e.sent[0] and "never disables workflows itself" in e.sent[0]
    assert len(runner.calls) == 2  # only the two GETs


def test_critical_and_burst_are_separate_alerts_and_recovery_resolves_them(tmp_path):
    e, _ = guard(tmp_path, ok("130"), ok("55"), ok("10"), ok("1"))
    assert e.run_job("actions-usage-guard").status == "SUCCESS"
    assert any("[CRITICAL]" in t and "86.7%" in t for t in e.sent)
    assert any("burst: 55 runs in the last hour" in t for t in e.sent)
    assert e.store.alert_row("actions-usage") is not None and e.store.alert_row("actions-burst") is not None
    e.clock.advance(minutes=61)
    assert e.run_job("actions-usage-guard").status == "SUCCESS"
    assert e.store.alert_row("actions-usage") is None and e.store.alert_row("actions-burst") is None


@pytest.mark.parametrize("bad", [fail(4, "gh: To get started with GitHub CLI, please run: gh auth login"),
                                 ProcResult(None, True, "", 45.0), ProcResult(0, False, "not a number", 0.1),
                                 ProcResult(None, False, "", 0.0, error="spawn failed")])
def test_unavailable_usage_warns_once_and_never_fails_the_job(tmp_path, bad):
    e, _ = guard(tmp_path, bad)
    res = e.run_job("actions-usage-guard")
    assert res.status == "SUCCESS" and "usage unavailable" in res.steps[0]["detail"]
    assert len(e.sent) == 1 and "Cannot read GitHub Actions run counts" in e.sent[0]
    assert not e.store.state("actions-usage-guard").parked


def test_a_failure_on_the_second_call_is_also_reported_not_guessed(tmp_path):
    e, _ = guard(tmp_path, ok("100"), fail(1, "rate limited"))
    res = e.run_job("actions-usage-guard")
    assert res.status == "SUCCESS" and "usage unavailable" in res.steps[0]["detail"]
    assert not any("GitHub Actions usage" in t for t in e.sent)


def test_unconfigured_repo_or_bad_budget_is_a_quiet_ok_or_a_config_alert(tmp_path):
    e, runner = guard(tmp_path, repo="")
    assert e.run_job("actions-usage-guard").steps[0]["detail"] == "actions_usage.repo not configured" and runner.calls == []
    e2, runner2 = guard(tmp_path / "b", limits=None)
    res = e2.run_job("actions-usage-guard")
    assert res.status == "SUCCESS" and runner2.calls == [] and any("no valid runtime_guard" in t for t in e2.sent)


# ------------------------------------------------------------------------------------------------ registry
def test_shipped_registry_has_the_guard_read_only_and_enabled():
    reg = registry.load_registry(ROOT / "config" / "factory" / "jobs.json", {"REPO": str(ROOT), "PYTHON": "py", "DATA": "d"})
    job = reg.job("actions-usage-guard")
    assert job.klass == "read_only" and job.enabled and not job.requires_authority
    assert [s.builtin for s in job.steps] == ["actions_usage"]
    assert reg.settings["actions_usage"]["repo"].count("/") == 1
    assert reg.settings["actions_usage"]["budget_file"] == "config/actions_budget.json"


def _doc(**au_settings):
    return {"schema": registry.SCHEMA, "jobs": [guard_job()],
            "settings": {"health_url": "https://example.test/h", "actions_usage": au_settings}}


@pytest.mark.parametrize("bad", [{"repo": "no-slash"}, {"repo": "a b/c"}, {"repo": "a/b/c"}, {"repo": "a/b; rm -rf"},
                                 {"budget_file": "/etc/passwd"}, {"budget_file": "..\\secrets.json"}, {"budget_file": "C:\\x.json"},
                                 {"budget_file": "../x.json"}, {"budget_file": ""}, {"unknown": 1}])
def test_registry_rejects_unsafe_actions_usage_settings(bad):
    with pytest.raises(registry.RegistryError):
        registry.parse_registry(_doc(**bad), {"REPO": "r", "PYTHON": "py", "DATA": "d"})


def test_registry_defaults_keep_older_registries_valid():
    doc = _doc()
    doc["settings"].pop("actions_usage")
    reg = registry.parse_registry(doc, {"REPO": "r", "PYTHON": "py", "DATA": "d"})
    assert reg.settings["actions_usage"] == {"repo": "", "budget_file": "config/actions_budget.json"}
