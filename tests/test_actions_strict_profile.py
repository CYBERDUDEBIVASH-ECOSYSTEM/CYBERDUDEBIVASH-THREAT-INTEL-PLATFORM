"""Strict GitHub Actions usage profile v2 (P0 mandate): the run-budget ratchet.

`ops/actions_budget/actions_budget_audit.py` measures the worst-case number of workflow runs the
files in .github/workflows can generate. These tests make that number a ratchet: it may only go DOWN.

To lower a ceiling, migrate or consolidate workflows and edit config/actions_budget.json AND the
LEGACY_CEILINGS below in the same reviewed PR. Never raise either; never weaken a MANDATE target.
"""
import hashlib
import importlib.util
import json
import sys
import textwrap
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
TOOL = REPO / "ops" / "actions_budget" / "actions_budget_audit.py"
CONFIG = REPO / "config" / "actions_budget.json"
WORKFLOWS = REPO / ".github" / "workflows"

spec = importlib.util.spec_from_file_location("actions_budget_audit", TOOL)
ab = importlib.util.module_from_spec(spec)
sys.modules["actions_budget_audit"] = ab
spec.loader.exec_module(ab)

# The mandate. These constants are the only authority for targets; the config must equal them.
MANDATE_TARGETS = {
    "scheduled_runs_per_day": 1.0,
    "runs_per_pr_commit": 2,
    "runs_per_main_push": 2,
    "est_runs_per_day": 60,
    "automatic_without_concurrency": 0,
    "jobs_without_timeout": 0,
    "jobs_timeout_over_cap": 0,
    "non_ubuntu_jobs": 0,
    "automatic_workflows_with_secrets": 0,
    "automatic_chains": 0,
    "automatic_recon_keyword": 0,
    "invoked_with_concurrency": 0,
}
# The highest ceilings ever allowed. PR 1 measured 2026-12-02 (338 est/day); PR 2 (scheduled workflows leave
# Actions) lowered five of them; PR 3 (concurrency on the last three gates) lowered one more; PR 4 (one consolidated CI workflow) lowered three; PR 5 met the fan-out mandate (2 per PR commit, 2 per main push). Config ceilings must be <= these.
# Lower them together, never raise.
LEGACY_CEILINGS = {
    "scheduled_runs_per_day": 0.429,
    "runs_per_pr_commit": 2,
    "runs_per_main_push": 2,
    "est_runs_per_day": 52.43,
    "automatic_without_concurrency": 0,
    "jobs_without_timeout": 0,
    "jobs_timeout_over_cap": 1,
    "non_ubuntu_jobs": 0,
    "automatic_workflows_with_secrets": 3,
    "automatic_chains": 1,
    "automatic_recon_keyword": 0,
    "invoked_with_concurrency": 0,
}


# Workflows allowed to fire automatically in a freshly created or transferred repository (apply_actions_profile.py disables the
# rest on day one). It may only SHRINK. Every other workflow that has an automatic trigger today must be named in
# DISABLED_ON_DAY_ONE, so a NEW automatic workflow cannot appear without a conscious decision.
LEGACY_AUTOMATIC_ALLOWLIST = {"ci.yml", "pages-fast-publish.yml", "repository-integrity-check.yml", "sast-security-scan.yml",
                               "sbom-generation.yml"}
DISABLED_ON_DAY_ONE = {"revenue-orchestrator.yml"}  # repository_dispatch only; waits on the owner's answer about who dispatches


def test_automatic_allowlist_only_shrinks_and_every_automatic_workflow_is_decided():
    allow = set(json.loads(CONFIG.read_text(encoding="utf-8"))["automatic_allowlist"])
    assert allow <= LEGACY_AUTOMATIC_ALLOWLIST, f"allowlist grew: {allow - LEGACY_AUTOMATIC_ALLOWLIST}"
    automatic = {w["file"] for w in ab.load_workflows(WORKFLOWS) if ab._is_automatic(w)}
    undecided = automatic - allow - DISABLED_ON_DAY_ONE
    assert not undecided, f"new automatic workflow(s) need an explicit decision (allowlist or DISABLED_ON_DAY_ONE): {sorted(undecided)}"
    assert allow <= automatic, f"allowlisted without an automatic trigger (dead entry): {sorted(allow - automatic)}"


# The runtime circuit breaker (ops/local_factory/actions_usage.py) reads this block. It may only get STRICTER.
RUNTIME_GUARD_LIMITS = {"daily_run_cap": 150, "warn_fraction": 0.5, "critical_fraction": 0.8, "hourly_burst_limit": 40}


def test_runtime_guard_can_only_get_stricter():
    g = json.loads(CONFIG.read_text(encoding="utf-8"))["runtime_guard"]
    assert set(g) == set(RUNTIME_GUARD_LIMITS)
    assert g["daily_run_cap"] <= RUNTIME_GUARD_LIMITS["daily_run_cap"]
    assert g["warn_fraction"] <= RUNTIME_GUARD_LIMITS["warn_fraction"]
    assert g["critical_fraction"] <= RUNTIME_GUARD_LIMITS["critical_fraction"]
    assert g["hourly_burst_limit"] <= RUNTIME_GUARD_LIMITS["hourly_burst_limit"]
    assert g["warn_fraction"] < g["critical_fraction"] <= 1 and 1 <= g["hourly_burst_limit"] <= g["daily_run_cap"]


def test_runtime_cap_is_not_looser_than_the_mandated_daily_estimate_times_three():
    """The cap must stay in the same order of magnitude as the mandate (<= 60 est/day), not drift toward the 3-4x spike."""
    assert json.loads(CONFIG.read_text(encoding="utf-8"))["runtime_guard"]["daily_run_cap"] <= 3 * MANDATE_TARGETS["est_runs_per_day"]


def _tree_hash(path: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(path.rglob("*")):
        if p.is_file():
            h.update(p.name.encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def test_repo_is_within_every_ceiling():
    report = ab.audit(WORKFLOWS, CONFIG)
    assert not report["regressions"], (
        "Actions usage regressed past its ceiling: "
        + json.dumps({k: report["metrics"][k] for k in report["regressions"]}))


def test_config_targets_equal_the_mandate_and_ceilings_only_ratchet_down():
    cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    assert set(cfg["metrics"]) == set(ab.METRICS) == set(MANDATE_TARGETS) == set(LEGACY_CEILINGS)
    for name, entry in cfg["metrics"].items():
        assert entry["target"] == MANDATE_TARGETS[name], f"{name}: target weakened or changed"
        assert entry["ceiling"] <= LEGACY_CEILINGS[name], f"{name}: ceiling raised above its legacy maximum"


def test_mandate_target_is_internally_consistent():
    """The headline daily estimate at the mandated per-event limits must itself fit the daily target."""
    cfg = json.loads(CONFIG.read_text(encoding="utf-8"))["model"]
    t = MANDATE_TARGETS
    est = t["scheduled_runs_per_day"] + cfg["pr_commits_per_day"] * t["runs_per_pr_commit"] \
        + cfg["main_pushes_per_day"] * t["runs_per_main_push"]
    assert est <= t["est_runs_per_day"], est


@pytest.mark.parametrize("expr,expected", [
    ("0 1 * * *", 1.0),
    ("17 2 * * *", 1.0),
    ("0 8 * * 1", 1 / 7),
    ("*/15 * * * *", 96.0),
    ("0 */6 * * *", 4.0),
    ("0 8,10 * * *", 2.0),
    ("0 6 * * 1-5", 5 / 7),
    ("0 0 1 * *", 1 / 31),
    ("0 0 * * 7", 1 / 7),
    ("0 0 1 * 1", 1 / 31 + 1 / 7),
    ("0 3 * * mon", 1 / 7),
])
def test_cron_runs_per_day(expr, expected):
    assert ab.cron_runs_per_day(expr) == pytest.approx(expected)


@pytest.mark.parametrize("expr", ["", "* * * *", "61 * * * *", "0 25 * * *", "a b c d e", "*/0 * * * *"])
def test_bad_cron_is_a_configuration_error(expr):
    with pytest.raises(ab.AuditError):
        ab.cron_runs_per_day(expr)


def _write(tmp, name, body):
    (tmp / name).write_text(textwrap.dedent(body), encoding="utf-8")


MODEL = {"pr_commits_per_day": 10, "main_pushes_per_day": 5, "max_job_timeout_minutes": 30}


def test_fan_out_and_flags_on_a_synthetic_tree(tmp_path):
    _write(tmp_path, "a.yml", """
        name: A
        on:
          pull_request:
          push:
            branches: [main]
        concurrency: {group: a, cancel-in-progress: true}
        jobs:
          t: {runs-on: ubuntu-latest, timeout-minutes: 10, steps: [{run: echo ok}]}
    """)
    _write(tmp_path, "b.yml", """
        name: B
        on:
          pull_request: {types: [closed]}
          push: {branches: [develop]}
          schedule: [{cron: "0 3 * * 1"}]
        jobs:
          t:
            runs-on: windows-latest
            steps: [{run: "echo ${{ secrets.TOKEN_X }}"}]
    """)
    _write(tmp_path, "c.yml", """
        name: Bug Hunter
        on: {workflow_run: {workflows: [A], types: [completed]}}
        jobs:
          t: {runs-on: ubuntu-latest, timeout-minutes: 45, steps: [{run: nmap example.invalid}]}
    """)
    _write(tmp_path, "d.yml", """
        name: D
        on: workflow_dispatch
        jobs:
          t: {runs-on: ubuntu-latest, steps: [{run: echo manual}]}
    """)
    wfs = ab.load_workflows(tmp_path)
    m, _ = ab.measure(wfs, MODEL)
    assert m["runs_per_pr_commit"] == 1            # b's PR trigger only fires for `closed`
    assert m["runs_per_main_push"] == 1            # b pushes only to develop
    assert m["scheduled_runs_per_day"] == pytest.approx(1 / 7, abs=1e-4)
    assert m["est_runs_per_day"] == pytest.approx(1 / 7 + 10 + 5, abs=1e-3)
    assert m["automatic_without_concurrency"] == 2  # b and c; d is manual and ignored
    assert m["jobs_without_timeout"] == 1           # b's job; d is manual and ignored
    assert m["jobs_timeout_over_cap"] == 1          # c: 45 > 30
    assert m["non_ubuntu_jobs"] == 1                # b: windows
    assert m["automatic_workflows_with_secrets"] == 1
    assert m["automatic_chains"] == 1               # c
    assert m["automatic_recon_keyword"] == 1        # c: name + tool


def test_timeout_expression_counts_its_worst_case():
    assert ab._timeout_minutes("${{ github.event_name == 'schedule' && 40 || 20 }}") == 40.0
    assert ab._timeout_minutes(15) == 15.0
    assert ab._timeout_minutes("fast") is None
    assert ab._timeout_minutes(True) is None


def test_reconcile_is_not_recon(tmp_path):
    _write(tmp_path, "r.yml", """
        name: Reconcile ledger
        on: {push: {branches: [main]}}
        concurrency: {group: r}
        jobs:
          t: {runs-on: ubuntu-latest, timeout-minutes: 5, steps: [{run: node --test tests/recon-evidence.test.js}]}
    """)
    m, _ = ab.measure(ab.load_workflows(tmp_path), MODEL)
    assert m["automatic_recon_keyword"] == 0


def test_cli_exit_codes(tmp_path, capsys):
    _write(tmp_path, "a.yml", """
        name: A
        on: {pull_request: null}
        concurrency: {group: a}
        jobs:
          t: {runs-on: ubuntu-latest, timeout-minutes: 5, steps: [{run: echo ok}]}
    """)
    cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    cfg_path = tmp_path / "cfg.json"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    base = ["--workflows", str(tmp_path), "--config", str(cfg_path)]
    assert ab.main(base) == 0
    assert ab.main(base + ["--strict-target"]) == 0          # 1 PR run, 0 push, tiny estimate: targets met
    cfg["metrics"]["runs_per_pr_commit"].update(ceiling=0, target=0)   # ceiling now below the measured 1
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    assert ab.main(base) == 1
    cfg["metrics"]["runs_per_pr_commit"].update(ceiling=12, target=13)  # ceiling below target is allowed
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    assert ab.main(base) == 0
    del cfg["metrics"]["runs_per_pr_commit"]                          # a missing metric is a config error
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    assert ab.main(base) == 2
    assert ab.main(["--workflows", str(tmp_path), "--config", str(tmp_path / "missing.json")]) == 2


def test_strict_target_fails_on_the_real_repo_until_migration_is_done():
    """Documents the gap: today's repo is within its ceilings but not at the mandate. Exit 3, not 1."""
    rc = ab.main(["--strict-target"])
    report = ab.audit(WORKFLOWS, CONFIG)
    assert rc == (3 if report["target_gaps"] else 0)


def test_audit_is_read_only_and_deterministic():
    before = _tree_hash(WORKFLOWS)
    a = json.dumps(ab.audit(WORKFLOWS, CONFIG), sort_keys=True)
    b = json.dumps(ab.audit(WORKFLOWS, CONFIG), sort_keys=True)
    assert a == b
    assert _tree_hash(WORKFLOWS) == before


def test_reusable_workflows_count_once_through_their_caller(tmp_path):
    _write(tmp_path, "caller.yml", """
        name: Caller
        on:
          pull_request:
          push: {branches: [main]}
        concurrency: {group: c}
        permissions: {contents: read}
        jobs:
          gate:
            uses: ./.github/workflows/callee.yml
            secrets:
              TOKEN_A: ${{ secrets.TOKEN_A }}
    """)
    _write(tmp_path, "callee.yml", """
        name: Callee
        on:
          workflow_call:
            secrets: {TOKEN_A: {required: false}}
          workflow_dispatch:
        jobs:
          t:
            runs-on: ubuntu-latest
            timeout-minutes: 5
            steps: [{run: "echo ${{ secrets.TOKEN_A }}"}]
    """)
    m, _ = ab.measure(ab.load_workflows(tmp_path), MODEL)
    assert m["runs_per_pr_commit"] == 1 and m["runs_per_main_push"] == 1      # the callee adds no run of its own
    assert m["automatic_without_concurrency"] == 0                            # a called workflow needs none
    assert m["automatic_workflows_with_secrets"] == 1                         # the consumer counts, the forwarding caller does not
    assert m["invoked_with_concurrency"] == 0 and m["jobs_without_timeout"] == 0


def test_a_called_workflow_with_its_own_concurrency_is_flagged(tmp_path):
    _write(tmp_path, "callee.yml", """
        name: Callee
        on: {workflow_call: null}
        concurrency: {group: "${{ github.workflow }}-${{ github.ref }}"}
        jobs:
          t: {runs-on: ubuntu-latest, timeout-minutes: 5, steps: [{run: echo ok}]}
    """)
    _write(tmp_path, "callee2.yml", """
        name: Callee two
        on: {workflow_call: null}
        jobs:
          t:
            runs-on: ubuntu-latest
            timeout-minutes: 5
            concurrency: {group: x}
            steps: [{run: echo ok}]
    """)
    m, _ = ab.measure(ab.load_workflows(tmp_path), MODEL)
    assert m["invoked_with_concurrency"] == 2


def test_hygiene_rules_still_apply_to_called_workflows(tmp_path):
    _write(tmp_path, "callee.yml", """
        name: Callee
        on: {workflow_call: null}
        jobs:
          t: {runs-on: windows-latest, steps: [{run: echo ok}]}
    """)
    m, _ = ab.measure(ab.load_workflows(tmp_path), MODEL)
    assert m["jobs_without_timeout"] == 1 and m["non_ubuntu_jobs"] == 1


def test_a_schedule_only_workflow_needs_no_concurrency_but_an_event_driven_one_does(tmp_path):
    _write(tmp_path, "weekly.yml", """
        name: Weekly
        on: {schedule: [{cron: "0 3 * * 1"}], workflow_dispatch: null}
        jobs:
          t: {runs-on: ubuntu-latest, timeout-minutes: 5, steps: [{run: echo ok}]}
    """)
    _write(tmp_path, "pushy.yml", """
        name: Pushy
        on: {push: {branches: [main]}}
        jobs:
          t: {runs-on: ubuntu-latest, timeout-minutes: 5, steps: [{run: echo ok}]}
    """)
    m, _ = ab.measure(ab.load_workflows(tmp_path), MODEL)
    assert m["automatic_without_concurrency"] == 1       # only the push-driven one
