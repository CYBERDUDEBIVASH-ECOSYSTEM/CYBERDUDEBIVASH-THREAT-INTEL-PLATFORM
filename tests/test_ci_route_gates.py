"""Path router (ops/ci/route_gates.py) and the single-check summary (ops/ci/ci_result.py) for the consolidated CI workflow.

The router must never let a gate silently skip: unknown inputs fail OPEN (every gate runs)."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops" / "ci"))
import ci_result  # noqa: E402
import route_gates as rg  # noqa: E402

CFG = rg.load_config(ROOT / "config" / "ci_gates.json")
ALL = set(CFG["gates"])


# ------------------------------------------------------------------------------------------------ glob matching
@pytest.mark.parametrize("pattern,path,expected", [
    ("workers/intel-gateway/src/**", "workers/intel-gateway/src/a/b.js", True),
    ("workers/intel-gateway/src/**", "workers/intel-gateway/src/a.js", True),
    ("workers/intel-gateway/src/**", "workers/intel-gateway/srcx/a.js", False),
    ("workers/intel-gateway/src/**", "workers/intel-gateway/src", False),
    ("*.md", "README.md", True),
    ("*.md", "docs/README.md", False),
    ("docs/*", "docs/a.md", True),
    ("docs/*", "docs/a/b.md", False),
    ("docs/**/*.md", "docs/a/b.md", True),
    ("docs/**/*.md", "docs/b.md", True),
    ("docs/**/*.md", "docs/a/b.txt", False),
    ("**", "any/where/at/all.txt", True),
    ("tests/test_r2_*.py", "tests/test_r2_cost.py", True),
    ("tests/test_r2_*.py", "tests/sub/test_r2_cost.py", False),
    ("workers/**/wrangler.*", "workers/intel-gateway/wrangler.toml", True),
    ("workers/**/wrangler.*", "workers/wrangler.toml", True),
    ("scripts/a.py", "scripts/a.py", True),
    ("scripts/a.py", "scripts/ab.py", False),
    ("scripts/a.py", "scripts/a.pyc", False),
    ("a.b", "aXb", False),                       # `.` is literal
])
def test_pattern_matching(pattern, path, expected):
    assert rg.path_matches(path, [pattern]) is expected


def test_negation_removes_earlier_matches_in_order():
    pats = ["docs/**", "!docs/private/**", "docs/private/keep.md"]
    assert rg.path_matches("docs/a.md", pats)
    assert not rg.path_matches("docs/private/x.md", pats)
    assert rg.path_matches("docs/private/keep.md", pats)
    assert not rg.path_matches("src/a.py", pats)


# ------------------------------------------------------------------------------------------------ routing
def run(event, changed):
    return {k for k, v in rg.route(CFG, event, changed).items() if v}


def test_every_gate_is_routed():
    assert ALL == {"access_governance", "frontend_integrity", "gateway_js_sast", "intel_gateway_regression", "p0_eicc_premerge",
                   "r2_finops_regression", "report_generator_regression", "repository_integrity", "revenue_manual_payment_authority",
                   "sentinel_branding", "swarm_live_regression"}


def test_a_docs_only_pull_request_runs_only_the_gates_that_were_never_path_filtered():
    got = run("pull_request", ["docs/ops/README.md"])
    assert got == {"access_governance", "gateway_js_sast", "intel_gateway_regression", "r2_finops_regression", "report_generator_regression"}


def test_a_docs_only_push_to_main_is_lighter_than_the_pull_request():
    assert run("push", ["docs/ops/README.md"]) == {"access_governance", "report_generator_regression"}


def test_pull_request_only_gates_never_run_on_push():
    for gate in ("p0_eicc_premerge", "sentinel_branding"):
        assert "push" not in CFG["gates"][gate]
        assert gate not in run("push", ["pricing.html", "sla.html", "workers/swarm-live/src/a.js", "scripts/a.py"])


def test_path_filtered_gates_follow_their_original_paths():
    swarm = run("pull_request", ["workers/swarm-live/src/index.js"])
    assert "swarm_live_regression" in swarm
    gw = run("push", ["workers/intel-gateway/src/index.js"])
    assert "intel_gateway_regression" in gw
    assert "swarm_live_regression" not in run("pull_request", ["docs/x.md"])
    assert "revenue_manual_payment_authority" in run("pull_request", ["workers/revenue-engine/src/a.js"])
    assert "revenue_manual_payment_authority" not in run("pull_request", ["workers/swarm-live/src/a.js"])


@pytest.mark.parametrize("changed", [[".github/workflows/ci.yml"], ["config/ci_gates.json"], ["ops/ci/route_gates.py"],
                                     ["docs/a.md", "ops/ci/ci_result.py"]])
def test_changing_the_router_or_the_workflow_runs_every_gate(changed):
    assert run("pull_request", changed) == ALL and run("push", changed) == ALL


@pytest.mark.parametrize("event", ["workflow_dispatch", "schedule", "release", "anything_else"])
def test_events_that_are_not_path_routed_run_every_gate(event):
    assert run(event, ["docs/a.md"]) == ALL and run(event, None) == ALL


@pytest.mark.parametrize("event", ["pull_request", "push"])
def test_unknown_file_list_fails_open(event):
    assert run(event, None) == ALL


def test_an_empty_change_list_still_runs_gates_without_path_filters():
    assert run("pull_request", []) == {"access_governance", "gateway_js_sast", "intel_gateway_regression",
                                       "r2_finops_regression", "report_generator_regression"}


# ------------------------------------------------------------------------------------------------ git diff and the CLI
def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "user.email", "t@example.invalid")
    git(tmp_path, "config", "user.name", "t")
    (tmp_path / "a.txt").write_text("1")
    (tmp_path / "dir").mkdir()
    (tmp_path / "dir" / "b with space.txt").write_text("1")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-q", "-m", "one")
    base = git(tmp_path, "rev-parse", "HEAD")
    (tmp_path / "a.txt").write_text("2")
    (tmp_path / "dir" / "b with space.txt").write_text("2")
    (tmp_path / "new.txt").write_text("x")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-q", "-m", "two")
    return tmp_path, base, git(tmp_path, "rev-parse", "HEAD")


def test_changed_files_lists_paths_including_spaces(repo):
    path, base, head = repo
    assert sorted(rg.changed_files(base, head, cwd=str(path))) == ["a.txt", "dir/b with space.txt", "new.txt"]


@pytest.mark.parametrize("base,head", [("", "a" * 40), ("a" * 40, ""), ("0" * 40, "a" * 40), ("not-a-sha", "a" * 40),
                                      ("a" * 40, "b" * 40)])
def test_changed_files_is_none_when_it_cannot_be_trusted(repo, base, head):
    assert rg.changed_files(base, head, cwd=str(repo[0])) is None


def test_cli_writes_github_output_lines(tmp_path):
    out, files = tmp_path / "out.txt", tmp_path / "files.txt"
    files.write_text("workers/swarm-live/src/a.js\n")
    assert rg.main(["--event", "pull_request", "--changed-file", str(files), "--github-output", str(out)]) == 0
    got = dict(line.split("=") for line in out.read_text().split())
    assert got["swarm_live_regression"] == "true" and got["sentinel_branding"] == "false" and set(got) == ALL


def test_cli_fails_open_without_shas_and_rejects_a_bad_config(tmp_path, capsys):
    assert rg.main(["--event", "push"]) == 0
    assert all(line.endswith("=true") for line in capsys.readouterr().out.split())
    bad = tmp_path / "c.json"
    bad.write_text(json.dumps({"schema_version": 1, "gates": {"Bad Name": {}}}))
    assert rg.main(["--event", "push", "--config", str(bad)]) == 2
    bad.write_text(json.dumps({"schema_version": 1, "gates": {"ok_name": {"push": {"paths": []}}}}))
    assert rg.main(["--event", "push", "--config", str(bad)]) == 2


# ------------------------------------------------------------------------------------------------ the single required check
def ev(**results):
    return {k: {"result": v} for k, v in results.items()}


def test_all_green_and_skipped_gates_pass():
    ok, problems = ci_result.evaluate(ev(changes="success", a="success", b="skipped"), draft=False)
    assert ok and not problems


@pytest.mark.parametrize("bad", ["failure", "cancelled"])
def test_a_failed_or_cancelled_gate_fails_the_check(bad):
    ok, problems = ci_result.evaluate(ev(changes="success", a="success", b=bad), draft=False)
    assert not ok and any("`b`" in p for p in problems)


def test_a_skipped_router_is_green_only_for_a_draft():
    assert ci_result.evaluate(ev(changes="skipped", a="skipped"), draft=True)[0]
    assert not ci_result.evaluate(ev(changes="skipped", a="skipped"), draft=False)[0]
    assert not ci_result.evaluate(ev(changes="failure", a="skipped"), draft=True)[0]


def test_an_unknown_result_is_not_green():
    assert not ci_result.evaluate(ev(changes="success", a="weird"), draft=False)[0]


def test_ci_result_cli(monkeypatch, capsys):
    monkeypatch.setenv("NEEDS_JSON", json.dumps(ev(changes="success", a="success")))
    monkeypatch.setenv("DRAFT", "false")
    assert ci_result.main() == 0 and "gates run: a" in capsys.readouterr().out
    monkeypatch.setenv("NEEDS_JSON", "not json")
    assert ci_result.main() == 2
    monkeypatch.setenv("NEEDS_JSON", json.dumps(ev(changes="success", a="failure")))
    assert ci_result.main() == 1


def test_frontend_integrity_routes_on_its_assets_its_registry_and_its_script():
    for path in ("index.html", "js/api_adapter.js", "config/frontend_checksums.json", "scripts/frontend_integrity.py"):
        assert "frontend_integrity" in run("pull_request", [path]) and "frontend_integrity" in run("push", [path]), path
    assert "frontend_integrity" not in run("pull_request", ["docs/ops/README.md"])


def test_repository_integrity_is_a_push_only_gate_and_keeps_its_own_weekly_schedule():
    assert "pull_request" not in CFG["gates"]["repository_integrity"] and CFG["gates"]["repository_integrity"]["keeps_schedule"] is True
    assert "repository_integrity" in run("push", [".github/workflows/ci.yml"])          # always-run path
    assert "repository_integrity" in run("push", ["production_manifest.yaml"])
    assert "repository_integrity" in run("push", ["workers/intel-gateway/wrangler.toml"])
    assert "repository_integrity" not in run("push", ["docs/ops/README.md"])
    assert "repository_integrity" not in run("pull_request", ["production_manifest.yaml"])
