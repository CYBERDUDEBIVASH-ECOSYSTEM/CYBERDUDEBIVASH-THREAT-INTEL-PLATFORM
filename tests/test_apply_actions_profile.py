"""apply_actions_profile.py: dry-run by default, only PUTs enable/disable under --apply, never touches anything else."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops" / "actions_budget"))
import apply_actions_profile as ap  # noqa: E402

REPO = "Example-Org/example-repo"
LISTING = "\n".join([
    "11\tactive\t.github/workflows/ci.yml",
    "12\tactive\t.github/workflows/telegram.yml",
    "13\tdisabled_manually\t.github/workflows/pages.yml",
    "14\tactive\t.github/workflows/manual-only.yml",
    "15\tactive\tdynamic/github-code-scanning/codeql",
])


class FakeGh:
    def __init__(self, listing=LISTING, list_code=0, fail_puts=()):
        self.calls, self.listing, self.list_code, self.fail_puts = [], listing, list_code, set(fail_puts)

    def __call__(self, argv):
        self.calls.append(list(argv))
        if "PUT" in argv:
            return (1, "HTTP 403") if any(f"/{i}/" in argv[-1] for i in self.fail_puts) else (0, "")
        return self.list_code, self.listing


def tree(tmp_path, allow=("ci.yml", "pages.yml")):
    wf = tmp_path / "wf"
    wf.mkdir()
    for name, on in (("ci.yml", "{pull_request: null}"), ("telegram.yml", "{schedule: [{cron: '0 8 * * *'}]}"),
                     ("pages.yml", "{push: {branches: [main]}}"), ("manual-only.yml", "{workflow_dispatch: null}")):
        (wf / name).write_text(f"name: x\non: {on}\njobs:\n  j: {{runs-on: ubuntu-latest, timeout-minutes: 5, steps: [{{run: echo}}]}}\n")
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"automatic_allowlist": list(allow)}))
    return wf, cfg


def go(tmp_path, gh, *extra, allow=("ci.yml", "pages.yml")):
    wf, cfg = tree(tmp_path, allow)
    return ap.main(["--repo", REPO, "--workflows", str(wf), "--config", str(cfg), *extra], run=gh)


def puts(gh):
    return [c for c in gh.calls if "PUT" in c]


def test_dry_run_prints_the_plan_changes_nothing_and_exits_3(tmp_path, capsys):
    gh = FakeGh()
    assert go(tmp_path, gh) == 3
    out = json.loads(capsys.readouterr().out)
    assert out["mode"] == "dry-run" and out["disable"] == ["telegram.yml"] and out["enable"] == ["pages.yml"]
    assert puts(gh) == []


def test_apply_disables_unlisted_automatic_workflows_and_enables_listed_ones(tmp_path):
    gh = FakeGh()
    assert go(tmp_path, gh, "--apply") == 0
    assert [c[-1] for c in puts(gh)] == [f"repos/{REPO}/actions/workflows/12/disable", f"repos/{REPO}/actions/workflows/13/enable"]


def test_manual_only_and_dynamic_workflows_are_never_touched(tmp_path):
    gh = FakeGh()
    go(tmp_path, gh, "--apply")
    assert not any("/14/" in c[-1] or "/15/" in c[-1] for c in puts(gh))


def test_a_compliant_repository_is_a_no_op(tmp_path):
    gh = FakeGh(listing="\n".join(["11\tactive\t.github/workflows/ci.yml", "12\tdisabled_manually\t.github/workflows/telegram.yml",
                                   "13\tactive\t.github/workflows/pages.yml"]))
    wf, cfg = tree(tmp_path)
    base = ["--repo", REPO, "--workflows", str(wf), "--config", str(cfg)]
    assert ap.main(base, run=gh) == 0                      # dry-run: nothing to change, so exit 0 (not 3)
    assert ap.main(base + ["--apply"], run=gh) == 0 and puts(gh) == []


def test_apply_reports_failures_and_keeps_going(tmp_path, capsys):
    gh = FakeGh(fail_puts=[12])
    assert go(tmp_path, gh, "--apply") == 1
    assert "FAILED disable telegram.yml" in capsys.readouterr().err and len(puts(gh)) == 2


@pytest.mark.parametrize("bad", ["no-slash", "a b/c", "a/b/c", "a/b;rm -rf", ""])
def test_a_bad_repo_name_is_refused_before_any_call(tmp_path, bad):
    gh = FakeGh()
    wf, cfg = tree(tmp_path)
    assert ap.main(["--repo", bad, "--workflows", str(wf), "--config", str(cfg)], run=gh) == 2 and gh.calls == []


def test_listing_failure_and_bad_allowlist_are_errors_not_guesses(tmp_path):
    assert go(tmp_path, FakeGh(list_code=1, listing="gh: not logged in")) == 2
    (tmp_path / "b").mkdir()
    wf, cfg = tree(tmp_path / "b")
    cfg.write_text(json.dumps({"automatic_allowlist": []}))
    assert ap.main(["--repo", REPO, "--workflows", str(wf), "--config", str(cfg)], run=FakeGh()) == 2
    cfg.write_text(json.dumps({"automatic_allowlist": ["../evil.yml"]}))
    assert ap.main(["--repo", REPO, "--workflows", str(wf), "--config", str(cfg)], run=FakeGh()) == 2


def test_only_get_and_put_workflow_state_calls_are_ever_made(tmp_path):
    gh = FakeGh()
    go(tmp_path, gh, "--apply")
    for argv in gh.calls:
        assert argv[:2] == ["gh", "api"] and argv[2] == "-X" and argv[3] in ("GET", "PUT")
        assert argv[3] == "GET" or argv[-1].endswith(("/disable", "/enable"))


def test_shipped_config_is_valid_and_matches_the_repository():
    allow = ap.load_allowlist(ROOT / "config" / "actions_budget.json")
    assert "ci.yml" in allow
    assert set(allow) <= set(ap.automatic_files(ROOT / ".github" / "workflows"))
