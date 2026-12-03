"""allowed_actions.py: the repository action allowlist is derived from the workflow files and refuses anything unpinned."""
import json
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops" / "actions_budget"))
import allowed_actions as aa  # noqa: E402

SHA_A = "a" * 40
SHA_B = "b" * 40


def tree(tmp_path, workflows, allowlist=("w.yml",), gates=None):
    (tmp_path / "config").mkdir()
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / "config" / "actions_budget.json").write_text(json.dumps({"automatic_allowlist": list(allowlist)}))
    (tmp_path / "config" / "ci_gates.json").write_text(json.dumps({"gates": gates or {}}))
    for name, body in workflows.items():
        (tmp_path / ".github" / "workflows" / name).write_text(textwrap.dedent(body))
    return tmp_path


def wf(*uses):
    steps = "\n".join(f"          - uses: {u}" for u in uses)
    return f"name: x\non: workflow_dispatch\njobs:\n  j:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n{steps}\n"


def test_github_owned_are_a_class_and_third_party_are_exact_sha_patterns(tmp_path):
    t = tree(tmp_path, {"w.yml": wf(f"actions/checkout@{SHA_A} # v7", "actions/setup-node@v7.1.0", f"Org/tool/sub@{SHA_B}")})
    assert aa.build(t) == {"github_owned_allowed": True, "verified_allowed": False, "patterns_allowed": [f"Org/tool/sub@{SHA_B}"]}


def test_any_ref_mode_widens_only_the_ref(tmp_path):
    t = tree(tmp_path, {"w.yml": wf(f"Org/tool@{SHA_A}")})
    assert aa.build(t, any_ref=True)["patterns_allowed"] == ["Org/tool@*"]


@pytest.mark.parametrize("ref", ["Org/tool@v1", "Org/tool@main", f"Org/tool@{SHA_A[:39]}", "Org/tool"])
def test_a_tag_branch_or_short_sha_from_a_third_party_is_refused(tmp_path, ref):
    with pytest.raises(aa.Refused):
        aa.build(tree(tmp_path, {"w.yml": wf(ref)}))


def test_docker_actions_are_refused(tmp_path):
    with pytest.raises(aa.Refused):
        aa.build(tree(tmp_path, {"w.yml": wf("docker://alpine:3.20")}))


def test_local_reusable_workflows_are_followed_through_the_gate_list_not_listed(tmp_path):
    t = tree(tmp_path, {"w.yml": wf("./.github/workflows/g.yml"), "g.yml": wf(f"Org/gate-tool@{SHA_A}")},
             gates={"g": {"workflow": "g.yml"}})
    assert aa.build(t)["patterns_allowed"] == [f"Org/gate-tool@{SHA_A}"]


def test_workflows_outside_the_allowlist_and_gates_do_not_widen_it(tmp_path):
    t = tree(tmp_path, {"w.yml": wf(f"Org/a@{SHA_A}"), "manual.yml": wf("Evil/x@v1")})
    assert aa.build(t)["patterns_allowed"] == [f"Org/a@{SHA_A}"]


def test_a_missing_workflow_named_in_the_config_is_an_error(tmp_path):
    with pytest.raises(aa.Refused):
        aa.build(tree(tmp_path, {}, allowlist=("gone.yml",)))


def test_cli_prints_json_and_returns_2_on_refusal(tmp_path, capsys):
    t = tree(tmp_path, {"w.yml": wf(f"Org/a@{SHA_A}")})
    assert aa.main(["--repo-root", str(t)]) == 0 and json.loads(capsys.readouterr().out)["patterns_allowed"]
    (t / ".github" / "workflows" / "w.yml").write_text(wf("Org/a@v1"))
    assert aa.main(["--repo-root", str(t)]) == 2


def test_the_real_repository_has_a_complete_exact_pinned_allowlist():
    """Every external action the runnable workflows use is a full-SHA pin; a tag reference would fail here."""
    body = aa.build(ROOT)
    assert body["github_owned_allowed"] is True and body["verified_allowed"] is False
    assert body["patterns_allowed"] and all(aa.SHA_REF.match(p) for p in body["patterns_allowed"])


def test_dependabot_is_grouped_and_monthly():
    import yaml
    d = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    (upd,) = d["updates"]
    assert upd["package-ecosystem"] == "github-actions" and upd["schedule"]["interval"] == "monthly"
    assert upd["open-pull-requests-limit"] == 1 and upd["groups"]["github-actions"]["patterns"] == ["*"]
