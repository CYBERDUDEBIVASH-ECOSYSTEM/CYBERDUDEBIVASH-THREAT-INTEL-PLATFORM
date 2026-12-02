"""Structure and safety rules for the consolidated CI workflow (.github/workflows/ci.yml) and the nine reusable gates it calls.

GitHub Actions cannot run these workflows until the account is reinstated or the repository moves, so every property that
would otherwise be discovered by a failed first run is asserted here: reusable-workflow wiring, no per-gate concurrency
(inside a called workflow `github.workflow` is the caller's name, so groups collide), secrets declared where they are consumed,
least-privilege permissions, pinned actions, one required check, and frozen routing."""
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WF = ROOT / ".github" / "workflows"
CFG = json.loads((ROOT / "config" / "ci_gates.json").read_text(encoding="utf-8"))
GATES = CFG["gates"]
CI = yaml.safe_load((WF / "ci.yml").read_text(encoding="utf-8"))
CI_ON = CI.get(True, CI.get("on"))

# Frozen routing: the path lists were extracted from the original workflows (PR 5 added the two gates frontend_integrity and
# repository_integrity, and routed the frontend registry, its script and its workflow file, which the original filter missed). Changing routing is a deliberate,
# reviewed act: edit config/ci_gates.json and this digest together.
ROUTING_SHA256 = "ee956c990df38750ab95b334066155e3a593bbedd874bd1ad07ec93bfe97b75b"
SHA_PIN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}(\s+#.*)?$")
SECRET = re.compile(r"secrets\.([A-Za-z0-9_]+)")


def load(name):
    doc = yaml.safe_load((WF / name).read_text(encoding="utf-8"))
    return doc, doc.get(True, doc.get("on")) or {}


def test_routing_is_frozen():
    canon = json.dumps({"always_run_paths": CFG["always_run_paths"], "gates": CFG["gates"]}, sort_keys=True, separators=(",", ":"))
    assert hashlib.sha256(canon.encode()).hexdigest() == ROUTING_SHA256


@pytest.mark.parametrize("gate", sorted(GATES))
def test_gate_is_a_reusable_workflow_with_no_automatic_trigger_and_no_concurrency(gate):
    doc, on = load(GATES[gate]["workflow"])
    assert "workflow_call" in on, "ci.yml cannot call it"
    allowed = {"workflow_call", "workflow_dispatch"} | ({"schedule"} if GATES[gate].get("keeps_schedule") else set())
    assert set(on) <= allowed, f"extra triggers would double-run it: {set(on)}"
    assert "concurrency" not in doc, "workflow-level concurrency collides with the sibling gates inside one CI run"
    for jid, job in (doc.get("jobs") or {}).items():
        assert "concurrency" not in job, f"{jid}: job-level concurrency collides inside one CI run"
        assert isinstance(job.get("timeout-minutes"), (int, float)) and job["timeout-minutes"] <= 30, f"{jid}: bounded timeout required"
        assert str(job.get("runs-on", "")).startswith("ubuntu"), jid


@pytest.mark.parametrize("gate", sorted(GATES))
def test_gate_permissions_are_read_only(gate):
    doc, _ = load(GATES[gate]["workflow"])
    perms = doc.get("permissions")
    assert perms == {"contents": "read"}, f"{gate}: a called workflow may not exceed the caller's contents: read ({perms})"
    for jid, job in doc["jobs"].items():
        assert job.get("permissions") in (None, {"contents": "read"}), jid


@pytest.mark.parametrize("gate", sorted(GATES))
def test_every_secret_a_gate_consumes_is_declared_on_workflow_call_and_forwarded_by_name(gate):
    doc, on = load(GATES[gate]["workflow"])
    text = json.dumps(doc, default=str)
    used = {n for n in SECRET.findall(text) if n != "GITHUB_TOKEN"}
    declared = set(((on.get("workflow_call") or {}).get("secrets")) or {})
    assert used <= declared, f"{gate}: consumes {used - declared} without declaring it; a called workflow would see an empty value"
    forwarded = set((CI["jobs"][gate].get("secrets") or {}))
    assert forwarded == declared, f"{gate}: ci.yml forwards {forwarded}, the gate declares {declared}"
    assert CI["jobs"][gate].get("secrets") != "inherit"


def test_ci_workflow_triggers_and_defaults():
    assert set(CI_ON) == {"pull_request", "push", "workflow_dispatch"}
    assert CI_ON["pull_request"]["branches"] == ["main"] and CI_ON["push"]["branches"] == ["main"]
    assert {"opened", "synchronize", "reopened", "ready_for_review"} <= set(CI_ON["pull_request"]["types"])
    assert CI["permissions"] == {"contents": "read"}
    assert CI["concurrency"]["group"].startswith("ci-") and "pull_request" in str(CI["concurrency"]["cancel-in-progress"])
    assert "push" in str(CI["concurrency"]["cancel-in-progress"]) or "'pull_request'" in str(CI["concurrency"]["cancel-in-progress"])


def test_ci_jobs_map_one_to_one_onto_the_routing_config():
    jobs = CI["jobs"]
    assert set(jobs) == {"changes", "ci_result", *GATES}
    assert set(jobs["changes"]["outputs"]) == set(GATES)
    for gate, entry in GATES.items():
        job = jobs[gate]
        assert job["uses"] == f"./.github/workflows/{entry['workflow']}"
        assert job["needs"] == "changes"
        assert job["if"] == f"needs.changes.outputs.{gate} == 'true'"
        assert "timeout-minutes" not in job and "runs-on" not in job, "a reusable-workflow call job takes neither"
        assert "permissions" not in job, "least privilege is inherited from the read-only caller"


def test_router_job_skips_drafts_and_every_job_is_bounded():
    changes = CI["jobs"]["changes"]
    assert changes["if"] == "github.event_name != 'pull_request' || github.event.pull_request.draft == false"
    for jid in ("changes", "ci_result"):
        assert CI["jobs"][jid]["timeout-minutes"] <= 5 and CI["jobs"][jid]["runs-on"] == "ubuntu-latest"
    assert CI["jobs"]["changes"]["outputs"].keys() == GATES.keys()


def test_ci_result_is_the_single_required_check_and_cannot_be_skipped_green():
    res = CI["jobs"]["ci_result"]
    assert res["name"] == "CI result" and str(res["if"]) == "always()"
    assert set(res["needs"]) == {"changes", *GATES}
    run = " ".join(s.get("run", "") for s in res["steps"])
    assert "ops/ci/ci_result.py" in run


def test_actions_are_pinned_to_full_commit_shas_and_checkout_keeps_no_credentials():
    steps = [s for j in CI["jobs"].values() for s in j.get("steps", [])]
    uses = [s["uses"] for s in steps if "uses" in s]
    assert uses and all(SHA_PIN.match(u) for u in uses), uses
    for s in steps:
        if s.get("uses", "").startswith("actions/checkout@"):
            assert s["with"]["persist-credentials"] is False


def test_ci_workflow_forwards_only_named_secrets_and_runs_no_secret_in_its_own_steps():
    text = json.dumps({jid: j for jid, j in CI["jobs"].items() if "uses" not in j}, default=str)
    assert not SECRET.findall(text), "the router and summary jobs must not touch secrets"
    code = "\n".join(l for l in (WF / "ci.yml").read_text(encoding="utf-8").splitlines() if not l.lstrip().startswith("#"))
    assert "secrets: inherit" not in code and all(j.get("secrets") != "inherit" for j in CI["jobs"].values())


def test_no_other_workflow_still_triggers_these_gates_automatically():
    """A second trigger would run a gate twice per commit (once alone, once through ci.yml)."""
    for entry in GATES.values():
        _, on = load(entry["workflow"])
        banned = {"push", "pull_request", "pull_request_target", "workflow_run", "repository_dispatch", "release"}
        banned |= set() if entry.get("keeps_schedule") else {"schedule"}
        assert not banned & set(on)


def test_the_router_script_and_config_referenced_by_ci_exist():
    run = " ".join(s.get("run", "") for s in CI["jobs"]["changes"]["steps"])
    assert "ops/ci/route_gates.py" in run and (ROOT / "ops" / "ci" / "route_gates.py").is_file()
    assert (ROOT / "ops" / "ci" / "ci_result.py").is_file()


ACTIONLINT = shutil.which("actionlint") or os.environ.get("ACTIONLINT")


@pytest.mark.skipif(not ACTIONLINT, reason="actionlint is not installed (pip install actionlint-py)")
def test_actionlint_is_clean_on_ci_and_every_gate():
    files = ["ci.yml", *[e["workflow"] for e in GATES.values()]]
    r = subprocess.run([ACTIONLINT, "-shellcheck=", "-pyflakes=", *[str(WF / f) for f in files]], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
