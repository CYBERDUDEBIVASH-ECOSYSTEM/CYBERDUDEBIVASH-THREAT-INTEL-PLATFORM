#!/usr/bin/env python3
"""Enforce the strict Actions profile on a GitHub repository (owner-run; DRY-RUN by default).

Why: after a repository is created or transferred, every workflow file with an automatic trigger starts firing at once. The
mandate is that the new account must never see the run volume that got the old one disabled. This script makes the repository
match `config/actions_budget.json` -> `automatic_allowlist`:

  * a workflow file that has an automatic trigger (schedule, push, pull_request, workflow_run, repository_dispatch, release)
    and is NOT on the allowlist is DISABLED;
  * a workflow on the allowlist that exists is ENABLED;
  * manual-only workflows (workflow_dispatch / workflow_call) are left alone: they cost nothing until someone runs them.

Safety: argv lists only (no shell); the repository name is validated; GitHub is read with GET and changed only with
`PUT .../actions/workflows/<id>/disable|enable`, only when `--apply` is given. It never reads a secret value (the `gh` CLI owns
its own authentication), never touches files, and is idempotent. Exit codes: 0 already compliant (or applied cleanly),
3 dry-run plan has changes, 1 an apply call failed, 2 usage/configuration error.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import actions_budget_audit as ab  # noqa: E402

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
Runner = Callable[[List[str]], Tuple[int, str]]


def default_runner(argv: List[str]) -> Tuple[int, str]:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=120, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def load_allowlist(config: Path) -> List[str]:
    try:
        allow = json.loads(config.read_text(encoding="utf-8"))["automatic_allowlist"]
    except (OSError, ValueError, KeyError) as exc:
        raise ab.AuditError(f"automatic_allowlist unreadable in {config}: {exc.__class__.__name__}") from exc
    if not isinstance(allow, list) or not allow or not all(isinstance(x, str) and re.fullmatch(r"[A-Za-z0-9_.-]+\.ya?ml", x) for x in allow):
        raise ab.AuditError("automatic_allowlist must be a non-empty list of workflow file names")
    return sorted(set(allow))


def automatic_files(workflows_dir: Path) -> List[str]:
    return sorted(w["file"] for w in ab.load_workflows(workflows_dir) if ab._is_automatic(w))


def remote_workflows(repo: str, run: Runner) -> Dict[str, Dict[str, Any]]:
    """file name -> {id, state} for the repository's workflow files (dynamic workflows such as CodeQL are ignored)."""
    code, out = run(["gh", "api", "-X", "GET", f"repos/{repo}/actions/workflows", "-f", "per_page=100", "--paginate", "--jq",
                     ".workflows[] | [.id, .state, .path] | @tsv"])
    if code != 0:
        raise ab.AuditError(f"cannot list workflows of {repo}: {out.strip()[-200:]}")
    found: Dict[str, Dict[str, Any]] = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and parts[2].startswith(".github/workflows/") and parts[0].isdigit():
            found[parts[2].rsplit("/", 1)[1]] = {"id": int(parts[0]), "state": parts[1]}
    return found


def plan(local_automatic: List[str], allow: List[str], remote: Dict[str, Dict[str, Any]]) -> Dict[str, List[str]]:
    to_disable = [f for f in local_automatic if f not in allow and f in remote and remote[f]["state"] == "active"]
    to_enable = [f for f in allow if f in remote and remote[f]["state"] != "active"]
    return {
        "disable": sorted(to_disable),
        "enable": sorted(to_enable),
        "allowlisted_but_missing_remotely": sorted(f for f in allow if f not in remote),
        "allowlisted_without_automatic_trigger": sorted(f for f in allow if f not in local_automatic),
        "already_compliant": sorted(f for f in local_automatic if (f in allow and f in remote and remote[f]["state"] == "active")
                                    or (f not in allow and f in remote and remote[f]["state"] != "active")),
    }


def apply(repo: str, p: Dict[str, List[str]], remote: Dict[str, Dict[str, Any]], run: Runner) -> List[str]:
    errors = []
    for verb, files in (("disable", p["disable"]), ("enable", p["enable"])):
        for f in files:
            code, out = run(["gh", "api", "-X", "PUT", f"repos/{repo}/actions/workflows/{remote[f]['id']}/{verb}"])
            if code != 0:
                errors.append(f"{verb} {f}: {out.strip()[-160:]}")
    return errors


def main(argv: Optional[List[str]] = None, run: Runner = default_runner) -> int:
    root = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo", required=True, help="owner/name of the repository to bring into profile")
    ap.add_argument("--workflows", type=Path, default=root / ".github" / "workflows")
    ap.add_argument("--config", type=Path, default=root / "config" / "actions_budget.json")
    ap.add_argument("--apply", action="store_true", help="actually enable/disable (default: print the plan only)")
    args = ap.parse_args(argv)
    if not REPO_RE.match(args.repo):
        sys.stderr.write("apply_actions_profile: --repo must be owner/name\n")
        return 2
    try:
        allow = load_allowlist(args.config)
        local = automatic_files(args.workflows)
        remote = remote_workflows(args.repo, run)
    except ab.AuditError as exc:
        sys.stderr.write(f"apply_actions_profile: {exc}\n")
        return 2
    p = plan(local, allow, remote)
    print(json.dumps({"repo": args.repo, "mode": "apply" if args.apply else "dry-run", **p}, indent=2))
    changes = bool(p["disable"] or p["enable"])
    if p["allowlisted_but_missing_remotely"]:
        sys.stderr.write("NOTE: allowlisted workflow(s) not found in the repository yet: "
                         + ", ".join(p["allowlisted_but_missing_remotely"]) + "\n")
    if not args.apply:
        return 3 if changes else 0
    errors = apply(args.repo, p, remote, run)
    for e in errors:
        sys.stderr.write(f"FAILED {e}\n")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
