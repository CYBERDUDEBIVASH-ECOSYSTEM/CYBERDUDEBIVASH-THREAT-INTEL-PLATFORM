#!/usr/bin/env python3
"""Emit the GitHub Actions allowlist for a repository, derived from the workflow files (read-only).

Output is the JSON body for `PUT /repos/{owner}/{repo}/actions/permissions/selected-actions`:

    python3 ops/actions_budget/allowed_actions.py | gh api -X PUT repos/<owner>/<repo>/actions/permissions/selected-actions --input -

* GitHub-owned actions (`actions/*`, `github/*`) are allowed as a class; verified-creator actions are not.
* Every other external action used by the workflows that can run (the `automatic_allowlist` workflows plus the gates in
  config/ci_gates.json) is listed as an EXACT `owner/repo@<40-hex sha>` pattern, so a changed pin must be re-approved by
  re-running this script (do it after merging the monthly Dependabot pull request). `--any-ref` writes `owner/repo@*` instead.
* A tag or branch reference (not a 40-hex SHA) in that set is an error: the strict profile requires full-SHA pins.
* `docker://` references are refused: container actions are not covered by an actions allowlist.
Exit codes: 0 ok, 2 refused (unpinned or docker reference, unreadable config).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Set

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.stderr.write("PyYAML is required: pip install pyyaml\n")
    raise SystemExit(2)

SHA_REF = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
GITHUB_OWNED = ("actions/", "github/")


class Refused(Exception):
    pass


def _walk(obj, out: Set[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "uses" and isinstance(v, str):
                out.add(v.split()[0])
            else:
                _walk(v, out)
    elif isinstance(obj, list):
        for x in obj:
            _walk(x, out)


def workflow_files(root: Path) -> List[str]:
    budget = json.loads((root / "config" / "actions_budget.json").read_text(encoding="utf-8"))
    gates = json.loads((root / "config" / "ci_gates.json").read_text(encoding="utf-8"))["gates"]
    return sorted(set(budget["automatic_allowlist"]) | {g["workflow"] for g in gates.values()})


def external_uses(root: Path, files: List[str]) -> Dict[str, Set[str]]:
    found: Dict[str, Set[str]] = {}
    for name in files:
        path = root / ".github" / "workflows" / name
        if not path.is_file():
            raise Refused(f"workflow {name} is named in the configuration but does not exist")
        refs: Set[str] = set()
        _walk(yaml.safe_load(path.read_text(encoding="utf-8")) or {}, refs)
        for ref in refs:
            if ref.startswith("./"):
                continue
            found.setdefault(ref, set()).add(name)
    return found


def build(root: Path, any_ref: bool = False) -> dict:
    third_party: Set[str] = set()
    for ref, users in sorted(external_uses(root, workflow_files(root)).items()):
        if ref.startswith("docker://"):
            raise Refused(f"{ref} (used by {sorted(users)}): container actions are not covered by an allowlist")
        if ref.startswith(GITHUB_OWNED):
            continue
        if not SHA_REF.match(ref):
            raise Refused(f"{ref} (used by {sorted(users)}) is not pinned to a full 40-hex commit SHA")
        third_party.add(ref.rsplit("@", 1)[0] + "@*" if any_ref else ref)
    return {"github_owned_allowed": True, "verified_allowed": False, "patterns_allowed": sorted(third_party)}


def main(argv=None) -> int:
    root = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo-root", type=Path, default=root)
    ap.add_argument("--any-ref", action="store_true", help="write owner/repo@* instead of exact SHA patterns")
    args = ap.parse_args(argv)
    try:
        body = build(args.repo_root, args.any_ref)
    except (Refused, OSError, ValueError, KeyError) as exc:
        sys.stderr.write(f"allowed_actions: {exc}\n")
        return 2
    print(json.dumps(body, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
