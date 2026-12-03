#!/usr/bin/env python3
"""Path router for the consolidated CI workflow (.github/workflows/ci.yml).

Decides which reusable gate workflows ci.yml should call for a change. One workflow run replaces up to a dozen separate
runs (Actions strict profile v2). Read-only: it reads `config/ci_gates.json` and runs `git diff --name-only`; it writes only
`name=true|false` lines to the file named by --github-output (or stdout) and a human summary to stderr.

Safety rules (a CI gate that silently does not run is worse than one that runs too often):
* FAIL OPEN. If the changed-file list cannot be computed (missing SHAs, git error, force-push, workflow_dispatch, schedule),
  every gate runs.
* A change to ci.yml, the routing config or this directory runs every gate.
* Path matching follows GitHub's `paths:` filter rules for the patterns this repository uses: `**` crosses directories,
  `*` does not, `?`/`+` apply to the preceding character, `[...]` is a character class, a leading `!` removes earlier matches.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional

ZERO_SHA = "0" * 40
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def pattern_to_regex(pattern: str) -> "re.Pattern[str]":
    """Translate one GitHub filter pattern (without a leading `!`) into an anchored regex."""
    out, i, n = [], 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "*":
            if pattern[i:i + 2] == "**":
                j = i + 2
                if pattern[j:j + 1] == "/":      # `**/` also matches zero directories: a/**/b matches a/b
                    out.append("(?:.*/)?")
                    i = j + 1
                    continue
                out.append(".*")
                i = j
                continue
            out.append("[^/]*")
        elif c in "?+":
            out.append(c)  # applies to the preceding token, like GitHub's filter cheat sheet
        elif c == "[":
            j = pattern.find("]", i + 1)
            if j == -1:
                out.append(r"\[")
            else:
                body = pattern[i + 1:j].replace("\\", "\\\\")
                out.append("[" + body + "]")
                i = j
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("^" + "".join(out) + "$")


def path_matches(path: str, patterns: Iterable[str]) -> bool:
    """Ordered evaluation: positive patterns add the path, `!` patterns remove it again."""
    matched = False
    for pat in patterns:
        negative = pat.startswith("!")
        regex = pattern_to_regex(pat[1:] if negative else pat)
        if regex.match(path):
            matched = not negative
    return matched


def load_config(path: Path) -> dict:
    cfg = json.loads(path.read_text(encoding="utf-8"))
    if cfg.get("schema_version") != 1 or not isinstance(cfg.get("gates"), dict) or not cfg["gates"]:
        raise ValueError("config/ci_gates.json: schema_version 1 with a non-empty gates object required")
    for name, gate in cfg["gates"].items():
        if not re.fullmatch(r"[a-z][a-z0-9_]{1,60}", name):
            raise ValueError(f"gate name {name!r} must be snake_case")
        for event in ("pull_request", "push"):
            if event in gate:
                paths = gate[event].get("paths")
                if paths is not None and (not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p for p in paths)):
                    raise ValueError(f"{name}.{event}.paths must be null or a non-empty list of strings")
    return cfg


def route(cfg: dict, event: str, changed: Optional[List[str]]) -> Dict[str, bool]:
    """gate -> should it run. `changed is None` means the file list is unknown: fail open."""
    gates = cfg["gates"]
    if event not in ("pull_request", "push") or changed is None:
        return {name: True for name in gates}
    if any(path_matches(f, cfg.get("always_run_paths", [])) for f in changed):
        return {name: True for name in gates}
    result = {}
    for name, gate in gates.items():
        if event not in gate:
            result[name] = False
        elif gate[event]["paths"] is None:
            result[name] = True                                  # every change, even an empty file list
        else:
            result[name] = any(path_matches(f, gate[event]["paths"]) for f in changed)
    return result


def changed_files(base: str, head: str, cwd: Optional[str] = None) -> Optional[List[str]]:
    """Files that differ between two commits, or None if that cannot be determined (callers then fail open)."""
    if not (SHA_RE.match(base or "") and SHA_RE.match(head or "")) or base == ZERO_SHA:
        return None
    try:
        r = subprocess.run(["git", "diff", "--name-only", "--no-renames", "-z", base, head], cwd=cwd, capture_output=True,
                           timeout=120, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return [p for p in r.stdout.decode("utf-8", "surrogateescape").split("\0") if p]


def main(argv: Optional[List[str]] = None) -> int:
    root = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--event", required=True, help="github.event_name")
    ap.add_argument("--base", default="", help="base commit SHA (pull request base, or push `before`)")
    ap.add_argument("--head", default="", help="head commit SHA")
    ap.add_argument("--config", type=Path, default=root / "config" / "ci_gates.json")
    ap.add_argument("--changed-file", type=Path, help="read the changed-file list (one path per line) instead of running git")
    ap.add_argument("--github-output", type=Path, help="append name=true|false lines here (default: stdout)")
    args = ap.parse_args(argv)
    try:
        cfg = load_config(args.config)
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"route_gates: {exc}\n")
        return 2
    if args.changed_file is not None:
        changed: Optional[List[str]] = [x for x in args.changed_file.read_text(encoding="utf-8").splitlines() if x.strip()]
    elif args.event in ("pull_request", "push"):
        changed = changed_files(args.base, args.head)
    else:
        changed = None
    result = route(cfg, args.event, changed)
    reason = "file list unknown or event not path-routed: every gate runs (fail open)" if changed is None or args.event not in ("pull_request", "push") \
        else f"{len(changed)} changed file(s)"
    sys.stderr.write(f"route_gates: event={args.event} {reason}\n")
    for name, run in result.items():
        sys.stderr.write(f"  {'RUN ' if run else 'skip'} {name}\n")
    lines = "".join(f"{name}={'true' if run else 'false'}\n" for name, run in result.items())
    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as fh:
            fh.write(lines)
    else:
        sys.stdout.write(lines)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
