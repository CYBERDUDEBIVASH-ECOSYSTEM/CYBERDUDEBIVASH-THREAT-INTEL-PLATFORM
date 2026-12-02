#!/usr/bin/env python3
"""Single required-check summary for .github/workflows/ci.yml.

Reads the `needs` context (JSON in $NEEDS_JSON) and exits non-zero unless every gate succeeded or was legitimately skipped.
A skipped router (`changes`) is only legitimate for a DRAFT pull request ($DRAFT == "true"); anywhere else it means CI did
not run, which must never read as green. Read-only; no network.
"""
from __future__ import annotations

import json
import os
import sys
from typing import Dict, List, Tuple

BAD = {"failure", "cancelled"}


def evaluate(needs: Dict[str, Dict[str, object]], draft: bool) -> Tuple[bool, List[str]]:
    problems: List[str] = []
    router = needs.get("changes", {}).get("result")
    if router != "success" and not (router == "skipped" and draft):
        problems.append(f"router `changes` result is {router!r}; CI did not run")
    for name, info in sorted(needs.items()):
        result = info.get("result")
        if result in BAD:
            problems.append(f"gate `{name}` {result}")
        elif result not in ("success", "skipped"):
            problems.append(f"gate `{name}` has unexpected result {result!r}")
    return (not problems), problems


def main() -> int:
    try:
        needs = json.loads(os.environ["NEEDS_JSON"])
        if not isinstance(needs, dict):
            raise ValueError("needs is not an object")
    except (KeyError, ValueError) as exc:
        sys.stderr.write(f"ci_result: cannot read the needs context: {exc}\n")
        return 2
    ok, problems = evaluate(needs, os.environ.get("DRAFT", "false").lower() == "true")
    ran = sorted(k for k, v in needs.items() if v.get("result") == "success" and k not in ("changes",))
    skipped = sorted(k for k, v in needs.items() if v.get("result") == "skipped")
    print(f"gates run: {', '.join(ran) or 'none'}")
    print(f"gates skipped: {', '.join(skipped) or 'none'}")
    for p in problems:
        print(f"PROBLEM: {p}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
