#!/usr/bin/env python3
"""Static GitHub Actions run-budget audit (read-only).

CYBERDUDEBIVASH(R) SENTINEL APEX -- Actions strict profile v2 (P0 mandate: never exceed the
GitHub Actions usage limit).

Why this exists
---------------
GitHub disabled Actions for this account twice (Nov 14, Nov 26) after run volume rose 3-4x above the
~140/day baseline, and Actions terms restrict use unrelated to building, testing, deploying or
publishing the software project. Run volume is a pure function of the workflow files: every
automatic trigger (schedule, push, pull_request, ...) multiplies per commit. This tool computes that
worst-case multiplication STATICALLY from `.github/workflows/*.yml` so a pull request that raises it
fails before it merges, instead of being discovered when GitHub disables the account.

What it does
------------
* Reads workflow files and `config/actions_budget.json`. Nothing else. Never writes a file, never
  opens a socket, never runs a subprocess, never reads a secret value (it only matches secret NAMES).
* Measures a fixed set of metrics (see METRICS) and compares each with a CEILING (the current,
  never-to-be-raised limit: a ratchet) and a TARGET (the mandate).
* Exit 0: every metric is within its ceiling.  Exit 1: a metric exceeds its ceiling (regression).
  Exit 3: only with --strict-target and a target is not yet met.  Exit 2: usage / configuration error.

Worst-case model: every path filter is assumed to match. That overstates a real day on purpose --
the mandate is about the limit that must never be crossed, not the average.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from pathlib import Path

try:
    import yaml  # PyYAML; already a test dependency of tests/test_actions_lean_profile.py
except ImportError:  # pragma: no cover - explicit, actionable message
    sys.stderr.write("PyYAML is required: pip install pyyaml\n")
    raise SystemExit(2)

VERSION = "1.0.0"

AUTOMATIC = ("schedule", "push", "pull_request", "pull_request_target", "workflow_run",
             "repository_dispatch", "release", "workflow_call")
PR_EVENTS_THAT_RUN = {"opened", "synchronize", "reopened"}
# Third-party scanning tools (word-bounded) and recon / bug-hunting workflow NAMES. GitHub-hosted
# runners must never be used to scan other people's assets. A bare "recon" inside a test file name or a
# word such as "reconcile" is deliberately not matched; only tool names in the workflow text and
# recon/bug-hunt in the workflow's file or display name count.
RECON_RE = re.compile(r"\b(nmap|masscan|nuclei|subfinder|amass|sqlmap)\b", re.I)
RECON_NAME_RE = re.compile(r"(?<![a-z])recon(?!c)|bug-?hunt", re.I)
SECRET_RE = re.compile(r"secrets\.([A-Za-z0-9_]+)")

METRICS = (
    "scheduled_runs_per_day",
    "runs_per_pr_commit",
    "runs_per_main_push",
    "est_runs_per_day",
    "automatic_without_concurrency",
    "jobs_without_timeout",
    "jobs_timeout_over_cap",
    "non_ubuntu_jobs",
    "automatic_workflows_with_secrets",
    "automatic_chains",
    "automatic_recon_keyword",
    "invoked_with_concurrency",
)

_NAMES = {
    "dow": {"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6},
    "month": {m: i + 1 for i, m in enumerate(
        ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"))},
}


class AuditError(Exception):
    """Configuration / usage error (exit 2)."""


# --------------------------------------------------------------------------------------------------
# cron arithmetic
# --------------------------------------------------------------------------------------------------
def _expand(field: str, lo: int, hi: int, names: dict | None = None) -> set:
    out: set = set()
    for part in field.split(","):
        part = part.strip().lower()
        if not part:
            raise AuditError(f"empty cron field element in {field!r}")
        step = 1
        if "/" in part:
            part, raw_step = part.split("/", 1)
            if not raw_step.isdigit() or int(raw_step) < 1:
                raise AuditError(f"bad cron step in {field!r}")
            step = int(raw_step)
        if part in ("*", "?"):
            a, b = lo, hi
        elif "-" in part:
            left, right = part.split("-", 1)
            a, b = _num(left, names), _num(right, names)
        else:
            a = _num(part, names)
            b = hi if step != 1 else a
        if a < lo or b > hi or a > b:
            if not (hi == 6 and b == 7):  # dow allows 7 == Sunday
                raise AuditError(f"cron field {field!r} out of range {lo}-{hi}")
        out.update(range(a, b + 1, step))
    return out


def _num(token: str, names: dict | None) -> int:
    if names and token in names:
        return names[token]
    if not token.isdigit():
        raise AuditError(f"bad cron token {token!r}")
    return int(token)


def cron_runs_per_day(expr: str) -> float:
    """Average executions per day of a 5-field cron expression (conservative upper estimate)."""
    fields = str(expr).split()
    if len(fields) != 5:
        raise AuditError(f"cron needs 5 fields: {expr!r}")
    minutes = _expand(fields[0], 0, 59)
    hours = _expand(fields[1], 0, 23)
    dom_raw, mon_raw, dow_raw = fields[2], fields[3], fields[4]
    mon_frac = 1.0 if mon_raw in ("*", "?") else len(_expand(mon_raw, 1, 12, _NAMES["month"])) / 12
    dow = {d % 7 for d in _expand(dow_raw, 0, 7, _NAMES["dow"])} if dow_raw not in ("*", "?") else None
    dom = _expand(dom_raw, 1, 31) if dom_raw not in ("*", "?") else None
    dow_frac = len(dow) / 7 if dow is not None else None
    dom_frac = len(dom) / 31 if dom is not None else None
    if dow_frac is not None and dom_frac is not None:      # cron semantics: day-of-month OR day-of-week
        day_frac = min(1.0, dow_frac + dom_frac)
    else:
        day_frac = dow_frac if dow_frac is not None else dom_frac if dom_frac is not None else 1.0
    return len(minutes) * len(hours) * day_frac * mon_frac


# --------------------------------------------------------------------------------------------------
# workflow parsing
# --------------------------------------------------------------------------------------------------
def _on_block(doc: dict) -> dict:
    on = doc.get(True, doc.get("on"))  # bare `on:` parses as the boolean True in YAML 1.1
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {str(k): None for k in on}
    return on if isinstance(on, dict) else {}


def _strip_comments(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def load_workflows(directory: Path) -> list:
    out = []
    for path in sorted(list(directory.glob("*.yml")) + list(directory.glob("*.yaml"))):
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            doc = yaml.safe_load(text) or {}
        except yaml.YAMLError as exc:
            raise AuditError(f"{path.name}: invalid YAML ({exc.__class__.__name__})") from exc
        if not isinstance(doc, dict):
            raise AuditError(f"{path.name}: workflow is not a mapping")
        out.append({"file": path.name, "doc": doc, "on": _on_block(doc), "text": _strip_comments(text)})
    return out


def _is_automatic(wf: dict) -> bool:
    """Triggered by an event on its own. A `workflow_call`-only workflow runs inside its caller's run (one run, not two)."""
    return any(t in wf["on"] for t in AUTOMATIC if t != "workflow_call")


EVENT_DRIVEN = ("push", "pull_request", "pull_request_target", "workflow_run", "repository_dispatch", "release")


def _is_event_driven(wf: dict) -> bool:
    """Can runs overlap? A schedule-only workflow (weekly) cannot pile up, so it needs no concurrency group."""
    return any(t in wf["on"] for t in EVENT_DRIVEN)


def _is_invoked(wf: dict) -> bool:
    return "workflow_call" in wf["on"]


def _runs_on_pr(wf: dict) -> bool:
    for key in ("pull_request", "pull_request_target"):
        if key in wf["on"]:
            block = wf["on"][key]
            types = block.get("types") if isinstance(block, dict) else None
            if not types or PR_EVENTS_THAT_RUN & set(types):
                return True
    return False


def _runs_on_main_push(wf: dict) -> bool:
    if "push" not in wf["on"]:
        return False
    block = wf["on"]["push"] if isinstance(wf["on"]["push"], dict) else {}
    branches, ignore = block.get("branches"), block.get("branches-ignore")
    if ignore and any(fnmatch.fnmatch("main", pat) for pat in ignore):
        return False
    if branches is None:
        # A push trigger that filters only on tags never fires for a commit to main.
        return not (block.get("tags") or block.get("tags-ignore"))
    return any(fnmatch.fnmatch("main", pat) for pat in branches)


def _jobs(wf: dict) -> dict:
    jobs = wf["doc"].get("jobs")
    return {k: v for k, v in jobs.items() if isinstance(v, dict)} if isinstance(jobs, dict) else {}


def _has_concurrency(wf: dict) -> bool:
    if "concurrency" in wf["doc"]:
        return True
    jobs = _jobs(wf)
    return bool(jobs) and all("concurrency" in j for j in jobs.values())


def _secret_names(wf: dict) -> set:
    """Secrets a workflow CONSUMES. A caller that only forwards named secrets to a reusable workflow (`jobs.<id>.secrets`
    on a `uses:` job) is not counted: the consumer is the callee, which is counted on its own."""
    names: set = set()
    names.update(SECRET_RE.findall(json.dumps({k: v for k, v in wf["doc"].items() if k != "jobs"}, default=str)))
    for job in _jobs(wf).values():
        scan = {k: v for k, v in job.items() if not ("uses" in job and k == "secrets")}
        names.update(SECRET_RE.findall(json.dumps(scan, default=str)))
    return {n for n in names if n.upper() != "GITHUB_TOKEN"}


def _timeout_minutes(value):
    """Numeric timeout, or the WORST CASE integer inside a `${{ ... }}` expression, else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str) and "${{" in value:
        nums = [int(n) for n in re.findall(r"\b\d+\b", value)]
        return float(max(nums)) if nums else None
    return None


def _ubuntu(runs_on) -> bool:
    if isinstance(runs_on, str):
        return runs_on.lower().startswith("ubuntu")
    if isinstance(runs_on, list):
        return bool(runs_on) and all(isinstance(x, str) and x.lower().startswith("ubuntu") for x in runs_on)
    return False


# --------------------------------------------------------------------------------------------------
# measurement
# --------------------------------------------------------------------------------------------------
def measure(workflows: list, model: dict) -> tuple:
    cap = float(model["max_job_timeout_minutes"])
    pr_per_day = float(model["pr_commits_per_day"])
    push_per_day = float(model["main_pushes_per_day"])
    detail, m = [], {k: 0.0 for k in METRICS}
    for wf in workflows:
        row = {"file": wf["file"], "triggers": sorted(t for t in wf["on"] if t in AUTOMATIC)}
        crons = []
        sched = wf["on"].get("schedule")
        if isinstance(sched, list):
            crons = [c["cron"] for c in sched if isinstance(c, dict) and "cron" in c]
        row["cron_runs_per_day"] = round(sum(cron_runs_per_day(c) for c in crons), 4)
        m["scheduled_runs_per_day"] += row["cron_runs_per_day"]
        if _runs_on_pr(wf):
            m["runs_per_pr_commit"] += 1
        if _runs_on_main_push(wf):
            m["runs_per_main_push"] += 1
        if _is_invoked(wf) and ("concurrency" in wf["doc"] or any("concurrency" in j for j in _jobs(wf).values())):
            # Inside a reusable workflow `github.workflow` is the CALLER's name, so a per-gate group collides with its siblings.
            m["invoked_with_concurrency"] += 1
        if _is_automatic(wf) or _is_invoked(wf):
            if _is_event_driven(wf) and not _has_concurrency(wf):
                m["automatic_without_concurrency"] += 1
            for jid, job in _jobs(wf).items():
                if "uses" in job:       # reusable-workflow call: limits live in the callee
                    continue
                to = _timeout_minutes(job.get("timeout-minutes"))
                if to is None:
                    m["jobs_without_timeout"] += 1
                elif to > cap:
                    m["jobs_timeout_over_cap"] += 1
                if not _ubuntu(job.get("runs-on")):
                    m["non_ubuntu_jobs"] += 1
            secrets = _secret_names(wf)
            row["secret_names"] = sorted(secrets)
            if secrets:
                m["automatic_workflows_with_secrets"] += 1
            if "workflow_run" in wf["on"] or "repository_dispatch" in wf["on"]:
                m["automatic_chains"] += 1
            if RECON_RE.search(wf["text"]) or RECON_NAME_RE.search(f"{wf['doc'].get('name', '')} {wf['file']}"):
                m["automatic_recon_keyword"] += 1
        detail.append(row)
    m["est_runs_per_day"] = (m["scheduled_runs_per_day"] + pr_per_day * m["runs_per_pr_commit"]
                             + push_per_day * m["runs_per_main_push"])
    return {k: round(v, 4) for k, v in m.items()}, detail


def load_config(path: Path) -> dict:
    try:
        cfg = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AuditError(f"cannot read config {path}: {exc}") from exc
    if cfg.get("schema_version") != 1:
        raise AuditError("config schema_version must be 1")
    for key in ("pr_commits_per_day", "main_pushes_per_day", "max_job_timeout_minutes"):
        if not isinstance(cfg.get("model", {}).get(key), (int, float)) or cfg["model"][key] <= 0:
            raise AuditError(f"config model.{key} must be a positive number")
    for name in METRICS:
        entry = cfg.get("metrics", {}).get(name)
        if not isinstance(entry, dict) or not all(isinstance(entry.get(k), (int, float)) for k in ("ceiling", "target")):
            raise AuditError(f"config metrics.{name} needs numeric ceiling and target")
        # A ceiling BELOW the target is allowed and meaningful: once a target is beaten, the ceiling ratchets
        # tighter than the mandate so the improvement cannot be given back.
    return cfg


def audit(workflows_dir: Path, config_path: Path) -> dict:
    cfg = load_config(config_path)
    workflows = load_workflows(workflows_dir)
    measured, detail = measure(workflows, cfg["model"])
    metrics = {}
    for name in METRICS:
        c, t, v = cfg["metrics"][name]["ceiling"], cfg["metrics"][name]["target"], measured[name]
        metrics[name] = {"value": v, "ceiling": c, "target": t,
                         "within_ceiling": v <= c, "target_met": v <= t}
    return {
        "tool": "actions_budget_audit", "version": VERSION,
        "workflows": len(workflows),
        "automatic_workflows": sum(1 for w in workflows if _is_automatic(w)),
        "model": cfg["model"],
        "metrics": metrics,
        "regressions": sorted(k for k, v in metrics.items() if not v["within_ceiling"]),
        "target_gaps": sorted(k for k, v in metrics.items() if not v["target_met"]),
        "detail": detail,
    }


def main(argv=None) -> int:
    root = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--workflows", type=Path, default=root / ".github" / "workflows")
    ap.add_argument("--config", type=Path, default=root / "config" / "actions_budget.json")
    ap.add_argument("--strict-target", action="store_true", help="also fail (exit 3) while any target is unmet")
    ap.add_argument("--json", action="store_true", help="print the full report as JSON")
    args = ap.parse_args(argv)
    try:
        report = audit(args.workflows, args.config)
    except AuditError as exc:
        sys.stderr.write(f"actions_budget_audit: {exc}\n")
        return 2
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"actions_budget_audit {VERSION}: {report['workflows']} workflows, "
              f"{report['automatic_workflows']} with automatic triggers")
        for name in METRICS:
            r = report["metrics"][name]
            flag = "OVER-CEILING" if not r["within_ceiling"] else ("target met" if r["target_met"] else "gap to target")
            print(f"  {name:36} {r['value']:>9g}  ceiling {r['ceiling']:>7g}  target {r['target']:>5g}  {flag}")
    if report["regressions"]:
        sys.stderr.write("REGRESSION: " + ", ".join(report["regressions"]) + " exceed their ceiling\n")
        return 1
    if args.strict_target and report["target_gaps"]:
        sys.stderr.write("TARGET NOT MET: " + ", ".join(report["target_gaps"]) + "\n")
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
