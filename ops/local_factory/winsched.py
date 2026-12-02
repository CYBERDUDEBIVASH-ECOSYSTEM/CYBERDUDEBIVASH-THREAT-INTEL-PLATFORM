"""Trigger and observe EXISTING Windows scheduled tasks (CDB-APEX-*) through PowerShell.

The factory reuses the certified tasks and their stored identities; it never creates, edits, deletes or
re-credentials them (and never stops them). The task name travels in an environment variable, not in the
script text, so it cannot inject PowerShell. Only CDB-APEX-* names are accepted.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

TASK_NAME = re.compile(r"^CDB-APEX-[A-Za-z0-9-]{1,60}$")
_INFO = r"""
$ErrorActionPreference='Stop'
$n=$env:CDB_TASK
$t=Get-ScheduledTask -TaskName $n
$i=Get-ScheduledTaskInfo -TaskName $n
function U($d){ if($d -and $d.Year -gt 2000){ $d.ToUniversalTime().ToString('o') } else { $null } }
[pscustomobject]@{Name=$n;State=[string]$t.State;Enabled=[bool]$t.Settings.Enabled;LastRun=(U $i.LastRunTime);
 LastResult=[int64]$i.LastTaskResult;NextRun=(U $i.NextRunTime);Missed=[int]$i.NumberOfMissedRuns}|ConvertTo-Json -Compress
"""
_START = "$ErrorActionPreference='Stop'; Start-ScheduledTask -TaskName $env:CDB_TASK"
_LIST = r"""
$ErrorActionPreference='Stop'
function U($d){ if($d -and $d.Year -gt 2000){ $d.ToUniversalTime().ToString('o') } else { $null } }
@(Get-ScheduledTask | Where-Object { $_.TaskName -like 'CDB-APEX-*' } | ForEach-Object {
 $i=Get-ScheduledTaskInfo -TaskName $_.TaskName
 [pscustomobject]@{Name=$_.TaskName;State=[string]$_.State;Enabled=[bool]$_.Settings.Enabled;LastRun=(U $i.LastRunTime);
  LastResult=[int64]$i.LastTaskResult;NextRun=(U $i.NextRunTime);Missed=[int]$i.NumberOfMissedRuns}
}) | ConvertTo-Json -Compress -AsArray
"""
RESULT_RUNNING, RESULT_NEVER_RUN = 267009, 267011


@dataclass
class TaskOutcome:
    ok: bool
    last_result: Optional[int] = None
    timed_out: bool = False
    error: str = ""


def default_ps(script: str, task: str = "") -> str:  # pragma: no cover - windows host
    exe = shutil.which("pwsh") or shutil.which("powershell")
    if not exe:
        raise RuntimeError("PowerShell not found")
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "APPDATA",
                                       "LOCALAPPDATA", "PROGRAMDATA", "COMSPEC", "PATHEXT") if k in os.environ}
    env["CDB_TASK"] = task
    p = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                       capture_output=True, text=True, timeout=120, env=env)
    if p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout or "powershell failed").strip()[:400])
    return p.stdout


class TaskControl:
    def __init__(self, ps: Optional[Callable[[str, str], str]] = None, windows_only: bool = True):
        self._ps = ps or default_ps
        self._windows_only = windows_only and ps is None

    def available(self) -> bool:
        return os.name == "nt" or not self._windows_only

    @staticmethod
    def _norm(d: Dict[str, Any]) -> Dict[str, Any]:
        def t(s):
            return datetime.fromisoformat(s) if s else None
        return {"name": d["Name"], "state": d["State"], "enabled": bool(d["Enabled"]), "last_run": t(d.get("LastRun")),
                "last_result": int(d["LastResult"]), "next_run": t(d.get("NextRun")), "missed": int(d.get("Missed", 0))}

    def info(self, name: str) -> Dict[str, Any]:
        if not TASK_NAME.match(name):
            raise ValueError("only CDB-APEX-* tasks may be inspected")
        return self._norm(json.loads(self._ps(_INFO, name)))

    def list_tasks(self) -> List[Dict[str, Any]]:
        raw = self._ps(_LIST, "").strip()
        data = json.loads(raw) if raw else []
        return [self._norm(d) for d in (data if isinstance(data, list) else [data])]

    def run_and_wait(self, name: str, timeout_s: float, now: Callable[[], datetime],
                     sleep: Callable[[float], None], poll_s: float = 5.0) -> TaskOutcome:
        if not TASK_NAME.match(name):
            return TaskOutcome(False, error="only CDB-APEX-* tasks may be triggered")
        if not self.available():
            return TaskOutcome(False, error="scheduled_task steps require Windows")
        try:
            before = self.info(name)
            if not before["enabled"]:
                return TaskOutcome(False, error=f"task {name} is disabled")
            started = now()
            if before["state"] != "Running":
                self._ps(_START, name)
            deadline = started + timedelta(seconds=timeout_s)
            seen_running = before["state"] == "Running"
            while now() < deadline:
                sleep(poll_s)
                cur = self.info(name)
                if cur["state"] == "Running":
                    seen_running = True
                    continue
                finished_after_start = cur["last_run"] is not None and cur["last_run"] >= started - timedelta(seconds=5)
                if seen_running or finished_after_start:
                    return TaskOutcome(cur["last_result"] == 0, cur["last_result"],
                                       error="" if cur["last_result"] == 0 else f"task result {cur['last_result']} (0x{cur['last_result'] & 0xFFFFFFFF:X})")
                if now() - started > timedelta(seconds=90):
                    return TaskOutcome(False, cur["last_result"], error="task did not start within 90s")
            return TaskOutcome(False, timed_out=True, error=f"task did not finish within {int(timeout_s)}s (left running)")
        except (RuntimeError, ValueError, KeyError, subprocess.SubprocessError, OSError) as exc:
            return TaskOutcome(False, error=f"task control error: {str(exc)[:300]}")
