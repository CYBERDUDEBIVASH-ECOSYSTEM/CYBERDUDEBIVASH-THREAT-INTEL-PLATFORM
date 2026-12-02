"""Operator controls: STOP files and the release-authority gate.

The authority file is READ-ONLY here and the default is DENY: a missing, unreadable, oversized or invalid
file, or any mode not explicitly listed in settings.authority.allow_modes, blocks publish-class jobs.
The scheduler never writes, edits or enables authority.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

MAX_AUTHORITY_BYTES = 64 * 1024


def stop_files(data_dir: Path, job_id: Optional[str], extra: List[str]) -> List[Path]:
    files = [Path(data_dir) / "STOP"]
    if job_id:
        files.append(Path(data_dir) / f"STOP-{job_id}")
    files += [Path(p) for p in extra]
    return files


def stop_requested(data_dir: Path, job_id: Optional[str], extra: Optional[List[str]] = None) -> Optional[str]:
    for f in stop_files(data_dir, job_id, extra or []):
        try:
            if f.exists():
                return str(f)
        except OSError:
            return str(f)  # cannot tell -> treat as stopped (fail safe)
    return None


def authority_decision(settings_authority: Dict[str, Any]) -> Tuple[bool, str]:
    path = settings_authority.get("path") or ""
    allow = settings_authority.get("allow_modes") or []
    key = settings_authority.get("mode_key") or "mode"
    if not path:
        return False, "authority path not configured"
    try:
        p = Path(path)
        if p.stat().st_size > MAX_AUTHORITY_BYTES:
            return False, "authority file unreadable (too large)"
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, "authority file missing or unreadable"
    mode = doc.get(key) if isinstance(doc, dict) else None
    if not isinstance(mode, str):
        return False, "authority mode not a string"
    if mode in allow:
        return True, f"authority mode '{mode}' permits publication"
    return False, f"authority mode '{mode}' does not permit publication"
