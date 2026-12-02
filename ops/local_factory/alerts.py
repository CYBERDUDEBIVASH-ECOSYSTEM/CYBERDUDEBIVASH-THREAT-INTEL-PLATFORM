"""Operator alerts. Ops channel ONLY (TELEGRAM_OPS_BOT_TOKEN / TELEGRAM_OPS_CHAT_ID); the public channel
variables are never read (tests/test_telegram_public_ops_isolation.py rule). De-duplicated and rate-limited."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from datetime import datetime, timedelta
from typing import Callable, Dict, Optional

from .redact import redact
from .store import Store, parse_iso

SEVERITY_RANK = {"info": 0, "warn": 1, "critical": 2}


class Notifier:
    def __init__(self, store: Store, journal: Callable[[str, Dict], None], repeat_warn_min: int = 60,
                 repeat_critical_min: int = 30, env: Optional[Dict[str, str]] = None,
                 sender: Optional[Callable[[str, str, str], bool]] = None):
        self.store, self.journal = store, journal
        self.repeat = {"warn": repeat_warn_min, "critical": repeat_critical_min, "info": 24 * 60}
        self.env = os.environ if env is None else env
        self._send = sender or self._telegram

    def _telegram(self, token: str, chat_id: str, text: str) -> bool:
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        data = json.dumps({"chat_id": chat_id, "text": text, "disable_web_page_preview": True}).encode()
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return 200 <= resp.status < 300
        except (urllib.error.URLError, OSError, ValueError):
            return False

    def notify(self, key: str, severity: str, title: str, body: str, now: datetime) -> bool:
        """True if an alert was emitted (journaled, and sent when the ops channel is configured)."""
        prev = self.store.alert_row(key)
        due = prev is None
        if prev is not None:
            escalated = SEVERITY_RANK[severity] > SEVERITY_RANK.get(prev["severity"], 0)
            elapsed = now - parse_iso(prev["last_sent_at"])
            due = escalated or elapsed >= timedelta(minutes=self.repeat[severity])
        if not due:
            return False
        text = redact(f"[CDB factory][{severity.upper()}] {title}\n{body}", 3500)
        token = (self.env.get("TELEGRAM_OPS_BOT_TOKEN") or "").strip()
        chat = (self.env.get("TELEGRAM_OPS_CHAT_ID") or "").strip()
        delivered = bool(token and chat and self._send(token, chat, text))
        self.store.alert_mark(key, severity, now)
        self.journal("alert", {"key": key, "severity": severity, "title": redact(title, 300),
                               "delivered": delivered, "channel_configured": bool(token and chat)})
        return True

    def resolve(self, key: str) -> None:
        self.store.alert_clear(key)
