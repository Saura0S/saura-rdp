"""Structured append-only security audit logging for BionicRemote."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import enforce_private_file_perms, get_data_dir

REDACT_KEYS = frozenset({"password", "passphrase", "secret", "token", "vmk", "key"})


def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if not details:
        return {}
    clean: dict[str, Any] = {}
    for k, v in details.items():
        if any(rk in k.lower() for rk in REDACT_KEYS):
            clean[k] = "[REDACTED]"
        else:
            clean[k] = v
    return clean


@dataclass(frozen=True)
class AuditEvent:
    timestamp: str
    actor: str
    action: str
    target: str
    outcome: str
    details: dict[str, Any]


class AuditLogger:
    """Writes newline-delimited JSON audit events with owner-only file permissions."""

    def __init__(self, log_path: Path | None = None) -> None:
        self.log_path = log_path or (get_data_dir() / "audit.log")
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.log_path.exists():
            self.log_path.touch()
        enforce_private_file_perms(self.log_path)

    def log(
        self,
        *,
        actor: str,
        action: str,
        target: str = "-",
        outcome: str = "OK",
        details: dict[str, Any] | None = None,
    ) -> AuditEvent:
        event = AuditEvent(
            timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            actor=actor or "anonymous",
            action=action,
            target=target or "-",
            outcome=outcome,
            details=_sanitize_details(details),
        )
        line = json.dumps(
            {
                "timestamp": event.timestamp,
                "actor": event.actor,
                "action": event.action,
                "target": event.target,
                "outcome": event.outcome,
                "details": event.details,
            },
            separators=(",", ":"),
        )
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        enforce_private_file_perms(self.log_path)
        return event

    def read_recent(self, limit: int = 200, action_filter: str = "") -> list[AuditEvent]:
        if not self.log_path.exists():
            return []
        events: list[AuditEvent] = []
        with self.log_path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    data = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                action = str(data.get("action", ""))
                if action_filter and action_filter.upper() not in action.upper():
                    continue
                events.append(
                    AuditEvent(
                        timestamp=str(data.get("timestamp", "")),
                        actor=str(data.get("actor", "")),
                        action=action,
                        target=str(data.get("target", "")),
                        outcome=str(data.get("outcome", "")),
                        details=dict(data.get("details") or {}),
                    )
                )
        return events[-limit:][::-1]
