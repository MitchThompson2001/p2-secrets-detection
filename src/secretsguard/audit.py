"""Append-only JSONL audit log for remediation actions."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from secretsguard.playbook import (
    ACTOR_PATTERN,
    INCIDENT_ID_PATTERN,
    STEP_IDS,
    contains_secret_material,
)

_ACTION_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,31}$")


@dataclass(frozen=True)
class AuditEvent:
    timestamp: str
    incident_id: str
    action: str
    actor: str
    detail: str

    def to_json(self) -> dict[str, str]:
        return asdict(self)


def new_event(incident_id: str, action: str, actor: str, detail: str) -> AuditEvent:
    errors = validate_event_fields(incident_id, action, actor, detail)
    if errors:
        raise ValueError("; ".join(errors))
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return AuditEvent(timestamp, incident_id, action, actor, detail)


def validate_event_fields(incident_id: str, action: str, actor: str, detail: str) -> list[str]:
    errors: list[str] = []
    if not INCIDENT_ID_PATTERN.fullmatch(incident_id):
        errors.append("incident_id must match INC- followed by at least two letters, digits, or hyphens")
    if action not in STEP_IDS:
        errors.append(f"action must be one of: {', '.join(STEP_IDS)}")
    elif not _ACTION_PATTERN.fullmatch(action):
        errors.append("action must be a lowercase identifier")
    if not ACTOR_PATTERN.fullmatch(actor):
        errors.append("actor must be a name, handle, or email local-part")
    if len(detail.strip()) < 8:
        errors.append("detail must be at least 8 characters")
    elif contains_secret_material(detail):
        errors.append("detail still contains secret material; store a reference, not the value")
    return errors


def append_event(path: Path, event: AuditEvent) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(event.to_json(), separators=(",", ":"))
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(line + "\n")


def read_events(path: Path) -> tuple[AuditEvent, ...]:
    if not path.exists():
        return ()
    events: list[AuditEvent] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"audit log line {line_number} is not valid JSON") from exc
        if not isinstance(payload, dict):
            raise ValueError(f"audit log line {line_number} must be an object")
        try:
            events.append(
                AuditEvent(
                    timestamp=str(payload["timestamp"]),
                    incident_id=str(payload["incident_id"]),
                    action=str(payload["action"]),
                    actor=str(payload["actor"]),
                    detail=str(payload["detail"]),
                )
            )
        except KeyError as exc:
            raise ValueError(f"audit log line {line_number} is missing {exc.args[0]}") from exc
    return tuple(events)
