"""Rotation playbook: required steps and incident-record checks."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

INCIDENT_ID_PATTERN = re.compile(r"^INC-[A-Z0-9][A-Z0-9-]{1,40}$")
CREDENTIAL_TYPE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
ACTOR_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$")

# Evidence and audit notes are rejected when they still contain a live-looking value.
SECRET_PATTERNS = (
    re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bghp_[0-9A-Za-z]{36}\b"),
    re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----"),
)


@dataclass(frozen=True)
class PlaybookStep:
    step_id: str
    title: str
    summary: str


PLAYBOOK: tuple[PlaybookStep, ...] = (
    PlaybookStep(
        "revoke",
        "Revoke the credential",
        "Disable the exposed credential at the issuer before rewriting git history. A history purge leaves a live key working.",
    ),
    PlaybookStep(
        "scope",
        "Scope the exposure",
        "Record every place the value may exist: commits, forks, CI logs, artifacts, chat, and tickets.",
    ),
    PlaybookStep(
        "rotate",
        "Issue a replacement",
        "Create a new credential and update consumers from a secret manager. Keep the new value out of source.",
    ),
    PlaybookStep(
        "purge",
        "Purge git history",
        "Remove the value from history with git filter-repo, then coordinate the force-push with every clone holder.",
    ),
    PlaybookStep(
        "verify",
        "Re-scan",
        "Run Gitleaks against the rewritten history and confirm the exposed value is gone.",
    ),
    PlaybookStep(
        "audit",
        "Write the audit record",
        "Record the actor, time, incident id, and an evidence link. Leave the secret value out of the log.",
    ),
    PlaybookStep(
        "prevent",
        "Confirm the controls",
        "Confirm the pre-commit hook and the pull-request Gitleaks check are installed and required.",
    ),
)

# Later step must be completed at or after the earlier step.
ORDER_RULES: tuple[tuple[str, str], ...] = (
    ("revoke", "rotate"),
    ("revoke", "purge"),
    ("scope", "purge"),
    ("rotate", "verify"),
    ("purge", "verify"),
    ("verify", "audit"),
    ("verify", "prevent"),
)

STEP_IDS = tuple(step.step_id for step in PLAYBOOK)


def evaluate_incident(data: object) -> list[str]:
    """Return human-readable problems. An empty list means the record is complete."""

    if not isinstance(data, dict):
        return ["incident must be a JSON object"]

    errors: list[str] = []
    incident_id = data.get("incident_id")
    if not isinstance(incident_id, str) or not INCIDENT_ID_PATTERN.fullmatch(incident_id):
        errors.append("incident_id must match INC- followed by at least two letters, digits, or hyphens")

    credential_type = data.get("credential_type")
    if not isinstance(credential_type, str) or not CREDENTIAL_TYPE_PATTERN.fullmatch(credential_type):
        errors.append("credential_type must be a short lowercase identifier such as aws_access_key")

    detected_at = _parse_time(data.get("detected_at"), "detected_at", errors)
    steps = data.get("steps")
    if not isinstance(steps, dict):
        errors.append("steps must be an object keyed by step id")
        return errors

    completed: dict[str, datetime] = {}
    for step_id in STEP_IDS:
        entry = steps.get(step_id)
        if not isinstance(entry, dict):
            errors.append(f"missing step: {step_id}")
            continue
        prefix = step_id
        actor = entry.get("actor")
        if not isinstance(actor, str) or not ACTOR_PATTERN.fullmatch(actor):
            errors.append(f"{prefix}: actor must be a name, handle, or email local-part")
        evidence = entry.get("evidence")
        if not isinstance(evidence, str) or len(evidence.strip()) < 8:
            errors.append(f"{prefix}: evidence must be at least 8 characters")
        elif contains_secret_material(evidence):
            errors.append(f"{prefix}: evidence still contains secret material; store a reference, not the value")
        when = _parse_time(entry.get("completed_at"), f"{prefix}.completed_at", errors)
        if when is not None:
            completed[step_id] = when
            if detected_at is not None and when < detected_at:
                errors.append(f"{prefix}: completed_at is earlier than detected_at")

    extra = sorted(set(steps) - set(STEP_IDS))
    for step_id in extra:
        errors.append(f"unknown step: {step_id}")

    if detected_at is None:
        return errors

    for earlier, later in ORDER_RULES:
        if earlier in completed and later in completed and completed[later] < completed[earlier]:
            errors.append(f"{later} completed before {earlier}; finish {earlier} first")
    return errors


def load_incident(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"incident file is not valid JSON: {exc}") from exc


def contains_secret_material(text: str) -> bool:
    return any(pattern.search(text) for pattern in SECRET_PATTERNS)


def _parse_time(value: object, label: str, errors: list[str]) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{label} must be an ISO-8601 timestamp with a timezone")
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        errors.append(f"{label} must be an ISO-8601 timestamp with a timezone")
        return None
    if parsed.tzinfo is None:
        errors.append(f"{label} must include a timezone")
        return None
    return parsed
