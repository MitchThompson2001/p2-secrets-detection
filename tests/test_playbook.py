"""Playbook validation tests."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from secretsguard.cli import main
from secretsguard.playbook import PLAYBOOK, STEP_IDS, evaluate_incident

ROOT = Path(__file__).resolve().parents[1]


def _complete() -> dict:
    return json.loads((ROOT / "examples" / "incident.complete.json").read_text(encoding="utf-8"))


def test_example_incident_passes() -> None:
    assert evaluate_incident(_complete()) == []


def test_template_is_incomplete() -> None:
    data = json.loads((ROOT / "examples" / "incident.template.json").read_text(encoding="utf-8"))
    errors = evaluate_incident(data)
    assert any("actor" in error for error in errors)


def test_missing_step() -> None:
    data = _complete()
    del data["steps"]["purge"]
    errors = evaluate_incident(data)
    assert "missing step: purge" in errors


def test_revoke_before_purge() -> None:
    data = _complete()
    data["steps"]["purge"]["completed_at"] = "2026-12-02T15:01:00Z"
    errors = evaluate_incident(data)
    assert any("purge completed before revoke" in error for error in errors)


def test_evidence_rejects_secret_material() -> None:
    data = _complete()
    data["steps"]["revoke"]["evidence"] = "disabled " + "AKIA" + "3X7Q9M2K8P1L0Q4Z"
    errors = evaluate_incident(data)
    assert any("secret material" in error for error in errors)


def test_cli_show_and_check() -> None:
    assert main(["playbook", "show"]) == 0
    assert main(["playbook", "check", str(ROOT / "examples" / "incident.complete.json")]) == 0
    assert main(["playbook", "check", str(ROOT / "examples" / "incident.template.json")]) == 1


def test_playbook_covers_runbook_steps() -> None:
    assert STEP_IDS == (
        "revoke",
        "scope",
        "rotate",
        "purge",
        "verify",
        "audit",
        "prevent",
    )
    assert len(PLAYBOOK) == 7


def test_naive_timestamp_is_rejected() -> None:
    data = copy.deepcopy(_complete())
    data["detected_at"] = "2026-12-02T15:00:00"
    assert any("timezone" in error for error in evaluate_incident(data))
