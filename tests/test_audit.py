"""Audit log tests."""

from pathlib import Path

import pytest

from secretsguard.audit import append_event, new_event, read_events
from secretsguard.cli import main


def test_append_and_read(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    event = new_event("INC-1042", "revoke", "oncall", "IAM key disabled; ticket SEC-1042")
    append_event(log, event)
    append_event(log, new_event("INC-1042", "verify", "oncall", "rescan of main was clean"))
    events = read_events(log)
    assert [item.action for item in events] == ["revoke", "verify"]
    assert events[0].incident_id == "INC-1042"


def test_rejects_secret_detail() -> None:
    with pytest.raises(ValueError, match="secret material"):
        new_event("INC-1042", "revoke", "oncall", "key was " + "AKIA" + "3X7Q9M2K8P1L0Q4Z")


def test_rejects_unknown_action() -> None:
    with pytest.raises(ValueError, match="action"):
        new_event("INC-1042", "ignore", "oncall", "nothing to do here")


def test_cli_round_trip(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = tmp_path / "audit.jsonl"
    code = main(
        [
            "audit",
            "append",
            "--log",
            str(log),
            "--incident",
            "INC-1042",
            "--action",
            "audit",
            "--actor",
            "oncall",
            "--detail",
            "copied to ticket SEC-1042",
        ]
    )
    assert code == 0
    assert main(["audit", "show", "--log", str(log)]) == 0
    output = capsys.readouterr().out
    assert "SEC-1042" in output
    assert "AKIA" not in output
