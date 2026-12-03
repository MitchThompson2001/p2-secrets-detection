"""CLI and pipeline wiring tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from secretsguard.cli import main
from secretsguard.pipeline import verify_pipeline
from secretsguard.scanner import Finding, ScanResult

ROOT = Path(__file__).resolve().parents[1]


def test_repository_pipeline_is_wired() -> None:
    assert verify_pipeline(ROOT) == []


def test_verify_cli() -> None:
    assert main(["verify", "--root", str(ROOT)]) == 0


def test_scan_cli_prints_locations_only(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    finding = Finding(
        rule_id="aws-access-token",
        path="leaked.env",
        start_line=2,
        commit="abc123def456",
        description="redacted",
    )
    monkeypatch.setattr(
        "secretsguard.cli.run_gitleaks",
        lambda *_args, **_kwargs: ScanResult((finding,)),
    )
    assert main(["scan", "--source", str(ROOT)]) == 1
    output = capsys.readouterr().out
    assert "aws-access-token" in output
    assert "leaked.env:2" in output


def test_report_cli(capsys: pytest.CaptureFixture[str]) -> None:
    report = ROOT / "tests" / "fixtures" / "sample-report.json"
    assert main(["report", str(report)]) == 1
    assert "aws-access-token" in capsys.readouterr().out


def test_missing_workflow(tmp_path: Path) -> None:
    errors = verify_pipeline(tmp_path)
    assert any("missing" in error for error in errors)
