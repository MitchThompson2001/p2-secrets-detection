"""Scanner unit tests. Gitleaks itself is mocked except for the optional integration test."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from secretsguard.scanner import ScanError, parse_report, run_gitleaks

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


def test_parse_report_list() -> None:
    payload = json.loads((FIXTURES / "sample-report.json").read_text(encoding="utf-8"))
    findings = parse_report(payload)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "aws-access-token"
    assert finding.path == "tests/fixtures/leaked.env"
    assert finding.start_line == 2
    assert finding.commit == "abc123def4567890"
    assert not hasattr(finding, "secret")


def test_parse_report_empty_and_wrapped() -> None:
    assert parse_report([]) == ()
    assert parse_report(None) == ()
    assert parse_report({"findings": None}) == ()
    assert parse_report({"findings": []}) == ()


def test_parse_report_rejects_unknown_shape() -> None:
    with pytest.raises(ValueError):
        parse_report({"leaks": []})


def test_parse_report_ignores_secret_field() -> None:
    findings = parse_report(
        [
            {
                "RuleID": "generic-api-key",
                "File": "app.env",
                "StartLine": 4,
                "Secret": "ignored-by-parser",
                "Match": "ignored-by-parser",
            }
        ]
    )
    assert findings[0].rule_id == "generic-api-key"
    assert "ignored-by-parser" not in findings[0].description


def test_run_gitleaks_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source, config, captured = _prepare(tmp_path, monkeypatch, returncode=0, body=[])
    result = run_gitleaks(source, config, no_git=True, binary="gitleaks")
    assert result.clean
    assert "--no-git" in captured["cmd"]
    assert "--redact" in captured["cmd"]
    assert "--report-format" in captured["cmd"]
    assert not Path(captured["report"]).exists()


def test_run_gitleaks_reports_findings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    body = [{"RuleID": "aws-access-token", "File": "leaked.env", "StartLine": 1}]
    source, config, _captured = _prepare(tmp_path, monkeypatch, returncode=1, body=body)
    result = run_gitleaks(source, config)
    assert len(result.findings) == 1
    assert result.findings[0].path == "leaked.env"


def test_run_gitleaks_empty_leak_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source, config, _captured = _prepare(tmp_path, monkeypatch, returncode=1, body=[])
    with pytest.raises(ScanError, match="empty"):
        run_gitleaks(source, config)


def test_run_gitleaks_tool_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source, config, _captured = _prepare(
        tmp_path,
        monkeypatch,
        returncode=2,
        body=[],
        stderr="config error",
    )
    with pytest.raises(ScanError, match="exited 2"):
        run_gitleaks(source, config)


def test_run_gitleaks_missing_binary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config = tmp_path / ".gitleaks.toml"
    config.write_text("title = 'x'\n", encoding="utf-8")

    def boom(_cmd, **_kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", boom)
    with pytest.raises(ScanError, match="not found"):
        run_gitleaks(tmp_path, config, binary="gitleaks")


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks is not on PATH")
def test_gitleaks_flags_fixture_and_repo_stays_clean() -> None:
    repo = run_gitleaks(ROOT, ROOT / ".gitleaks.toml")
    assert repo.clean

    fixture = run_gitleaks(
        FIXTURES,
        FIXTURES / "strict.gitleaks.toml",
        no_git=True,
    )
    assert fixture.findings
    assert any(item.path.endswith("leaked.env") for item in fixture.findings)


def _prepare(tmp_path, monkeypatch, *, returncode, body, stderr=""):
    source = tmp_path / "repo"
    source.mkdir()
    config = tmp_path / ".gitleaks.toml"
    config.write_text('title = "x"\n', encoding="utf-8")
    captured: dict[str, object] = {}

    def fake_run(cmd, capture_output, text):
        captured["cmd"] = cmd
        report = Path(cmd[cmd.index("--report-path") + 1])
        captured["report"] = report
        report.write_text(json.dumps(body), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, returncode, stdout="", stderr=stderr)

    monkeypatch.setattr(subprocess, "run", fake_run)
    return source, config, captured
