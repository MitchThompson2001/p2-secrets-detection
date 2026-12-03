"""Parse Gitleaks JSON reports and invoke the Gitleaks binary."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class ScanError(Exception):
    """Gitleaks could not complete a scan."""


@dataclass(frozen=True)
class Finding:
    """One redacted finding. Raw secret material is never stored."""

    rule_id: str
    path: str
    start_line: int
    commit: str
    description: str


@dataclass(frozen=True)
class ScanResult:
    findings: tuple[Finding, ...]

    @property
    def clean(self) -> bool:
        return not self.findings


def parse_report(payload: Any) -> tuple[Finding, ...]:
    """Parse a Gitleaks JSON report. Accepts a list or `{"findings": [...]}`."""

    items = _report_items(payload)
    return tuple(_finding(index, item) for index, item in enumerate(items))


def run_gitleaks(
    source: Path,
    config: Path,
    *,
    no_git: bool = False,
    binary: str = "gitleaks",
) -> ScanResult:
    """Run `gitleaks detect` and return redacted findings.

    Exit code 0 means a clean scan. Exit code 1 means findings. Any other
    exit code, or a leak exit with an empty report, raises ScanError.
    """

    source = source.resolve()
    config = config.resolve()
    if not config.is_file():
        raise ScanError(f"config not found: {config}")

    fd, name = tempfile.mkstemp(prefix="gitleaks-", suffix=".json")
    os.close(fd)
    report_path = Path(name)
    command = [
        binary,
        "detect",
        "--source",
        str(source),
        "--config",
        str(config),
        "--report-format",
        "json",
        "--report-path",
        str(report_path),
        "--redact",
        "--no-banner",
        "--exit-code",
        "1",
    ]
    if no_git:
        command.append("--no-git")

    try:
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
            )
        except FileNotFoundError as exc:
            raise ScanError(
                f"gitleaks binary not found: {binary}. Install Gitleaks 8.30.1 and put it on PATH."
            ) from exc

        if completed.returncode not in (0, 1):
            detail = (completed.stderr or completed.stdout or "").strip()
            raise ScanError(
                f"gitleaks exited {completed.returncode}"
                + (f": {detail}" if detail else "")
            )

        findings = _read_report(report_path)
        if completed.returncode == 1 and not findings:
            raise ScanError("gitleaks reported leaks but the JSON report was empty")
        return ScanResult(findings)
    finally:
        report_path.unlink(missing_ok=True)


def _read_report(path: Path) -> tuple[Finding, ...]:
    if not path.exists() or path.stat().st_size == 0:
        return ()
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ScanError(f"gitleaks report is not valid JSON: {exc}") from exc
    try:
        return parse_report(payload)
    except ValueError as exc:
        raise ScanError(str(exc)) from exc


def _report_items(payload: Any) -> list[Any]:
    if payload is None:
        return []
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict) and "findings" in payload:
        findings = payload["findings"]
        if findings is None:
            return []
        if isinstance(findings, list):
            return findings
    raise ValueError("gitleaks report must be a list or an object with a findings list")


def _finding(index: int, item: Any) -> Finding:
    if not isinstance(item, dict):
        raise ValueError(f"finding {index} is not an object")
    rule_id = _text(item, "RuleID", "rule_id")
    path = _text(item, "File", "file", "path")
    if not rule_id or not path:
        raise ValueError(f"finding {index} is missing RuleID or File")
    return Finding(
        rule_id=rule_id,
        path=path,
        start_line=_line(item),
        commit=_text(item, "Commit", "commit") or "",
        description=_text(item, "Description", "description") or "",
    )


def _text(item: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _line(item: dict[str, Any]) -> int:
    for key in ("StartLine", "start_line", "line"):
        value = item.get(key)
        if isinstance(value, int) and value >= 0:
            return value
        if isinstance(value, str) and value.isdigit():
            return int(value)
    return 0
