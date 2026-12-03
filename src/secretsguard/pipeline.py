"""Checks that the local hook, CI workflow, and Gitleaks config are wired up."""

from __future__ import annotations

from pathlib import Path

from secretsguard.constants import (
    CONFIG_FILENAME,
    FIXTURE_ALLOWLIST,
    GITLEAKS_REPO,
    GITLEAKS_VERSION,
    PRE_COMMIT_FILENAME,
    PRE_COMMIT_HOOK_ID,
    WORKFLOW_PATH,
)
from secretsguard.playbook import PLAYBOOK


def verify_pipeline(root: Path) -> list[str]:
    """Return problems in the shift-left controls. Empty means the repo is wired."""

    errors: list[str] = []
    errors.extend(_check_gitleaks_config(root / CONFIG_FILENAME))
    errors.extend(_check_pre_commit(root / PRE_COMMIT_FILENAME))
    errors.extend(_check_workflow(root / WORKFLOW_PATH))
    if len(PLAYBOOK) < 7:
        errors.append("rotation playbook is missing required steps")
    return errors


def _check_gitleaks_config(path: Path) -> list[str]:
    if not path.is_file():
        return [f"missing {path.name}"]
    text = path.read_text(encoding="utf-8")
    errors: list[str] = []
    if "useDefault = true" not in text:
        errors.append(f"{path.name} must extend the default Gitleaks rules")
    if FIXTURE_ALLOWLIST not in text:
        errors.append(f"{path.name} must allowlist {FIXTURE_ALLOWLIST} only")
    return errors


def _check_pre_commit(path: Path) -> list[str]:
    if not path.is_file():
        return [f"missing {path.as_posix()}"]
    text = path.read_text(encoding="utf-8")
    errors: list[str] = []
    if GITLEAKS_REPO not in text:
        errors.append(f"{path.name} must use {GITLEAKS_REPO}")
    if f"rev: v{GITLEAKS_VERSION}" not in text:
        errors.append(f"{path.name} must pin Gitleaks v{GITLEAKS_VERSION}")
    if f"id: {PRE_COMMIT_HOOK_ID}" not in text:
        errors.append(f"{path.name} must enable the {PRE_COMMIT_HOOK_ID} hook")
    return errors


def _check_workflow(path: Path) -> list[str]:
    if not path.is_file():
        return [f"missing {WORKFLOW_PATH}"]
    text = path.read_text(encoding="utf-8")
    expected = {
        "pull_request:": "workflow must run on pull requests",
        "fetch-depth: 0": "checkout must fetch full history",
        GITLEAKS_VERSION: f"workflow must install Gitleaks {GITLEAKS_VERSION}",
        "gitleaks detect": "workflow must run gitleaks detect",
        ".gitleaks.toml": "workflow must pass the repo Gitleaks config",
        "--redact": "workflow must redact secrets in CI output",
        "sha256sum -c": "workflow must verify the Gitleaks release checksum",
    }
    return [message for needle, message in expected.items() if needle not in text]
