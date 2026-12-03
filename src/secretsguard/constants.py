"""Pins shared by the local hook, CI workflow, and tests."""

GITLEAKS_VERSION = "8.30.1"
GITLEAKS_REPO = "https://github.com/gitleaks/gitleaks"
PRE_COMMIT_HOOK_ID = "gitleaks-system"
CONFIG_FILENAME = ".gitleaks.toml"
PRE_COMMIT_FILENAME = ".pre-commit-config.yaml"
WORKFLOW_PATH = ".github/workflows/secret-scan.yml"
FIXTURE_ALLOWLIST = "tests/fixtures"
