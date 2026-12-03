# P2 — Secrets detection and remediation

Python 3 project for a shift-left secret pipeline. [Gitleaks](https://github.com/gitleaks/gitleaks) does the detection. This repo wires that scanner into a local pre-commit hook and a GitHub Actions pull-request check, and it ships a rotation playbook you can validate with `secretsguard`.

The three training outcomes:

| Outcome | Where it lives | How you check it |
| --- | --- | --- |
| Local hooks block accidental secret commits | `.pre-commit-config.yaml` (`gitleaks-system` at v8.30.1) | `pre-commit run gitleaks-system --all-files` |
| Pull requests fail when history contains a secret | `.github/workflows/secret-scan.yml` | Required status check named `Gitleaks` |
| Rotation playbook is explicit and checkable | `docs/remediation-runbook.md` | `secretsguard playbook check examples/incident.complete.json` |

`tests/fixtures/` holds synthetic values so the scanner has something to catch. That directory is the only allowlist entry in `.gitleaks.toml`. Everywhere else, including this README, stays in scope.

## Layout

```
src/secretsguard/    CLI, Gitleaks runner, playbook, audit log
docs/                Remediation runbook
examples/            Incident template and a completed record
tests/fixtures/      Synthetic secrets (allowlisted) and a clean file
.pre-commit-config.yaml
.github/workflows/secret-scan.yml
```

## Setup

Python 3.11 or newer, Git, and Gitleaks 8.30.1.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

Install the Gitleaks binary and put it on `PATH`. The version pin matches CI:

```powershell
$version = "8.30.1"
$dest = "$env:LOCALAPPDATA\gitleaks\$version"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Invoke-WebRequest -Uri "https://github.com/gitleaks/gitleaks/releases/download/v$version/gitleaks_${version}_windows_x64.zip" -OutFile "$dest\gitleaks.zip"
Expand-Archive -Path "$dest\gitleaks.zip" -DestinationPath $dest -Force
```

Add `$dest` to your user `PATH`, then open a new shell and run `gitleaks version`.

Install the hook once per clone:

```powershell
pre-commit install
pre-commit run gitleaks-system --all-files
```

The hook runs `gitleaks git --pre-commit` on staged files. A commit that introduces a secret is rejected before it is created. The `golang` hook id `gitleaks` in the same repo is the upstream alternative when a Go toolchain is available; this project uses `gitleaks-system` so the hook and the CLI share one binary.

## Scan from Python

```powershell
secretsguard verify
secretsguard scan
secretsguard scan --source tests/fixtures --config tests/fixtures/strict.gitleaks.toml --no-git
```

`scan` prints the rule, file, and line. It stores nothing from the secret itself. Exit codes: `0` clean, `1` findings, `2` the scanner could not run.

`secretsguard report gitleaks-report.json` summarizes a JSON report Gitleaks already wrote.

## Pull-request protection

`.github/workflows/secret-scan.yml` runs on every pull request and on pushes to `main`. It downloads Gitleaks 8.30.1, checks the release checksum, and runs `gitleaks detect` with full git history (`fetch-depth: 0`). Findings fail the `Gitleaks` job.

To block merges, add a branch protection rule or a repository ruleset on `main` and require the status check named `Gitleaks`.

The workflow calls the Gitleaks binary directly, so a private repository does not need a `GITLEAKS_LICENSE`. The hosted `gitleaks/gitleaks-action` adds pull-request comments; organizations need that license, personal accounts do not.

## Remediation

Follow `docs/remediation-runbook.md`. The order the checker enforces is revoke, then scope, then rotate and purge, then verify, then audit and prevent.

```powershell
secretsguard playbook show
secretsguard playbook check examples/incident.complete.json
secretsguard audit append --incident INC-1042 --action revoke --actor oncall --detail "IAM key disabled; ticket SEC-1042"
```

Audit lines go to `.secretsguard/audit.jsonl`, which is gitignored. Detail text that still contains an access key, a `ghp_` token, or a private-key header is rejected.

## Tests

```powershell
python -m pytest
```

Unit tests mock the Gitleaks process. When `gitleaks` is on `PATH`, one integration test also scans this repository (expect clean) and `tests/fixtures` with the strict config (expect findings).
