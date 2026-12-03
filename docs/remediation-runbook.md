# Remediation runbook

Use this when Gitleaks, the pre-commit hook, or the pull-request check reports a hardcoded credential. The record in `examples/incident.complete.json` is a completed example. `secretsguard playbook check` enforces the same order.

Revoke the live credential before rewriting git history. Copies already exist in clones, forks, CI logs, and backups, so a history purge does not turn the key off.

## 1. Revoke

1. Open the issuer console for that credential (cloud IAM, GitHub token settings, database user, or the private-key owner).
2. Disable or delete the exposed credential.
3. Confirm the issuer shows it as inactive. For provider tokens that GitHub secret scanning already revoked, record that status as the evidence.
4. Capture evidence as a ticket or console reference. Leave the secret value out of the ticket body.

Step id: `revoke`

## 2. Scope

List every place the value can still be read:

- The detecting commit, its parents, and any branch or tag that contains it
- Forks and local clones
- GitHub Actions logs, artifacts, and caches
- Chat, email, tickets, and package registries
- The working tree and developer shell history

Step id: `scope`

## 3. Rotate

1. Issue a replacement credential at the provider.
2. Store it in the team secret manager.
3. Update runtime consumers from that manager.
4. Keep the new value out of git, pull-request text, and the audit log.

Step id: `rotate`

## 4. Purge git history

Do this from a fresh mirror clone after revoke and scope are done. Put the replacement file outside the repository and delete it when the push finishes.

```bash
git clone --mirror git@github.com:ORG/REPO.git
cd REPO.git
# ../replacements.txt contains one line and is not committed:
# literal:<exposed-value>==>REDACTED
git filter-repo --replace-text ../replacements.txt
git push --force --all
git push --force --tags
```

Coordinate the force-push before running it. Tell every clone holder to re-clone, or to reset to the rewritten history, so they do not push the old commit back. Delete `replacements.txt` after the push. Where a single file was added and never needed, `git filter-repo --path path/to/file --invert-paths` removes that path instead of a string replace.

Protected branches and rulesets need a temporary bypass by someone allowed to change them. Restore the protection, including the required `Gitleaks` check, as soon as the push completes.

Step id: `purge`

## 5. Verify

On the rewritten repository:

```bash
gitleaks detect --source . --config .gitleaks.toml --redact --exit-code 1
secretsguard scan --source . --config .gitleaks.toml
```

A clean scan is the evidence for this step. Also delete or restrict Actions logs and artifacts that printed the old value, and invalidate CI caches built from the exposed commit.

Step id: `verify`

## 6. Audit

Append a local event for each step, and copy the same facts to the incident ticket. The local file `.secretsguard/audit.jsonl` is gitignored so the log stays out of the repository.

```bash
secretsguard audit append --incident INC-1042 --action revoke --actor oncall --detail "IAM access key disabled; ticket SEC-1042"
secretsguard audit show
```

`detail` is a reference. The command rejects AWS access key ids, GitHub `ghp_` tokens, and private-key headers.

Step id: `audit`

## 7. Prevent

Confirm all three controls on the cleaned default branch:

- `.pre-commit-config.yaml` pins `gitleaks-system` at the same Gitleaks version as CI
- Developers have run `pre-commit install`
- The `Secret scan` workflow is a required status check named `Gitleaks` on `main` (branch protection rule or repository ruleset)

```bash
secretsguard verify
pre-commit run gitleaks-system --all-files
```

Step id: `prevent`

## Incident record

Copy `examples/incident.template.json`. Use timezone-aware timestamps. `secretsguard playbook check <file>` exits 0 only when every step is present, evidence is a reference rather than a secret, and the timestamps follow this order:

1. `detected_at` is at or before every step
2. `revoke` is at or before `rotate` and `purge`
3. `scope` is at or before `purge`
4. `rotate` and `purge` are at or before `verify`
5. `verify` is at or before `audit` and `prevent`

```bash
secretsguard playbook show
secretsguard playbook check examples/incident.complete.json
```

## After the incident

Watch for the old commit returning through a force-push from a stale clone. The required pull-request check is what blocks that from merging again.
