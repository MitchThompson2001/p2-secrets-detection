"""Command line for scans, playbook checks, and the audit log."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from secretsguard.audit import append_event, new_event, read_events
from secretsguard.pipeline import verify_pipeline
from secretsguard.playbook import PLAYBOOK, evaluate_incident, load_incident
from secretsguard.scanner import Finding, ScanError, ScanResult, parse_report, run_gitleaks


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    return args.handler(args)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secretsguard",
        description="Scan for hardcoded secrets and check the remediation playbook.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Run Gitleaks and print a redacted summary")
    scan.add_argument("--source", default=".", help="File tree or git checkout to scan")
    scan.add_argument("--config", default=".gitleaks.toml", help="Gitleaks config path")
    scan.add_argument("--no-git", action="store_true", help="Scan files only, ignoring git history")
    scan.add_argument("--binary", default="gitleaks", help="Gitleaks executable")
    scan.set_defaults(handler=_cmd_scan)

    report = sub.add_parser("report", help="Summarize a Gitleaks JSON report")
    report.add_argument("path", help="Path to a Gitleaks JSON report")
    report.set_defaults(handler=_cmd_report)

    playbook = sub.add_parser("playbook", help="Show or check the rotation playbook")
    playbook_sub = playbook.add_subparsers(dest="playbook_command", required=True)
    show = playbook_sub.add_parser("show", help="Print the required remediation steps")
    show.set_defaults(handler=_cmd_playbook_show)
    check = playbook_sub.add_parser("check", help="Validate a completed incident record")
    check.add_argument("path", help="Path to an incident JSON file")
    check.set_defaults(handler=_cmd_playbook_check)

    audit = sub.add_parser("audit", help="Append or read the local remediation audit log")
    audit_sub = audit.add_subparsers(dest="audit_command", required=True)
    append = audit_sub.add_parser("append", help="Append one audit event")
    append.add_argument("--log", default=".secretsguard/audit.jsonl")
    append.add_argument("--incident", required=True)
    append.add_argument("--action", required=True)
    append.add_argument("--actor", required=True)
    append.add_argument("--detail", required=True)
    append.set_defaults(handler=_cmd_audit_append)
    show_log = audit_sub.add_parser("show", help="Print the audit log")
    show_log.add_argument("--log", default=".secretsguard/audit.jsonl")
    show_log.set_defaults(handler=_cmd_audit_show)

    verify = sub.add_parser("verify", help="Check the hook, workflow, and Gitleaks config")
    verify.add_argument("--root", default=".", help="Repository root")
    verify.set_defaults(handler=_cmd_verify)
    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
    try:
        result = run_gitleaks(
            Path(args.source),
            Path(args.config),
            no_git=args.no_git,
            binary=args.binary,
        )
    except ScanError as exc:
        print(f"secretsguard: {exc}", file=sys.stderr)
        return 2
    _print_findings(result)
    return 0 if result.clean else 1


def _cmd_report(args: argparse.Namespace) -> int:
    path = Path(args.path)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        findings = parse_report(payload)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"secretsguard: {exc}", file=sys.stderr)
        return 2
    _print_findings(ScanResult(findings))
    return 0 if not findings else 1


def _cmd_playbook_show(_args: argparse.Namespace) -> int:
    for index, step in enumerate(PLAYBOOK, start=1):
        print(f"{index}. {step.step_id}: {step.title}")
        print(f"   {step.summary}")
    return 0


def _cmd_playbook_check(args: argparse.Namespace) -> int:
    path = Path(args.path)
    try:
        data = load_incident(path)
    except (OSError, ValueError) as exc:
        print(f"secretsguard: {exc}", file=sys.stderr)
        return 2
    errors = evaluate_incident(data)
    if errors:
        print(f"secretsguard: {path} is incomplete")
        for error in errors:
            print(f"  - {error}")
        return 1
    print(f"secretsguard: {path} satisfies the rotation playbook")
    return 0


def _cmd_audit_append(args: argparse.Namespace) -> int:
    try:
        event = new_event(args.incident, args.action, args.actor, args.detail)
    except ValueError as exc:
        print(f"secretsguard: {exc}", file=sys.stderr)
        return 2
    append_event(Path(args.log), event)
    print(f"secretsguard: recorded {event.action} for {event.incident_id}")
    return 0


def _cmd_audit_show(args: argparse.Namespace) -> int:
    path = Path(args.log)
    try:
        events = read_events(path)
    except (OSError, ValueError) as exc:
        print(f"secretsguard: {exc}", file=sys.stderr)
        return 2
    if not events:
        print("secretsguard: audit log is empty")
        return 0
    for event in events:
        print(json.dumps(event.to_json()))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    errors = verify_pipeline(Path(args.root))
    if errors:
        print("secretsguard: pipeline is incomplete")
        for error in errors:
            print(f"  - {error}")
        return 1
    print("secretsguard: pre-commit hook, pull-request scan, and Gitleaks config are in place")
    return 0


def _print_findings(result: ScanResult) -> None:
    if result.clean:
        print("secretsguard: no findings")
        return
    print(f"secretsguard: {len(result.findings)} finding(s)")
    for finding in result.findings:
        print(f"  {_format_finding(finding)}")


def _format_finding(finding: Finding) -> str:
    location = f"{finding.path}:{finding.start_line}"
    commit = f" @ {finding.commit[:10]}" if finding.commit else ""
    return f"{finding.rule_id}  {location}{commit}"
