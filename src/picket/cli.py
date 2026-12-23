"""Command-line interface for picket.

Subcommands:

* ``init``     — write a starter scope file you must edit before use.
* ``scan``     — scope-gated port recon (nmap); writes findings JSON.
* ``vulnscan`` — scope-gated vulnerability scan (nuclei); writes vuln findings JSON.
* ``report``   — draft a report from findings JSON using the local model.
* ``verify``   — check the audit log's hash chain.
* ``log``      — print the audit log as a readable timeline.
* ``doctor``   — check that nmap, nuclei and the local model are available.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .audit import AuditLog, verify
from .env import run_checks
from .errors import PicketError
from .recon.nmap import HostFinding, PortFinding, scan
from .recon.nuclei import VulnFinding
from .recon.nuclei import scan as vuln_scan
from .report.llm import OllamaReporter
from .scope import load_scope

_SCOPE_TEMPLATE = """\
# picket scope — the ONLY targets picket may touch. Fail-closed.
# Anything not listed under 'allow' is refused. 'deny' always wins.
name: "example-engagement-2026"
authorization: "REPLACE ME: reference to your written authorization to test"

allow:
  cidrs:
    - 192.168.56.0/24      # your authorized lab subnet
  hosts:
    - 10.0.0.5
    - "*.staging.lab.local"

deny:
  hosts:
    - 192.168.56.1         # e.g. the gateway — never touch
"""


def _cmd_init(args: argparse.Namespace) -> int:
    path = Path(args.output)
    if path.exists() and not args.force:
        print(f"refusing to overwrite {path} (use --force)", file=sys.stderr)
        return 1
    path.write_text(_SCOPE_TEMPLATE, encoding="utf-8")
    print(f"wrote starter scope to {path}")
    print("EDIT IT before scanning: set 'authorization' and your real targets.")
    return 0


def _findings_to_dicts(findings: list[HostFinding]) -> list[dict]:
    return [asdict(h) for h in findings]


def _dicts_to_findings(raw: list[dict]) -> list[HostFinding]:
    hosts: list[HostFinding] = []
    for item in raw:
        ports = tuple(PortFinding(**p) for p in item.get("ports", []))
        hosts.append(HostFinding(host=item["host"], status=item["status"], ports=ports))
    return hosts


def _cmd_scan(args: argparse.Namespace) -> int:
    scope = load_scope(args.scope)
    audit = AuditLog(args.log)
    findings = scan(
        scope,
        audit,
        targets=args.targets,
        ports=args.ports,
        extra_args=args.nmap_arg,
    )
    Path(args.findings).write_text(
        json.dumps(_findings_to_dicts(findings), indent=2), encoding="utf-8"
    )
    open_count = sum(1 for h in findings for p in h.ports if p.state == "open")
    print(
        f"scanned {len(args.targets)} target(s); {len(findings)} host(s), "
        f"{open_count} open port(s). findings -> {args.findings}"
    )
    print(f"audit head: {audit.head()}")
    return 0


def _cmd_vulnscan(args: argparse.Namespace) -> int:
    scope = load_scope(args.scope)
    audit = AuditLog(args.log)
    findings = vuln_scan(
        scope,
        audit,
        targets=args.targets,
        severities=args.severity,
        extra_args=args.nuclei_arg,
    )
    Path(args.findings).write_text(
        json.dumps([asdict(f) for f in findings], indent=2), encoding="utf-8"
    )
    by_sev: dict[str, int] = {}
    for finding in findings:
        by_sev[finding.severity] = by_sev.get(finding.severity, 0) + 1
    summary = ", ".join(f"{sev}:{n}" for sev, n in sorted(by_sev.items())) or "none"
    print(
        f"vuln-scanned {len(args.targets)} target(s); {len(findings)} finding(s) "
        f"({summary}). findings -> {args.findings}"
    )
    print(f"audit head: {audit.head()}")
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    checks = run_checks(host=args.host, port=args.port, model=args.model)
    all_required_ok = True
    for check in checks:
        mark = "OK " if check.ok else "!! "
        tag = "required" if check.required else "optional"
        print(f"[{mark}] {check.name:<7} ({tag}): {check.detail}")
        if check.required and not check.ok:
            all_required_ok = False
    if not all_required_ok:
        print("\nsome required tools are missing.", file=sys.stderr)
        return 1
    print("\ncore ready.")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    scope = load_scope(args.scope)
    audit = AuditLog(args.log)
    findings: list[HostFinding] = []
    if Path(args.findings).exists():
        findings = _dicts_to_findings(
            json.loads(Path(args.findings).read_text(encoding="utf-8"))
        )
    vulns: list[VulnFinding] | None = None
    if args.vuln_findings and Path(args.vuln_findings).exists():
        vulns = [
            VulnFinding(**item)
            for item in json.loads(Path(args.vuln_findings).read_text(encoding="utf-8"))
        ]
    reporter = OllamaReporter(model=args.model, host=args.host, port=args.port)
    report = reporter.draft(scope, findings, audit.head(), vulns)
    audit.append(
        "report.generated",
        {
            "scope": scope.name,
            "model": args.model,
            "vulns": 0 if vulns is None else len(vulns),
        },
    )
    Path(args.output).write_text(report, encoding="utf-8")
    print(f"report -> {args.output}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    result = verify(args.log)
    if result.ok:
        print(f"OK: {result.entries} entrie(s), hash chain intact.")
        return 0
    print(f"BROKEN: {result.entries} entrie(s) read; problems:", file=sys.stderr)
    for problem in result.problems:
        print(f"  - {problem}", file=sys.stderr)
    return 1


def _cmd_log(args: argparse.Namespace) -> int:
    path = Path(args.log)
    if not path.exists():
        print(f"no audit log at {path}", file=sys.stderr)
        return 1
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        print(f"[{entry['seq']:>4}] {entry['ts']}  {entry['event']}")
        if args.verbose:
            print(f"        {json.dumps(entry['data'])}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="picket",
        description="Scope-locked, audit-first pentest drop box with offline reporting.",
    )
    parser.add_argument("--version", action="version", version=f"picket {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="write a starter scope file")
    p_init.add_argument("-o", "--output", default="scope.yaml")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=_cmd_init)

    p_scan = sub.add_parser("scan", help="scope-gated recon")
    p_scan.add_argument("--scope", required=True)
    p_scan.add_argument("--log", default="picket-audit.jsonl")
    p_scan.add_argument("--findings", default="findings.json")
    p_scan.add_argument("--ports", default=None, help="nmap -p value, e.g. 1-1024")
    p_scan.add_argument(
        "--nmap-arg",
        action="append",
        default=[],
        help="extra nmap arg (repeatable); use '=' for dash values, e.g. --nmap-arg=-sV",
    )
    p_scan.add_argument(
        "targets", nargs="+", help="hosts/CIDRs to scan (must be in scope)"
    )
    p_scan.set_defaults(func=_cmd_scan)

    p_vuln = sub.add_parser("vulnscan", help="scope-gated vulnerability scan (nuclei)")
    p_vuln.add_argument("--scope", required=True)
    p_vuln.add_argument("--log", default="picket-audit.jsonl")
    p_vuln.add_argument("--findings", default="vuln-findings.json")
    p_vuln.add_argument(
        "--severity", default=None, help="nuclei severities, e.g. medium,high,critical"
    )
    p_vuln.add_argument(
        "--nuclei-arg",
        action="append",
        default=[],
        help="extra nuclei arg (repeatable); use '=' for dash values",
    )
    p_vuln.add_argument(
        "targets", nargs="+", help="URLs/hosts to scan (host must be in scope)"
    )
    p_vuln.set_defaults(func=_cmd_vulnscan)

    p_report = sub.add_parser("report", help="draft a report from findings (offline)")
    p_report.add_argument("--scope", required=True)
    p_report.add_argument("--log", default="picket-audit.jsonl")
    p_report.add_argument("--findings", default="findings.json")
    p_report.add_argument(
        "--vuln-findings",
        default=None,
        help="optional nuclei findings JSON to include a vulnerability section",
    )
    p_report.add_argument("-o", "--output", default="report.md")
    p_report.add_argument("--model", default="qwen2.5:1.5b")
    p_report.add_argument("--host", default="127.0.0.1")
    p_report.add_argument("--port", type=int, default=11434)
    p_report.set_defaults(func=_cmd_report)

    p_verify = sub.add_parser("verify", help="check the audit hash chain")
    p_verify.add_argument("--log", default="picket-audit.jsonl")
    p_verify.set_defaults(func=_cmd_verify)

    p_log = sub.add_parser("log", help="print the audit log timeline")
    p_log.add_argument("--log", default="picket-audit.jsonl")
    p_log.add_argument("-v", "--verbose", action="store_true")
    p_log.set_defaults(func=_cmd_log)

    p_doctor = sub.add_parser("doctor", help="check nmap, nuclei and the local model")
    p_doctor.add_argument("--model", default="qwen2.5:1.5b")
    p_doctor.add_argument("--host", default="127.0.0.1")
    p_doctor.add_argument("--port", type=int, default=11434)
    p_doctor.set_defaults(func=_cmd_doctor)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except PicketError as exc:
        print(f"picket: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
