"""Scope-gated Nuclei vulnerability scan.

Nuclei (ProjectDiscovery) matches targets against a community template library
that is updated continuously, so it covers newly disclosed CVEs without picket
maintaining any vulnerability database of its own. Picket's job here is the same
as for nmap: guarantee no out-of-scope host is ever handed to the scanner, and
record every action in the audit log. This module *finds* issues; it does not
exploit them.
"""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404 - nuclei invoked with a fixed, non-shell arg list
from dataclasses import dataclass
from urllib.parse import urlparse

from ..audit import AuditLog
from ..errors import ReconError, ScopeViolation
from ..scope import Scope

DEFAULT_SCAN_TIMEOUT_SECONDS = 3600


@dataclass(frozen=True)
class VulnFinding:
    template_id: str
    name: str
    severity: str
    host: str
    matched_at: str


def _nuclei_path() -> str:
    path = shutil.which("nuclei")
    if path is None:
        raise ReconError(
            "nuclei not found on PATH. Install it (see "
            "https://github.com/projectdiscovery/nuclei) and retry."
        )
    return path


def target_host(target: str) -> str:
    """Extract the host from a URL, host:port, or bare host/IP for scope checks."""
    candidate = target if "://" in target else "//" + target
    host = urlparse(candidate).hostname
    return host or target.strip()


def _parse_jsonl(output: str) -> list[VulnFinding]:
    findings: list[VulnFinding] = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            # Nuclei can emit non-JSON diagnostics on stdout; skip them.
            continue
        info = record.get("info", {}) or {}
        findings.append(
            VulnFinding(
                template_id=str(record.get("template-id", "")),
                name=str(info.get("name", "")),
                severity=str(info.get("severity", "unknown")),
                host=str(record.get("host", "")),
                matched_at=str(record.get("matched-at", record.get("matched", ""))),
            )
        )
    return findings


def scan(
    scope: Scope,
    audit: AuditLog,
    targets: list[str],
    severities: str | None = None,
    extra_args: list[str] | None = None,
    timeout: int = DEFAULT_SCAN_TIMEOUT_SECONDS,
) -> list[VulnFinding]:
    """Run a Nuclei scan over ``targets``, gated by ``scope`` and logged to ``audit``.

    Raises :class:`ScopeViolation` (before any network activity) if any target's
    host is out of scope, and :class:`ReconError` if nuclei is missing or fails.
    """
    if not targets:
        raise ReconError("no targets given")

    out_of_scope = [t for t in targets if not scope.is_in_scope(target_host(t))]
    if out_of_scope:
        audit.append(
            "scope.block",
            {
                "scope": scope.name,
                "tool": "nuclei",
                "rejected": out_of_scope,
                "requested": targets,
            },
        )
        raise ScopeViolation(
            f"{len(out_of_scope)} target(s) out of scope {scope.name!r}: "
            f"{', '.join(out_of_scope)} — aborting (no partial scans)"
        )

    nuclei = _nuclei_path()
    # No -disable-update-check: on a box with no templates yet, Nuclei must be
    # allowed to fetch them, otherwise the scan fails with "no templates".
    args = [nuclei, "-jsonl", "-silent"]
    for target in targets:
        args += ["-u", target]
    if severities:
        args += ["-severity", severities]
    if extra_args:
        args += list(extra_args)

    audit.append(
        "vulnscan.start",
        {
            "scope": scope.name,
            "authorization": scope.authorization,
            "tool": "nuclei",
            "targets": targets,
            "severities": severities,
        },
    )

    try:
        completed = subprocess.run(  # nosec B603 - fixed binary, list args, no shell
            args, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as exc:
        audit.append("vulnscan.timeout", {"scope": scope.name, "timeout": timeout})
        raise ReconError(f"nuclei timed out after {timeout}s") from exc

    # Nuclei exits non-zero in some no-finding/benign cases; only treat a hard
    # failure (no parseable output and a real error) as fatal.
    findings = _parse_jsonl(completed.stdout)
    if completed.returncode != 0 and not findings and completed.stderr.strip():
        audit.append(
            "vulnscan.error",
            {
                "scope": scope.name,
                "returncode": completed.returncode,
                "stderr": completed.stderr.strip()[:2000],
            },
        )
        stderr = completed.stderr.strip()
        if "no templates" in stderr.lower():
            raise ReconError(
                "nuclei has no templates installed. Run 'nuclei -update-templates' "
                "once (needs internet), then retry."
            )
        raise ReconError(
            f"nuclei exited with code {completed.returncode}: {stderr[:500]}"
        )

    audit.append(
        "vulnscan.complete",
        {
            "scope": scope.name,
            "count": len(findings),
            "findings": [
                {
                    "template_id": f.template_id,
                    "name": f.name,
                    "severity": f.severity,
                    "host": f.host,
                    "matched_at": f.matched_at,
                }
                for f in findings
            ],
        },
    )
    return findings
