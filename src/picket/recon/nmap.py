"""Scope-gated nmap wrapper.

Picket does not drive exploits. Recon is deterministic, standard tooling. The
one job of this module beyond running nmap is to guarantee no out-of-scope host
is ever passed to it: targets are checked *before* the process starts, and a
single out-of-scope target aborts the whole scan (fail-closed, no partial run).
"""

from __future__ import annotations

import shutil
import subprocess  # nosec B404 - nmap is invoked with a fixed, non-shell arg list
import xml.etree.ElementTree as ET  # nosec B405 - parses our own nmap output only
from dataclasses import dataclass, field

from ..audit import AuditLog
from ..errors import ReconError, ScopeViolation
from ..scope import Scope

# nmap default; overridable per scan. Kept as a named value, not inlined.
DEFAULT_SCAN_TIMEOUT_SECONDS = 1800


@dataclass(frozen=True)
class PortFinding:
    port: int
    protocol: str
    state: str
    service: str
    product: str


@dataclass(frozen=True)
class HostFinding:
    host: str
    status: str
    ports: tuple[PortFinding, ...] = field(default_factory=tuple)


def _nmap_path() -> str:
    path = shutil.which("nmap")
    if path is None:
        raise ReconError(
            "nmap not found on PATH. Install it (e.g. 'sudo apt install nmap') "
            "and retry."
        )
    return path


def _parse_ports(host_el: ET.Element) -> tuple[PortFinding, ...]:
    findings: list[PortFinding] = []
    for port_el in host_el.findall("./ports/port"):
        state_el = port_el.find("state")
        service_el = port_el.find("service")
        findings.append(
            PortFinding(
                port=int(port_el.get("portid", "0")),
                protocol=port_el.get("protocol", ""),
                state=state_el.get("state", "") if state_el is not None else "",
                service=service_el.get("name", "") if service_el is not None else "",
                product=service_el.get("product", "") if service_el is not None else "",
            )
        )
    return tuple(findings)


def _parse_xml(xml_text: str) -> list[HostFinding]:
    try:
        root = ET.fromstring(xml_text)  # nosec B314 - trusted output from our own nmap
    except ET.ParseError as exc:
        raise ReconError(f"could not parse nmap XML output: {exc}") from exc

    hosts: list[HostFinding] = []
    for host_el in root.findall("host"):
        addr_el = host_el.find("address")
        status_el = host_el.find("status")
        host = addr_el.get("addr", "") if addr_el is not None else ""
        status = status_el.get("state", "") if status_el is not None else ""
        hosts.append(HostFinding(host=host, status=status, ports=_parse_ports(host_el)))
    return hosts


def scan(
    scope: Scope,
    audit: AuditLog,
    targets: list[str],
    ports: str | None = None,
    extra_args: list[str] | None = None,
    timeout: int = DEFAULT_SCAN_TIMEOUT_SECONDS,
) -> list[HostFinding]:
    """Run an nmap scan over ``targets``, gated by ``scope`` and logged to ``audit``.

    Raises :class:`ScopeViolation` (before any network activity) if any target is
    out of scope, and :class:`ReconError` if nmap is missing or misbehaves.
    """
    if not targets:
        raise ReconError("no targets given")

    in_scope, out_of_scope = scope.partition(targets)
    if out_of_scope:
        audit.append(
            "scope.block",
            {"scope": scope.name, "rejected": out_of_scope, "requested": targets},
        )
        raise ScopeViolation(
            f"{len(out_of_scope)} target(s) out of scope {scope.name!r}: "
            f"{', '.join(out_of_scope)} — aborting (no partial scans)"
        )

    nmap = _nmap_path()
    args = [nmap, "-oX", "-"]
    if ports:
        args += ["-p", ports]
    if extra_args:
        args += list(extra_args)
    args += in_scope

    audit.append(
        "scan.start",
        {
            "scope": scope.name,
            "authorization": scope.authorization,
            "targets": in_scope,
            "ports": ports,
            "extra_args": extra_args or [],
        },
    )

    try:
        completed = subprocess.run(  # nosec B603 - fixed binary, list args, no shell
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ReconError(f"failed to execute nmap: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        audit.append("scan.timeout", {"scope": scope.name, "timeout": timeout})
        raise ReconError(f"nmap timed out after {timeout}s") from exc

    if completed.returncode != 0:
        audit.append(
            "scan.error",
            {
                "scope": scope.name,
                "returncode": completed.returncode,
                "stderr": completed.stderr.strip()[:2000],
            },
        )
        raise ReconError(
            f"nmap exited with code {completed.returncode}: {completed.stderr.strip()}"
        )

    findings = _parse_xml(completed.stdout)
    audit.append(
        "scan.complete",
        {
            "scope": scope.name,
            "hosts": [
                {
                    "host": h.host,
                    "status": h.status,
                    "open_ports": [
                        {
                            "port": p.port,
                            "protocol": p.protocol,
                            "service": p.service,
                            "product": p.product,
                        }
                        for p in h.ports
                        if p.state == "open"
                    ],
                }
                for h in findings
            ],
        },
    )
    return findings
