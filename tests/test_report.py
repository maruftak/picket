"""The report always contains ground truth; the model only adds prose, locally."""

from __future__ import annotations

import ipaddress

import pytest

from picket.errors import ReportError
from picket.recon.nmap import HostFinding, PortFinding
from picket.recon.nuclei import VulnFinding
from picket.report.llm import OllamaReporter, build_deterministic_report
from picket.scope import Scope


def _scope() -> Scope:
    return Scope(
        name="lab",
        authorization="ref ACME-PT-2026-014",
        allow_cidrs=(ipaddress.ip_network("192.168.56.0/24"),),
    )


def _findings() -> list[HostFinding]:
    return [
        HostFinding(
            host="192.168.56.10",
            status="up",
            ports=(
                PortFinding(22, "tcp", "open", "ssh", "OpenSSH"),
                PortFinding(80, "tcp", "closed", "http", ""),
            ),
        )
    ]


@pytest.mark.unit
def test_deterministic_report_contains_authorization_and_findings() -> None:
    report = build_deterministic_report(_scope(), _findings(), "abc123")
    assert "ref ACME-PT-2026-014" in report
    assert "abc123" in report
    assert "`22/tcp`" in report
    # A closed port is not reported as a finding.
    assert "`80/tcp`" not in report


@pytest.mark.unit
def test_report_with_no_hosts() -> None:
    report = build_deterministic_report(_scope(), [], "head")
    assert "No hosts responded" in report


@pytest.mark.unit
def test_prose_is_appended_when_present() -> None:
    report = build_deterministic_report(
        _scope(), _findings(), "head", prose="Looks fine."
    )
    assert "Narrative summary" in report
    assert "Looks fine." in report


@pytest.mark.unit
def test_vuln_section_sorted_by_severity() -> None:
    vulns = [
        VulnFinding("t-low", "Low thing", "low", "192.168.56.10", "http://x/a"),
        VulnFinding("t-crit", "Crit thing", "critical", "192.168.56.10", "http://x/b"),
        VulnFinding("t-med", "Med thing", "medium", "192.168.56.10", "http://x/c"),
    ]
    report = build_deterministic_report(_scope(), _findings(), "head", vulns=vulns)
    assert "Vulnerability findings" in report
    # Critical must appear before medium, medium before low.
    assert (
        report.index("Crit thing") < report.index("Med thing") < report.index("Low thing")
    )
    assert "[CRITICAL]" in report


@pytest.mark.unit
def test_empty_vuln_list_renders_none() -> None:
    report = build_deterministic_report(_scope(), _findings(), "head", vulns=[])
    assert "No vulnerability findings" in report


@pytest.mark.unit
def test_no_vuln_arg_omits_section() -> None:
    report = build_deterministic_report(_scope(), _findings(), "head")
    assert "Vulnerability findings" not in report


@pytest.mark.unit
def test_non_loopback_host_refused() -> None:
    with pytest.raises(ReportError, match="non-local"):
        OllamaReporter(host="10.0.0.9")


@pytest.mark.unit
def test_loopback_hosts_accepted() -> None:
    OllamaReporter(host="127.0.0.1")
    OllamaReporter(host="localhost")


@pytest.mark.unit
def test_draft_falls_back_to_table_when_model_down() -> None:
    # Port 9 (discard) / unused high port: connection fails fast, triggers fallback.
    reporter = OllamaReporter(host="127.0.0.1", port=9, timeout=1)
    report = reporter.draft(_scope(), _findings(), "head")
    assert "`22/tcp`" in report  # ground truth survived the model being unreachable
