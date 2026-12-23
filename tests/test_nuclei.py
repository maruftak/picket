"""The vuln scanner must enforce scope on the target's host, fail-closed."""

from __future__ import annotations

import ipaddress
import json

import pytest

from picket.audit import AuditLog, verify
from picket.errors import ReconError, ScopeViolation
from picket.recon import nuclei
from picket.recon.nuclei import scan, target_host
from picket.scope import Scope


def _scope() -> Scope:
    return Scope(
        name="lab",
        authorization="ref-1",
        allow_cidrs=(ipaddress.ip_network("192.168.56.0/24"),),
        allow_hosts=("app.lab.local",),
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    "target,expected",
    [
        ("http://192.168.56.10/login", "192.168.56.10"),
        ("192.168.56.10:8080", "192.168.56.10"),
        ("192.168.56.10", "192.168.56.10"),
        ("https://app.lab.local/x?y=1", "app.lab.local"),
        ("app.lab.local", "app.lab.local"),
    ],
)
def test_target_host_extraction(target: str, expected: str) -> None:
    assert target_host(target) == expected


@pytest.mark.unit
def test_out_of_scope_url_aborts_before_running_nuclei(tmp_path, monkeypatch) -> None:
    def _boom() -> str:  # pragma: no cover - must not be called
        raise AssertionError("nuclei was invoked for an out-of-scope target")

    monkeypatch.setattr(nuclei, "_nuclei_path", _boom)
    audit = AuditLog(tmp_path / "a.jsonl")

    with pytest.raises(ScopeViolation):
        scan(_scope(), audit, targets=["http://evil.example.com/"])

    assert verify(tmp_path / "a.jsonl").ok
    events = [
        json.loads(line)["event"]
        for line in (tmp_path / "a.jsonl").read_text().splitlines()
        if line.strip()
    ]
    assert "scope.block" in events


@pytest.mark.unit
def test_in_scope_host_of_url_passes_gate(tmp_path, monkeypatch) -> None:
    # Gate must accept a URL whose *host* is in scope; stub the actual run.
    monkeypatch.setattr(nuclei, "_nuclei_path", lambda: "/usr/bin/true")

    class _Done:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(nuclei.subprocess, "run", lambda *a, **k: _Done())
    audit = AuditLog(tmp_path / "a.jsonl")
    findings = scan(_scope(), audit, targets=["http://192.168.56.10/"])
    assert findings == []


@pytest.mark.unit
def test_empty_targets_rejected(tmp_path) -> None:
    audit = AuditLog(tmp_path / "a.jsonl")
    with pytest.raises(ReconError):
        scan(_scope(), audit, targets=[])


@pytest.mark.unit
def test_parse_jsonl_extracts_findings() -> None:
    output = "\n".join(
        [
            json.dumps(
                {
                    "template-id": "CVE-2021-41773",
                    "info": {"name": "Apache Path Traversal", "severity": "high"},
                    "host": "192.168.56.10",
                    "matched-at": "http://192.168.56.10/cgi-bin",
                }
            ),
            "not-json-diagnostic-line",
            "",
        ]
    )
    findings = nuclei._parse_jsonl(output)
    assert len(findings) == 1
    assert findings[0].template_id == "CVE-2021-41773"
    assert findings[0].severity == "high"
