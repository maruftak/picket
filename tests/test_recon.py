"""Recon must refuse out-of-scope targets before any network activity."""

from __future__ import annotations

import ipaddress
import json

import pytest

from picket.audit import AuditLog, verify
from picket.errors import PicketError, ScopeViolation
from picket.recon import nmap
from picket.recon.nmap import scan
from picket.scope import Scope


def _scope() -> Scope:
    return Scope(
        name="lab",
        authorization="ref-1",
        allow_cidrs=(ipaddress.ip_network("192.168.56.0/24"),),
    )


@pytest.mark.unit
def test_out_of_scope_target_aborts_before_running_nmap(tmp_path, monkeypatch) -> None:
    # If scope-gating works, nmap must never be located or executed.
    def _boom(*_a, **_k):  # pragma: no cover - must not be called
        raise AssertionError("nmap was invoked for an out-of-scope target")

    monkeypatch.setattr(nmap, "_nmap_path", _boom)
    audit = AuditLog(tmp_path / "a.jsonl")

    with pytest.raises(ScopeViolation):
        scan(_scope(), audit, targets=["8.8.8.8"])

    # The block itself is recorded, and the chain stays intact.
    assert verify(tmp_path / "a.jsonl").ok
    events = [
        json.loads(line)["event"]
        for line in (tmp_path / "a.jsonl").read_text().splitlines()
        if line.strip()
    ]
    assert "scope.block" in events


@pytest.mark.unit
def test_mixed_targets_abort_if_any_out_of_scope(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(
        nmap, "_nmap_path", lambda: (_ for _ in ()).throw(AssertionError("ran nmap"))
    )
    audit = AuditLog(tmp_path / "a.jsonl")
    with pytest.raises(ScopeViolation):
        scan(_scope(), audit, targets=["192.168.56.10", "8.8.8.8"])


@pytest.mark.unit
def test_empty_targets_rejected(tmp_path) -> None:
    audit = AuditLog(tmp_path / "a.jsonl")
    with pytest.raises(PicketError):
        scan(_scope(), audit, targets=[])


@pytest.mark.unit
def test_parse_xml_extracts_open_ports() -> None:
    xml = """<nmaprun><host><status state="up"/>
    <address addr="192.168.56.10"/>
    <ports><port protocol="tcp" portid="22">
    <state state="open"/><service name="ssh" product="OpenSSH"/></port></ports>
    </host></nmaprun>"""
    hosts = nmap._parse_xml(xml)
    assert len(hosts) == 1
    assert hosts[0].host == "192.168.56.10"
    assert hosts[0].ports[0].port == 22
    assert hosts[0].ports[0].service == "ssh"
