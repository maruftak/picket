"""End-to-end CLI flows that don't require nmap or a running model."""

from __future__ import annotations

import json

import pytest

from picket.cli import main

SCOPE = """\
name: "lab"
authorization: "ref-1"
allow:
  cidrs: ["192.168.56.0/24"]
"""


@pytest.mark.integration
def test_init_writes_scope(tmp_path) -> None:
    out = tmp_path / "scope.yaml"
    rc = main(["init", "-o", str(out)])
    assert rc == 0
    assert "authorization" in out.read_text()


@pytest.mark.integration
def test_init_refuses_overwrite(tmp_path) -> None:
    out = tmp_path / "scope.yaml"
    out.write_text("x", encoding="utf-8")
    assert main(["init", "-o", str(out)]) == 1
    assert main(["init", "-o", str(out), "--force"]) == 0


@pytest.mark.integration
def test_scan_out_of_scope_returns_error_code(tmp_path) -> None:
    scope = tmp_path / "scope.yaml"
    scope.write_text(SCOPE, encoding="utf-8")
    rc = main(
        [
            "scan",
            "--scope",
            str(scope),
            "--log",
            str(tmp_path / "a.jsonl"),
            "--findings",
            str(tmp_path / "f.json"),
            "8.8.8.8",
        ]
    )
    assert rc == 2  # PicketError -> exit 2


@pytest.mark.integration
def test_report_and_verify_flow(tmp_path) -> None:
    scope = tmp_path / "scope.yaml"
    scope.write_text(SCOPE, encoding="utf-8")
    findings = tmp_path / "f.json"
    findings.write_text(
        json.dumps(
            [
                {
                    "host": "192.168.56.10",
                    "status": "up",
                    "ports": [
                        {
                            "port": 22,
                            "protocol": "tcp",
                            "state": "open",
                            "service": "ssh",
                            "product": "OpenSSH",
                        }
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )
    log = tmp_path / "a.jsonl"
    report = tmp_path / "r.md"

    # Point at an unused port so the model call fails and we fall back to table.
    rc = main(
        [
            "report",
            "--scope",
            str(scope),
            "--log",
            str(log),
            "--findings",
            str(findings),
            "-o",
            str(report),
            "--host",
            "127.0.0.1",
            "--port",
            "9",
        ]
    )
    assert rc == 0
    assert "`22/tcp`" in report.read_text()

    assert main(["verify", "--log", str(log)]) == 0
    assert main(["log", "--log", str(log), "-v"]) == 0
