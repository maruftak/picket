"""The audit log must be append-only and detect any tampering."""

from __future__ import annotations

import pytest

from picket.audit import GENESIS_HASH, AuditLog, verify
from picket.errors import AuditError


@pytest.mark.unit
def test_append_and_verify_clean_chain(tmp_path) -> None:
    log = AuditLog(tmp_path / "a.jsonl")
    log.append("scan.start", {"target": "192.168.56.1"})
    log.append("scan.complete", {"hosts": 1})
    result = verify(tmp_path / "a.jsonl")
    assert result.ok
    assert result.entries == 2


@pytest.mark.unit
def test_first_entry_links_to_genesis(tmp_path) -> None:
    log = AuditLog(tmp_path / "a.jsonl")
    entry = log.append("x", {})
    assert entry.prev_hash == GENESIS_HASH
    assert entry.seq == 0


@pytest.mark.unit
def test_resume_continues_chain(tmp_path) -> None:
    path = tmp_path / "a.jsonl"
    first = AuditLog(path)
    e0 = first.append("one", {})
    # New handle on the same file must continue, not restart.
    second = AuditLog(path)
    e1 = second.append("two", {})
    assert e1.seq == 1
    assert e1.prev_hash == e0.hash
    assert verify(path).ok


@pytest.mark.unit
def test_tampering_with_data_is_detected(tmp_path) -> None:
    path = tmp_path / "a.jsonl"
    log = AuditLog(path)
    log.append("scan.start", {"target": "192.168.56.1"})
    log.append("scan.complete", {"hosts": 1})

    lines = path.read_text(encoding="utf-8").splitlines()
    lines[0] = lines[0].replace("192.168.56.1", "10.0.0.1")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = verify(path)
    assert not result.ok
    assert any("hash mismatch" in p for p in result.problems)


@pytest.mark.unit
def test_deleting_a_line_is_detected(tmp_path) -> None:
    path = tmp_path / "a.jsonl"
    log = AuditLog(path)
    log.append("a", {})
    log.append("b", {})
    log.append("c", {})

    lines = path.read_text(encoding="utf-8").splitlines()
    del lines[1]  # remove the middle entry
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert not verify(path).ok


@pytest.mark.unit
def test_verify_missing_log_raises(tmp_path) -> None:
    with pytest.raises(AuditError):
        verify(tmp_path / "nope.jsonl")


@pytest.mark.unit
def test_empty_event_rejected(tmp_path) -> None:
    log = AuditLog(tmp_path / "a.jsonl")
    with pytest.raises(AuditError):
        log.append("", {})
