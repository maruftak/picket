"""Tamper-evident, append-only audit log.

Every picket action is recorded as one JSON line. Each entry carries the SHA-256
hash of the previous entry, so the entries form a hash chain: altering, removing,
or reordering any line breaks every hash downstream of it. ``verify`` walks the
chain and reports the first break. This does not *prevent* tampering — it makes
tampering detectable, which is what an engagement record needs.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .errors import AuditError

GENESIS_HASH = "0" * 64


def _canonical(payload: dict[str, Any]) -> str:
    """Deterministic JSON: sorted keys, no insignificant whitespace."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash_entry(
    seq: int, ts: str, event: str, data: dict[str, Any], prev_hash: str
) -> str:
    body = _canonical({"seq": seq, "ts": ts, "event": event, "data": data})
    return hashlib.sha256((prev_hash + body).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    ts: str
    event: str
    data: dict[str, Any]
    prev_hash: str
    hash: str

    def to_json(self) -> str:
        return json.dumps(
            {
                "seq": self.seq,
                "ts": self.ts,
                "event": self.event,
                "data": self.data,
                "prev_hash": self.prev_hash,
                "hash": self.hash,
            },
            sort_keys=True,
            ensure_ascii=False,
        )


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    entries: int
    problems: tuple[str, ...]


class AuditLog:
    """Append-only hash-chained log backed by a JSONL file."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._seq, self._last_hash = self._resume()

    @property
    def path(self) -> Path:
        return self._path

    def _resume(self) -> tuple[int, str]:
        """Continue an existing chain, or start a fresh one."""
        if not self._path.exists():
            return 0, GENESIS_HASH
        last_line = ""
        with self._path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last_line = line
        if not last_line:
            return 0, GENESIS_HASH
        try:
            entry = json.loads(last_line)
            return int(entry["seq"]) + 1, str(entry["hash"])
        except (json.JSONDecodeError, KeyError, ValueError) as exc:
            raise AuditError(
                f"audit log {self._path} has an unreadable final entry: {exc}"
            ) from exc

    def append(self, event: str, data: dict[str, Any] | None = None) -> AuditEntry:
        """Record one event and return the created entry."""
        if not event:
            raise AuditError("audit event name must be non-empty")
        payload = dict(data or {})
        seq = self._seq
        ts = datetime.now(timezone.utc).isoformat()
        entry_hash = _hash_entry(seq, ts, event, payload, self._last_hash)
        entry = AuditEntry(
            seq=seq,
            ts=ts,
            event=event,
            data=payload,
            prev_hash=self._last_hash,
            hash=entry_hash,
        )
        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(entry.to_json() + "\n")
        self._seq = seq + 1
        self._last_hash = entry_hash
        return entry

    def head(self) -> str:
        """Current chain head hash (a digest of the whole log so far)."""
        return self._last_hash


def verify(path: str | Path) -> VerifyResult:
    """Recompute the chain from disk and report the first break, if any."""
    path = Path(path)
    if not path.exists():
        raise AuditError(f"audit log not found: {path}")

    problems: list[str] = []
    prev_hash = GENESIS_HASH
    expected_seq = 0
    count = 0

    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            count += 1
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                problems.append(f"line {line_no}: not valid JSON: {exc}")
                break

            if int(entry.get("seq", -1)) != expected_seq:
                problems.append(
                    f"line {line_no}: seq {entry.get('seq')} out of order "
                    f"(expected {expected_seq})"
                )
            if entry.get("prev_hash") != prev_hash:
                problems.append(f"line {line_no}: prev_hash does not match chain")
            recomputed = _hash_entry(
                int(entry.get("seq", -1)),
                str(entry.get("ts", "")),
                str(entry.get("event", "")),
                dict(entry.get("data", {})),
                str(entry.get("prev_hash", "")),
            )
            if recomputed != entry.get("hash"):
                problems.append(f"line {line_no}: hash mismatch (entry was altered)")
                break

            prev_hash = str(entry.get("hash"))
            expected_seq += 1

    return VerifyResult(ok=not problems, entries=count, problems=tuple(problems))
