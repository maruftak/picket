"""Environment checks for ``picket doctor``.

Reports whether the tools picket relies on are present and reachable, without
touching any target. Read-only: it never scans, it only inspects the box.
"""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404 - fixed binaries, list args, no shell
import urllib.error
import urllib.request
from dataclasses import dataclass

from .report.llm import DEFAULT_HOST, DEFAULT_MODEL, DEFAULT_PORT

_VERSION_TIMEOUT_SECONDS = 10
_OLLAMA_TIMEOUT_SECONDS = 5


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    detail: str
    required: bool


def _tool_version(binary: str, version_flag: str = "--version") -> str | None:
    path = shutil.which(binary)
    if path is None:
        return None
    try:
        completed = subprocess.run(  # nosec B603 - fixed binary, list args, no shell
            [path, version_flag],
            capture_output=True,
            text=True,
            timeout=_VERSION_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return path
    output = (completed.stdout or completed.stderr).strip().splitlines()
    return output[0] if output else path


def _check_nmap() -> Check:
    version = _tool_version("nmap", "--version")
    return Check(
        name="nmap",
        ok=version is not None,
        detail=version or "not found — needed for 'picket scan'",
        required=True,
    )


def _check_nuclei() -> Check:
    version = _tool_version("nuclei", "-version")
    return Check(
        name="nuclei",
        ok=version is not None,
        detail=version or "not found — needed for 'picket vulnscan'",
        required=False,
    )


def _check_ollama(host: str, port: int, model: str) -> Check:
    url = f"http://{host}:{port}/api/tags"
    try:
        with urllib.request.urlopen(
            url, timeout=_OLLAMA_TIMEOUT_SECONDS
        ) as resp:  # nosec B310
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
        return Check(
            name="ollama",
            ok=False,
            detail=f"unreachable at {url} ({exc}) — needed for 'picket report'",
            required=False,
        )
    models = {m.get("name", "") for m in payload.get("models", [])}
    has_model = model in models
    return Check(
        name="ollama",
        ok=True,
        detail=(
            f"up; model {model!r} present"
            if has_model
            else f"up, but model {model!r} not pulled (run: ollama pull {model})"
        ),
        required=False,
    )


def run_checks(
    host: str = DEFAULT_HOST, port: int = DEFAULT_PORT, model: str = DEFAULT_MODEL
) -> list[Check]:
    return [_check_nmap(), _check_nuclei(), _check_ollama(host, port, model)]
