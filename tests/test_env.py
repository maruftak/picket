"""picket doctor checks are read-only and must never touch a target."""

from __future__ import annotations

import pytest

from picket import env


@pytest.mark.unit
def test_nmap_missing_is_required_failure(monkeypatch) -> None:
    monkeypatch.setattr(env.shutil, "which", lambda _b: None)
    check = env._check_nmap()
    assert check.required
    assert not check.ok


@pytest.mark.unit
def test_nuclei_missing_is_optional(monkeypatch) -> None:
    monkeypatch.setattr(env.shutil, "which", lambda _b: None)
    check = env._check_nuclei()
    assert not check.required
    assert not check.ok


@pytest.mark.unit
def test_ollama_unreachable_reported(monkeypatch) -> None:
    def _fail(*_a, **_k):
        raise OSError("connection refused")

    monkeypatch.setattr(env.urllib.request, "urlopen", _fail)
    check = env._check_ollama("127.0.0.1", 9, "qwen2.5:1.5b")
    assert not check.ok
    assert "unreachable" in check.detail


@pytest.mark.unit
def test_ollama_model_presence(monkeypatch) -> None:
    import json

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"models": [{"name": "qwen2.5:1.5b"}]}).encode()

    monkeypatch.setattr(env.urllib.request, "urlopen", lambda *a, **k: _Resp())
    present = env._check_ollama("127.0.0.1", 11434, "qwen2.5:1.5b")
    assert present.ok and "present" in present.detail

    missing = env._check_ollama("127.0.0.1", 11434, "llama3:70b")
    assert missing.ok and "not pulled" in missing.detail


@pytest.mark.unit
def test_run_checks_returns_three(monkeypatch) -> None:
    monkeypatch.setattr(env.shutil, "which", lambda _b: None)
    monkeypatch.setattr(
        env.urllib.request,
        "urlopen",
        lambda *a, **k: (_ for _ in ()).throw(OSError("x")),
    )
    checks = env.run_checks()
    assert {c.name for c in checks} == {"nmap", "nuclei", "ollama"}
