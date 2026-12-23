"""Scope enforcement is the core guardrail, so it is tested hardest."""

from __future__ import annotations

import pytest

from picket.errors import ScopeError, ScopeViolation
from picket.scope import Scope, load_scope

SCOPE_YAML = """\
name: "lab-2026"
authorization: "ref ACME-PT-2026-014"
allow:
  cidrs:
    - 192.168.56.0/24
  hosts:
    - 10.0.0.5
    - "*.staging.lab.local"
deny:
  hosts:
    - 192.168.56.1
"""


@pytest.fixture()
def scope(tmp_path) -> Scope:
    path = tmp_path / "scope.yaml"
    path.write_text(SCOPE_YAML, encoding="utf-8")
    return load_scope(path)


@pytest.mark.unit
def test_ip_in_allowed_cidr_is_in_scope(scope: Scope) -> None:
    assert scope.is_in_scope("192.168.56.42")


@pytest.mark.unit
def test_denied_host_wins_over_allow_cidr(scope: Scope) -> None:
    # 192.168.56.1 is inside the allowed /24 but explicitly denied.
    assert not scope.is_in_scope("192.168.56.1")


@pytest.mark.unit
def test_ip_outside_cidr_is_out_of_scope(scope: Scope) -> None:
    assert not scope.is_in_scope("10.9.9.9")


@pytest.mark.unit
def test_exact_allowed_host(scope: Scope) -> None:
    assert scope.is_in_scope("10.0.0.5")


@pytest.mark.unit
def test_wildcard_matches_subdomain_not_apex(scope: Scope) -> None:
    assert scope.is_in_scope("app.staging.lab.local")
    assert not scope.is_in_scope("staging.lab.local")


@pytest.mark.unit
def test_unknown_host_is_out_of_scope(scope: Scope) -> None:
    assert not scope.is_in_scope("evil.example.com")


@pytest.mark.unit
def test_empty_target_is_out_of_scope(scope: Scope) -> None:
    assert not scope.is_in_scope("   ")


@pytest.mark.unit
def test_require_in_scope_raises_for_miss(scope: Scope) -> None:
    with pytest.raises(ScopeViolation):
        scope.require_in_scope("1.2.3.4")


@pytest.mark.unit
def test_require_in_scope_passes_for_hit(scope: Scope) -> None:
    scope.require_in_scope("192.168.56.10")  # no raise


@pytest.mark.unit
def test_partition(scope: Scope) -> None:
    in_scope, out = scope.partition(["192.168.56.5", "8.8.8.8", "10.0.0.5"])
    assert in_scope == ["192.168.56.5", "10.0.0.5"]
    assert out == ["8.8.8.8"]


@pytest.mark.unit
def test_missing_authorization_rejected(tmp_path) -> None:
    path = tmp_path / "s.yaml"
    path.write_text('name: "x"\nallow:\n  hosts: ["a"]\n', encoding="utf-8")
    with pytest.raises(ScopeError, match="authorization"):
        load_scope(path)


@pytest.mark.unit
def test_empty_allow_list_rejected(tmp_path) -> None:
    path = tmp_path / "s.yaml"
    path.write_text('name: "x"\nauthorization: "y"\nallow: {}\n', encoding="utf-8")
    with pytest.raises(ScopeError, match="allows nothing"):
        load_scope(path)


@pytest.mark.unit
def test_bad_cidr_rejected(tmp_path) -> None:
    path = tmp_path / "s.yaml"
    path.write_text(
        'name: "x"\nauthorization: "y"\nallow:\n  cidrs: ["999.0.0.0/8"]\n',
        encoding="utf-8",
    )
    with pytest.raises(ScopeError, match="invalid CIDR"):
        load_scope(path)


@pytest.mark.unit
def test_missing_file_rejected(tmp_path) -> None:
    with pytest.raises(ScopeError, match="not found"):
        load_scope(tmp_path / "nope.yaml")
