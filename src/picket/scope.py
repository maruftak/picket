"""Scope definition and fail-closed enforcement.

A scope is the explicit set of targets an engagement is authorized to touch.
Enforcement is *fail-closed*: anything not explicitly allowed is denied, and
an explicit deny always wins over an allow. Picket calls ``require_in_scope``
before any action that reaches a target; a miss aborts rather than proceeds.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .errors import ScopeError, ScopeViolation

IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def _parse_networks(raw: list[str], where: str) -> tuple[IpNetwork, ...]:
    networks: list[IpNetwork] = []
    for item in raw:
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise ScopeError(f"{where}: invalid CIDR {item!r}: {exc}") from exc
    return tuple(networks)


def _normalize_hosts(raw: list[str]) -> tuple[str, ...]:
    return tuple(h.strip().lower() for h in raw if h.strip())


def _host_matches(target: str, patterns: tuple[str, ...]) -> bool:
    """Exact match, or a single leading ``*.`` wildcard on a domain suffix."""
    target = target.strip().lower()
    for pattern in patterns:
        if pattern == target:
            return True
        if pattern.startswith("*.") and target.endswith(pattern[1:]):
            # "*.lab.local" matches "a.lab.local" but not "lab.local".
            return True
    return False


def _as_ip(target: str) -> IpAddress | None:
    try:
        return ipaddress.ip_address(target)
    except ValueError:
        return None


@dataclass(frozen=True)
class Scope:
    """An immutable, authorized target set.

    ``name`` and ``authorization`` are free-text provenance fields written into
    every report and audit entry so no artifact is separable from the mandate
    that justified it.
    """

    name: str
    authorization: str
    allow_cidrs: tuple[IpNetwork, ...] = field(default_factory=tuple)
    allow_hosts: tuple[str, ...] = field(default_factory=tuple)
    deny_cidrs: tuple[IpNetwork, ...] = field(default_factory=tuple)
    deny_hosts: tuple[str, ...] = field(default_factory=tuple)

    def is_in_scope(self, target: str) -> bool:
        """Return True only if ``target`` is explicitly allowed and not denied."""
        target = target.strip()
        if not target:
            return False

        ip = _as_ip(target)
        if ip is not None:
            if any(ip in net for net in self.deny_cidrs):
                return False
            if _host_matches(target, self.deny_hosts):
                return False
            return any(ip in net for net in self.allow_cidrs) or _host_matches(
                target, self.allow_hosts
            )

        # Hostname path: hostnames are only ever matched against host patterns.
        if _host_matches(target, self.deny_hosts):
            return False
        return _host_matches(target, self.allow_hosts)

    def require_in_scope(self, target: str) -> None:
        """Raise :class:`ScopeViolation` unless ``target`` is in scope."""
        if not self.is_in_scope(target):
            raise ScopeViolation(
                f"target {target!r} is NOT in scope {self.name!r}; refusing to proceed"
            )

    def partition(self, targets: list[str]) -> tuple[list[str], list[str]]:
        """Split ``targets`` into (in_scope, out_of_scope), order preserved."""
        in_scope = [t for t in targets if self.is_in_scope(t)]
        out = [t for t in targets if not self.is_in_scope(t)]
        return in_scope, out


def load_scope(path: str | Path) -> Scope:
    """Load and validate a scope YAML file. Fail-closed on any defect."""
    path = Path(path)
    if not path.is_file():
        raise ScopeError(f"scope file not found: {path}")

    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ScopeError(f"scope file is not valid YAML: {exc}") from exc

    if not isinstance(raw, dict):
        raise ScopeError("scope file must be a YAML mapping")

    name = str(raw.get("name", "")).strip()
    authorization = str(raw.get("authorization", "")).strip()
    if not name:
        raise ScopeError("scope is missing required field 'name'")
    if not authorization:
        raise ScopeError(
            "scope is missing required field 'authorization' "
            "(reference your written permission to test)"
        )

    allow = raw.get("allow") or {}
    deny = raw.get("deny") or {}
    if not isinstance(allow, dict) or not isinstance(deny, dict):
        raise ScopeError("'allow' and 'deny' must be mappings")

    scope = Scope(
        name=name,
        authorization=authorization,
        allow_cidrs=_parse_networks(list(allow.get("cidrs") or []), "allow.cidrs"),
        allow_hosts=_normalize_hosts(list(allow.get("hosts") or [])),
        deny_cidrs=_parse_networks(list(deny.get("cidrs") or []), "deny.cidrs"),
        deny_hosts=_normalize_hosts(list(deny.get("hosts") or [])),
    )

    if not scope.allow_cidrs and not scope.allow_hosts:
        raise ScopeError(
            "scope allows nothing: add at least one entry under 'allow' "
            "(fail-closed means an empty allow-list permits no targets)"
        )
    return scope
