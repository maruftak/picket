"""picket — a scope-locked, audit-first pentest drop box with offline reporting.

Picket is deliberately *not* an autonomous attacker. It gives an authorized
operator three things that are easy to get wrong by hand:

* fail-closed **scope enforcement** (:mod:`picket.scope`),
* a tamper-evident **audit log** (:mod:`picket.audit`),
* **offline** report drafting with a local model (:mod:`picket.report`).

Recon is standard, deterministic tooling (:mod:`picket.recon`).
"""

from __future__ import annotations

__version__ = "0.1.0"

from .audit import AuditLog, verify
from .errors import (
    AuditError,
    PicketError,
    ReconError,
    ReportError,
    ScopeError,
    ScopeViolation,
)
from .scope import Scope, load_scope

__all__ = [
    "__version__",
    "AuditLog",
    "verify",
    "Scope",
    "load_scope",
    "PicketError",
    "ScopeError",
    "ScopeViolation",
    "AuditError",
    "ReconError",
    "ReportError",
]
