"""Picket error types.

All picket failures are explicit. Nothing is swallowed silently — a failure
either aborts the operation or is surfaced to the caller.
"""

from __future__ import annotations


class PicketError(Exception):
    """Base class for every picket error."""


class ScopeError(PicketError):
    """The scope definition itself is invalid or could not be loaded."""


class ScopeViolation(PicketError):
    """An action was attempted against a target outside the authorized scope.

    This is fail-closed: picket aborts rather than touch an out-of-scope host.
    """


class AuditError(PicketError):
    """The audit log is missing, unreadable, or its hash chain is broken."""


class ReconError(PicketError):
    """A recon tool failed, is not installed, or returned unparseable output."""


class ReportError(PicketError):
    """Report generation failed (model unreachable, non-local host, etc.)."""
