"""Typed errors raised by the permission guard.

Callers (especially the CLI) distinguish bad operator input -- an invalid
policy or request file -- from programming errors.  Everything that is the
operator's fault derives from :class:`GuardError` so the CLI can report it
cleanly with exit code 2 instead of dumping a traceback.
"""

from __future__ import annotations


class GuardError(Exception):
    """Base class for expected, operator-facing failures."""


class PolicyError(GuardError):
    """The policy document is malformed or internally inconsistent."""


class RequestError(GuardError):
    """A tool-call request document is malformed."""


class AuditError(GuardError):
    """The audit log cannot be read or appended to safely."""
