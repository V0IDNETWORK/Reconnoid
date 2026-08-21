"""Reconnoid's exception hierarchy.

These are raised by the library layer (`Scanner`) for programmer
errors - an invalid domain, a missing authorization flag. Individual
scan modules do NOT raise these: a module failing mid-scan (a dead
crt.sh endpoint, a DNS timeout) is recorded in `ScanResult.errors`
instead, by design, so one module's failure never aborts a scan.
See core/engine.py's `Engine._safe_run`.
"""


class ReconnoidError(Exception):
    """Base class for all errors raised directly by the Reconnoid library."""


class InvalidDomainError(ReconnoidError):
    """Raised when a supplied domain fails basic syntactic validation."""


class AuthorizationRequiredError(ReconnoidError):
    """Raised when a Scanner is created without explicit authorization.

    Reconnoid is for systems you own or are explicitly authorized to
    test. The CLI backs this with an interactive confirmation prompt;
    library callers must pass `authorized=True` to `Scanner(...)` to
    assert, in code, that they have permission to scan the target.
    """
