"""Loopback-only defensive XSS scanner."""

from .core import CaseResult, write_reports, run_scan
from .scope import ScopeError, ensure_loopback_url

__all__ = [
    "CaseResult",
    "ScopeError",
    "ensure_loopback_url",
    "run_scan",
    "write_reports",
]
