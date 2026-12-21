"""Shared domain errors."""

from __future__ import annotations


class NotFound(KeyError):
    """Lookup miss for a caller-supplied identifier; maps to HTTP 404.

    Subclasses KeyError so existing callers that catch KeyError keep working,
    while generic KeyError/LookupError escaping to the HTTP layer is treated
    as an internal error instead of a 404.
    """


class DexNotBuilt(RuntimeError):
    """A DEX-backed operation was requested before the index exists."""
