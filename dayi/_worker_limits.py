"""Resource limits that isolated Python workers require before handling input.

Shared by the parser worker (``dayi.tools._base``) and the flag-regex worker
(``dayi.scanner``). On POSIX every limit is established or the worker stops
before it reads untrusted input (TM-C13). Elsewhere the ``resource`` module
does not exist and no worker limits are applied; deadlines and process
cleanup by the parent still apply.
"""
from __future__ import annotations

import os
from typing import Sequence


class WorkerLimitError(RuntimeError):
    """A required worker resource limit could not be established."""


def effective_limit(soft: int, hard: int, current: tuple[int, int]) -> tuple[int, int]:
    """Return requested limits without raising the inherited ones."""
    import resource

    def lower(requested: int, existing: int) -> int:
        if existing == resource.RLIM_INFINITY:
            return requested
        return min(requested, existing)

    new_hard = lower(hard, current[1])
    return min(lower(soft, current[0]), new_hard), new_hard


def apply_worker_limits(limits: Sequence[tuple[str, int, int]]) -> None:
    """Establish each ``(RLIMIT name, soft, hard)`` or raise ``WorkerLimitError``.

    A lower inherited limit is kept. Each limit is read back afterwards and
    must be finite and no higher than requested. Does nothing outside POSIX.
    """
    if os.name != "posix":
        return
    try:
        import resource
    except ImportError:
        raise WorkerLimitError("resource limits are unavailable") from None
    for name, soft, hard in limits:
        try:
            kind = getattr(resource, name)
            wanted = effective_limit(soft, hard, resource.getrlimit(kind))
            resource.setrlimit(kind, wanted)
            applied = resource.getrlimit(kind)
        except (AttributeError, OSError, ValueError) as exc:
            raise WorkerLimitError(f"could not apply {name}: {exc}") from None
        if not all(
            value != resource.RLIM_INFINITY and value <= limit
            for value, limit in zip(applied, wanted)
        ):
            raise WorkerLimitError(f"could not apply {name}: limit not in effect")
