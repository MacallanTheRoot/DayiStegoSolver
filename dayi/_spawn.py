"""Start spawn-context worker processes without a current-directory import entry.

Every spawn worker starts as ``python -c ...`` in the current directory, so
its interpreter would import start-up modules such as ``multiprocessing`` from
a planted directory there before Dayı's own ``sys.path`` is restored.
"""
from __future__ import annotations

import os
import sys
import threading
from typing import Protocol, Sequence


class _Startable(Protocol):
    def start(self) -> None: ...


_SPAWN_ENVIRONMENT_LOCK = threading.Lock()

# Runs first in the worker's ``-c`` program where PYTHONSAFEPATH cannot be used
# (Python 3.10, or ``-E``): ``sys`` is built in, so nothing is imported before
# the current-directory entry ``''`` is removed.
_PATH0_PRELUDE = (
    "import sys\n"
    "if sys.path and sys.path[0] == '':\n"
    "    del sys.path[0]\n"
)


def _without_current_directory(args: Sequence[str]) -> list[str]:
    """Prefix a multiprocessing ``-c`` program with ``_PATH0_PRELUDE``."""
    rewritten = list(args)
    try:
        index = rewritten.index("-c") + 1
    except ValueError:
        return rewritten
    if index < len(rewritten) and rewritten[index].startswith("from multiprocessing."):
        rewritten[index] = _PATH0_PRELUDE + rewritten[index]
    return rewritten


def _start_without_current_directory(process: _Startable) -> None:
    """Start ``process`` with the launcher prelude in place.

    Both the spawn worker and the resource tracker it may start are launched
    through ``multiprocessing.util.spawnv_passfds``; the original function is
    restored after ``start()``. Callers hold ``_SPAWN_ENVIRONMENT_LOCK``.
    """
    import multiprocessing.util as mp_util

    original = mp_util.spawnv_passfds

    def spawnv_passfds(path, args, passfds):  # type: ignore[no-untyped-def]
        return original(path, _without_current_directory(args), passfds)

    try:
        mp_util.spawnv_passfds = spawnv_passfds
        process.start()
    finally:
        mp_util.spawnv_passfds = original


def start_spawn_process(process: _Startable) -> None:
    """Start a spawn-context process whose interpreter skips the current directory.

    On Python 3.11+ the child (and the resource tracker it may start) inherits
    ``PYTHONSAFEPATH=1`` only while it starts; the previous value is restored.
    Python 3.10 has no such mode, and under ``-E`` (passed on to the child) the
    variable is ignored: there the ``-c`` program of both processes first
    removes the ``''`` entry, before it imports ``multiprocessing``.

    multiprocessing offers no per-process environment, so the variable is set
    in the shared ``os.environ``: a program another thread starts during that
    window inherits it too, and each worker keeps it for its own children.
    """
    if getattr(sys.flags, "safe_path", False):
        process.start()
        return
    with _SPAWN_ENVIRONMENT_LOCK:
        if sys.version_info < (3, 11) or sys.flags.ignore_environment:
            _start_without_current_directory(process)
            return
        previous = os.environ.get("PYTHONSAFEPATH")
        if previous:
            process.start()
            return
        try:
            os.environ["PYTHONSAFEPATH"] = "1"
            process.start()
        finally:
            if previous is None:
                os.environ.pop("PYTHONSAFEPATH", None)
            else:
                os.environ["PYTHONSAFEPATH"] = previous


__all__ = ["start_spawn_process"]
