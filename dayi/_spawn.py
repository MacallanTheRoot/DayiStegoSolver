"""Start spawn-context worker processes without a current-directory import entry.

Every spawn worker starts as ``python -c ...`` in the current directory, so
its interpreter would import start-up modules such as ``multiprocessing`` from
a planted directory there before Dayı's own ``sys.path`` is restored.
"""
from __future__ import annotations

import os
import sys
import threading
from typing import Protocol


class _Startable(Protocol):
    def start(self) -> None: ...


_SPAWN_ENVIRONMENT_LOCK = threading.Lock()


def start_spawn_process(process: _Startable) -> None:
    """Start a spawn-context process whose interpreter skips the current directory.

    On Python 3.11+ the child (and the resource tracker it may start) inherits
    ``PYTHONSAFEPATH=1`` only while it starts; the previous value is restored.
    Python 3.10 has no such mode, so its workers keep the default behaviour.

    multiprocessing offers no per-process environment, so the variable is set
    in the shared ``os.environ``: a program another thread starts during that
    window inherits it too, and each worker keeps it for its own children.
    """
    if sys.version_info < (3, 11) or getattr(sys.flags, "safe_path", False):
        process.start()
        return
    with _SPAWN_ENVIRONMENT_LOCK:
        previous = os.environ.get("PYTHONSAFEPATH")
        if previous:
            process.start()
            return
        os.environ["PYTHONSAFEPATH"] = "1"
        try:
            process.start()
        finally:
            if previous is None:
                os.environ.pop("PYTHONSAFEPATH", None)
            else:
                os.environ["PYTHONSAFEPATH"] = previous


__all__ = ["start_spawn_process"]
