"""Start spawn-context worker processes without a current-directory import entry.

Every spawn worker starts as ``python -c ...`` in the current directory, so
its interpreter would import start-up modules such as ``multiprocessing`` from
a planted directory there before Dayı's own ``sys.path`` is restored.

On POSIX the worker also starts without Dayı's integration credentials in its
environment (see ``_start_without_credentials``).
"""
from __future__ import annotations

import contextlib
import os
import sys
import threading
from typing import Iterator, Protocol, Sequence


class _Startable(Protocol):
    def start(self) -> None: ...


_SPAWN_ENVIRONMENT_LOCK = threading.Lock()

# Integration credentials read by Dayı's own CTFd and Discord clients. Workers,
# external tools and the programs they start never need them.
INTEGRATION_CREDENTIAL_VARIABLES: tuple[str, ...] = (
    "DAYI_CTFD_TOKEN",
    "DAYI_DISCORD_WEBHOOK_URL",
)

# Runs as an isolated interpreter (-I -S: no current directory, no site) in
# place of the spawn command. It removes the variables named in argv[1] and
# replaces itself with the real command: same process, same inherited
# descriptors, and an initial environment without the credentials.
_CREDENTIAL_FREE_EXEC = (
    "import os,sys\n"
    "e=dict(os.environb)\n"
    "for n in sys.argv[1].split(','):e.pop(n.encode(),None)\n"
    "os.execve(sys.argv[2],sys.argv[3:],e)\n"
)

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


@contextlib.contextmanager
def _start_without_credentials() -> Iterator[None]:
    """Route spawn launches through ``_CREDENTIAL_FREE_EXEC`` while active.

    multiprocessing has no per-process environment, and removing the
    variables from ``os.environ`` inside the worker leaves them in its initial
    environment block (``/proc/<pid>/environ``). Wrapping the command keeps
    Dayı's own environment unchanged. Callers hold ``_SPAWN_ENVIRONMENT_LOCK``;
    this wrapper is installed before ``_start_without_current_directory`` so
    that the Python 3.10 prelude is applied to the worker's own program.
    """
    if os.name != "posix":
        yield
        return
    import multiprocessing.util as mp_util

    original = mp_util.spawnv_passfds
    names = ",".join(INTEGRATION_CREDENTIAL_VARIABLES)

    def spawnv_passfds(path, args, passfds):  # type: ignore[no-untyped-def]
        return original(
            path,
            [path, "-I", "-S", "-c", _CREDENTIAL_FREE_EXEC, names, path, *args],
            passfds,
        )

    try:
        mp_util.spawnv_passfds = spawnv_passfds
        yield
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

    On POSIX the worker and the resource tracker start without the variables
    in ``INTEGRATION_CREDENTIAL_VARIABLES``; ``os.environ`` keeps them.
    """
    with _SPAWN_ENVIRONMENT_LOCK, _start_without_credentials():
        if getattr(sys.flags, "safe_path", False):
            process.start()
            return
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


__all__ = ["INTEGRATION_CREDENTIAL_VARIABLES", "start_spawn_process"]
