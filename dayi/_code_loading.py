"""Remove the current directory from ``sys.path`` under ``python -m dayi``.

``python -m dayi`` puts the current directory first on ``sys.path``, so a
planted module (for example a ``PIL/`` directory in an extracted challenge)
would be imported instead of the installed one. ``dayi/__main__.py`` calls
this before anything else is imported.

Keep this module free of imports other than ``os`` and ``sys``: both are loaded
before any ``sys.path`` lookup, while every other module imported here could
itself be resolved from the current directory. The interpreter's own start-up
before Dayı code runs is outside the application's reach.
"""
import os
import sys


def drop_current_directory_entry(
    path: list[str],
    package_parent: str,
    *,
    cwd: str | None = None,
    safe_path: bool | None = None,
) -> None:
    """Remove a leading current-directory entry from ``path`` in place.

    The entry stays when the running ``dayi`` package itself was imported from
    the current directory (a source checkout), because that directory is then
    already the trusted code location.
    """
    if safe_path is None:
        safe_path = bool(getattr(sys.flags, "safe_path", False))
    if safe_path or not path:
        return
    if cwd is None:
        try:
            cwd = os.getcwd()
        except OSError:
            return
    current = os.path.realpath(cwd)
    entry = path[0]
    if entry and os.path.realpath(entry) != current:
        return
    if os.path.realpath(package_parent) == current:
        return
    del path[0]
