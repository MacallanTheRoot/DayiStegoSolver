"""
dayi/safe_output.py — Safe publication of application-generated output files.

Reports, write-ups and log files are written to user-chosen or default paths,
often inside directories that came from an untrusted challenge archive. Those
directories may contain planted symbolic links, FIFOs or hard links (TM-C02).

Policy (owner decision D-083):
  * Symbolic links are never followed: neither the final path component nor
    any parent component written in the path may be a symlink. Existing and
    dangling links are rejected, never replaced.
  * Only regular files are replaced or appended to; directories, FIFOs,
    sockets and devices are rejected.
  * Replacement is atomic: content goes to a new temporary file in the same
    directory, which is then renamed over the destination. Other hard links
    to the previous file keep their content.
  * Appending (log files) refuses files with more than one hard link, because
    an append would modify every other path to the same file.
  * When the platform lacks the descriptor-relative, no-follow primitives the
    guarantees depend on, output fails closed.

Trust boundary: the anchor is the current working directory for relative
paths and ``/`` for absolute paths; directories above the anchor are trusted
as the system resolves them. Every component below the anchor is opened one
at a time with ``O_NOFOLLOW`` relative to the previous directory descriptor,
so a later rename of a directory cannot redirect the write. A concurrent
process running as the same user can still rename entries inside the opened
directory; in that case the result is never written *through* a link, but a
link that appears after the final check is replaced by the new file.
This is not a filesystem sandbox.
"""

from __future__ import annotations

import errno
import io
import os
import secrets
import stat
from pathlib import Path
from typing import BinaryIO, Callable

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
# O_PATH lets a directory be traversed without read permission (Linux).
_O_DIR_OPEN = getattr(os, "O_PATH", os.O_RDONLY) | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
_TEMP_PREFIX = ".dayi-"


class UnsafeOutputPathError(OSError):
    """An output path was refused because it cannot be written safely.

    ``reason`` is one of: ``symlink``, ``symlink-parent``, ``not-regular``,
    ``not-directory``, ``hard-link``, ``invalid-name``, ``unsupported-platform``,
    ``source-alias``.
    """

    def __init__(self, reason: str, message: str, path: os.PathLike[str] | str) -> None:
        super().__init__(errno.EPERM, message, os.fspath(path))
        self.reason = reason


def _require_platform(path: os.PathLike[str] | str) -> None:
    # os.replace shares os.rename's renameat() support but is not listed itself.
    needed = (os.open, os.mkdir, os.stat, os.rename, os.unlink, os.access)
    if (
        not _O_NOFOLLOW
        or not _O_DIRECTORY
        or not all(func in os.supports_dir_fd for func in needed)
        or not all(func in os.supports_follow_symlinks for func in (os.stat, os.access))
    ):
        raise UnsafeOutputPathError(
            "unsupported-platform",
            "platform lacks no-follow, descriptor-relative file operations",
            path,
        )


def _split(path: os.PathLike[str] | str) -> tuple[str, list[str], str]:
    pure = Path(path)
    parts = list(pure.parts)
    anchor = "."
    if pure.is_absolute():
        anchor = parts.pop(0)
    if not parts or parts[-1] in (".", ".."):
        raise UnsafeOutputPathError("invalid-name", "output path has no file name", path)
    return anchor, parts[:-1], parts[-1]


def _open_dir_component(parent_fd: int, name: str, path: os.PathLike[str] | str, create: bool) -> int:
    for attempt in range(2):
        try:
            fd = os.open(name, _O_DIR_OPEN, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ENOENT and create and attempt == 0:
                try:
                    os.mkdir(name, 0o777, dir_fd=parent_fd)
                except FileExistsError:
                    pass
                continue
            if exc.errno in (errno.ENOTDIR, errno.ELOOP):
                try:
                    info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                except OSError:
                    raise exc from None
                if stat.S_ISLNK(info.st_mode):
                    raise UnsafeOutputPathError(
                        "symlink-parent",
                        f"output directory component is a symbolic link: {name}",
                        path,
                    ) from None
                raise UnsafeOutputPathError(
                    "not-directory",
                    f"output directory component is not a directory: {name}",
                    path,
                ) from None
            raise
        if not stat.S_ISDIR(os.fstat(fd).st_mode):  # defensive: O_DIRECTORY guarantees it
            os.close(fd)
            raise UnsafeOutputPathError("not-directory", "not a directory", path)
        return fd
    raise FileNotFoundError(errno.ENOENT, "output directory disappeared", os.fspath(path))


def _open_parent(path: os.PathLike[str] | str, *, create: bool) -> tuple[int, str]:
    """Return a descriptor for the output's parent directory and the final name."""
    _require_platform(path)
    anchor, parents, name = _split(path)
    fd = os.open(anchor, _O_DIR_OPEN & ~_O_NOFOLLOW)
    try:
        for component in parents:
            next_fd = _open_dir_component(fd, component, path, create)
            os.close(fd)
            fd = next_fd
    except BaseException:
        os.close(fd)
        raise
    return fd, name


def _final_lstat(parent_fd: int, name: str) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _check_destination(info: os.stat_result | None, path: os.PathLike[str] | str) -> None:
    if info is None:
        return
    if stat.S_ISLNK(info.st_mode):
        raise UnsafeOutputPathError(
            "symlink", "output path is a symbolic link; refusing to follow or replace it", path
        )
    if not stat.S_ISREG(info.st_mode):
        raise UnsafeOutputPathError("not-regular", "output path is not a regular file", path)


def _check_protected_source(
    path: os.PathLike[str] | str,
    info: os.stat_result | None,
    source: Path | None,
) -> None:
    if source is None:
        return
    same_path = os.path.abspath(path) == os.path.abspath(source)
    if not same_path and info is not None:
        try:
            same_path = os.path.samestat(info, source.stat())
        except FileNotFoundError:
            pass
    if same_path:
        raise UnsafeOutputPathError("source-alias", "output path names the protected input file", path)


def _publish_checks(parent_fd: int, name: str) -> os.stat_result | None:
    """Re-validate the destination immediately before the atomic rename."""
    return _final_lstat(parent_fd, name)


def _remove_own_temporary(parent_fd: int, temp_name: str, own: os.stat_result) -> None:
    try:
        current = os.stat(temp_name, dir_fd=parent_fd, follow_symlinks=False)
        if (current.st_dev, current.st_ino) == (own.st_dev, own.st_ino):
            os.unlink(temp_name, dir_fd=parent_fd)
    except OSError:
        pass


def _name_requested_path(exc: OSError, path: os.PathLike[str] | str) -> None:
    """Report the path the caller asked for, not a temporary name or component."""
    if not isinstance(exc, UnsafeOutputPathError):
        exc.filename = os.fspath(path)


def write_output_bytes(
    path: os.PathLike[str] | str,
    writer: Callable[[BinaryIO], object],
    *,
    create_parents: bool = False,
    protected_source: Path | None = None,
) -> None:
    """Atomically create or replace the regular file at ``path``.

    ``writer`` receives a binary file object for the new content. On any
    failure (including KeyboardInterrupt) the previous destination is left
    untouched and only this call's own temporary file is removed.
    If given, ``protected_source`` is checked against the destination before
    writing and again before publishing.
    """
    try:
        _write_output_bytes(path, writer, create_parents, protected_source)
    except OSError as exc:
        _name_requested_path(exc, path)
        raise


def _write_output_bytes(
    path: os.PathLike[str] | str,
    writer: Callable[[BinaryIO], object],
    create_parents: bool,
    protected_source: Path | None,
) -> None:
    parent_fd, name = _open_parent(path, create=create_parents)
    try:
        existing = _final_lstat(parent_fd, name)
        _check_destination(existing, path)
        _check_protected_source(path, existing, protected_source)
        if existing is not None and not os.access(
            name, os.W_OK, dir_fd=parent_fd, follow_symlinks=False
        ):
            # An in-place write used to fail here; replacing the entry must not
            # silently bypass a read-only report.
            raise PermissionError(errno.EACCES, "output file is not writable", os.fspath(path))
        temp_name = f"{_TEMP_PREFIX}{secrets.token_hex(8)}.tmp"
        fd = os.open(
            temp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
            0o666,
            dir_fd=parent_fd,
        )
        published = False
        try:
            own = os.fstat(fd)
            handle = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            os.unlink(temp_name, dir_fd=parent_fd)
            raise
        try:
            with handle:
                if existing is not None:
                    os.fchmod(handle.fileno(), stat.S_IMODE(existing.st_mode) & 0o777)
                writer(handle)
                handle.flush()
                os.fsync(handle.fileno())
            current = _publish_checks(parent_fd, name)
            _check_destination(current, path)
            _check_protected_source(path, current, protected_source)
            os.replace(temp_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            published = True
        finally:
            if not published:
                _remove_own_temporary(parent_fd, temp_name, own)
    finally:
        os.close(parent_fd)


def write_output_text(
    path: os.PathLike[str] | str,
    text: str,
    *,
    encoding: str = "utf-8",
    create_parents: bool = False,
    protected_source: Path | None = None,
) -> None:
    """Text convenience wrapper around :func:`write_output_bytes`."""
    data = text.encode(encoding)
    write_output_bytes(
        path, lambda handle: handle.write(data), create_parents=create_parents, protected_source=protected_source,
    )


def open_regular_file(path: os.PathLike[str] | str) -> BinaryIO:
    """Open an existing regular file for reading without following a final link."""
    _require_platform(path)
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise UnsafeOutputPathError("not-regular", "source is not a regular file", path)
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def open_append_text(
    path: os.PathLike[str] | str,
    *,
    encoding: str = "utf-8",
    errors: str | None = None,
) -> io.TextIOWrapper:
    """Open a regular, singly linked file for appending without following links."""
    try:
        return _open_append_text(path, encoding, errors)
    except OSError as exc:
        _name_requested_path(exc, path)
        raise


def _open_append_text(
    path: os.PathLike[str] | str, encoding: str, errors: str | None
) -> io.TextIOWrapper:
    parent_fd, name = _open_parent(path, create=False)
    try:
        _check_destination(_final_lstat(parent_fd, name), path)
        # O_NONBLOCK: a FIFO planted after the check must not block the open.
        fd = os.open(
            name,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
            0o666,
            dir_fd=parent_fd,
        )
    except OSError as exc:
        if isinstance(exc, UnsafeOutputPathError):
            raise
        if exc.errno == errno.ELOOP:
            raise UnsafeOutputPathError(
                "symlink", "output path is a symbolic link; refusing to follow it", path
            ) from None
        if exc.errno == errno.ENXIO:
            raise UnsafeOutputPathError(
                "not-regular", "output path is not a regular file", path
            ) from None
        raise
    finally:
        os.close(parent_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise UnsafeOutputPathError("not-regular", "output path is not a regular file", path)
        if info.st_nlink > 1:
            raise UnsafeOutputPathError(
                "hard-link",
                "output file has other hard links; appending would change them too",
                path,
            )
        binary = io.FileIO(fd, "a", closefd=True)
    except BaseException:
        os.close(fd)
        raise
    return io.TextIOWrapper(io.BufferedWriter(binary), encoding=encoding, errors=errors)
