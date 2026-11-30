"""Bounded, best-effort observations of a scan target's file identity."""
from __future__ import annotations

import hashlib
import os
import stat
import threading
from dataclasses import dataclass
from pathlib import Path

from dayi.cancellation import check_cancelled

HASH_CHUNK_BYTES = 1024 * 1024

# Deliberately omit access time: reading the file may change it.
FileIdentity = tuple[int, int, int, int, int]


def file_identity(info: os.stat_result) -> FileIdentity:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@dataclass(frozen=True)
class TargetIntegrity:
    status: str
    sha256: str | None = None
    size_bytes: int | None = None
    # Plugins open paths independently. A digest is evidence about the
    # pre-scan read, even if the metadata checks observe no change.
    scope: str = "pre_scan_path_observation"


@dataclass(frozen=True)
class ToolVersion:
    status: str
    version: str | None = None


@dataclass(frozen=True)
class TargetObservation:
    status: str
    sha256: str | None = None
    identity: FileIdentity | None = None

    def finish(self, target: Path, reported_target: Path | None = None) -> TargetIntegrity:
        """Invalidate the pre-scan observation if the path no longer agrees."""
        if self.identity is None:
            return TargetIntegrity(self.status)
        paths = (target,) if reported_target is None or reported_target == target else (target, reported_target)
        for path in paths:
            try:
                current = file_identity(path.stat())
            except (FileNotFoundError, NotADirectoryError):
                return TargetIntegrity("changed")
            except OSError:
                return TargetIntegrity("unverified")
            if current != self.identity:
                return TargetIntegrity("changed")
        return TargetIntegrity("metadata_unchanged", self.sha256, self.identity[2])


def hash_target(target: Path, cancel_event: threading.Event) -> TargetObservation:
    """Hash one regular file, without reading beyond its initial size plus one."""
    check_cancelled(cancel_event)
    try:
        initial = target.stat()
        if not stat.S_ISREG(initial.st_mode):
            return TargetObservation("not_regular")
        expected = file_identity(initial)
        # Avoid blocking on a FIFO substituted between stat and open.
        flags = os.O_RDONLY | os.O_NONBLOCK
        with os.fdopen(os.open(target, flags), "rb", buffering=0) as source:
            opened = os.fstat(source.fileno())
            if not stat.S_ISREG(opened.st_mode) or file_identity(opened) != expected:
                return TargetObservation("changed")

            digest = hashlib.sha256()
            remaining = opened.st_size
            while remaining:
                check_cancelled(cancel_event)
                chunk = source.read(min(HASH_CHUNK_BYTES, remaining))
                if not chunk:
                    return TargetObservation("changed")
                digest.update(chunk)
                remaining -= len(chunk)

            check_cancelled(cancel_event)
            if source.read(1) or file_identity(os.fstat(source.fileno())) != expected:
                return TargetObservation("changed")
            if file_identity(target.stat()) != expected:
                return TargetObservation("changed")
            check_cancelled(cancel_event)
            return TargetObservation("hashed", digest.hexdigest(), expected)
    except OSError:
        return TargetObservation("read_error")
