"""Bounded, descriptor-relative observations of explicitly produced files."""
from __future__ import annotations

import asyncio
import errno
import hashlib
import os
import re
import stat
import tempfile
import threading
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Iterator

from dayi.cancellation import WorkCancelled, check_cancelled, run_cancellable_thread
from dayi.forensics import HASH_CHUNK_BYTES, FileIdentity, TargetObservation, file_identity
from dayi.scanner import (
    MAX_SCAN_DIRECTORY_BYTES, MAX_SCAN_FILES, MAX_STREAM_FILE_BYTES,
    AnalysisLimit, record_analysis_limit,
)


@dataclass(frozen=True)
class ArtifactParent:
    kind: str
    path: str | None
    sha256: str | None


@dataclass(frozen=True)
class ParentObservation:
    reference: ArtifactParent
    identity: FileIdentity | None


@dataclass(frozen=True)
class ArtifactProvenance:
    path: str
    sha256: str | None
    size_bytes: int | None
    plugin_id: str
    method: str
    status: str
    parent: ArtifactParent | None


@dataclass(frozen=True)
class ProvenanceObservations:
    artifacts: tuple[ArtifactProvenance, ...] = ()
    incomplete_plugins: tuple[str, ...] = ()


@dataclass(frozen=True)
class _FileObservation:
    status: str
    sha256: str | None = None
    identity: FileIdentity | None = None


class _UnsafePath(ValueError):
    """A pathname or inode cannot be trusted for a provenance read."""


@contextmanager
def temporary_extraction(prefix: str, provenance: ArtifactRecorder | None) -> Iterator[Path]:
    workspace = provenance.workspace if provenance is not None else None
    with tempfile.TemporaryDirectory(prefix=prefix, dir=workspace) as root:
        try:
            yield Path(root)
        except asyncio.CancelledError:
            if provenance is not None:
                provenance.mark_incomplete()
            raise


class ProvenanceRecorder:
    """Collect report observations before extraction workspaces are cleaned up."""

    def __init__(self, workspace: Path, target: Path, input_observation: TargetObservation) -> None:
        self.workspace = workspace.absolute()
        self.target = target.absolute()
        self._input = input_observation
        try:
            self._root = file_identity(self.workspace.lstat())[:2]
        except OSError:
            self._root = None
        self._lock = threading.Lock()
        self._artifacts: list[ArtifactProvenance] = []
        self._incomplete: set[str] = set()
        self._limits: dict[str, list[AnalysisLimit]] = {}
        self._known: dict[tuple[str, FileIdentity], str] = {}
        self._bytes = 0
        self._reads = 0

    def for_plugin(self, plugin_id: str) -> ArtifactRecorder:
        return ArtifactRecorder(self, plugin_id)

    def snapshot(self, *, input_unchanged: bool = True) -> ProvenanceObservations:
        with self._lock:
            artifacts = [
                replace(item, parent=replace(item.parent, sha256=None))
                if not input_unchanged and item.parent is not None and item.parent.kind == "input"
                else item
                for item in self._artifacts
            ]
            incomplete = self._incomplete | {item.plugin_id for item in artifacts if (
                item.status != "observed" or item.parent is None or item.parent.sha256 is None
            )}
        return ProvenanceObservations(
            tuple(sorted(artifacts, key=lambda item: (
                item.path, item.plugin_id, item.method, item.status, item.sha256 or "",
                item.parent.kind if item.parent else "",
                (item.parent.path or "") if item.parent else "",
                (item.parent.sha256 or "") if item.parent else "",
            ))),
            tuple(sorted(incomplete)),
        )

    def limits(self) -> tuple[tuple[str, AnalysisLimit], ...]:
        with self._lock:
            return tuple(
                (plugin, event) for plugin, events in sorted(self._limits.items())
                for event in sorted(events, key=lambda item: item.reason)
            )

    def _relative(self, path: Path) -> str:
        try:
            relative = path.absolute().relative_to(self.workspace).as_posix()
            relative.encode("utf-8")
        except ValueError as exc:
            raise _UnsafePath from exc
        parts = relative.split("/")
        if (
            any(part in ("", ".", "..") for part in parts) or "\\" in relative
            or "\0" in relative or re.match(r"^[A-Za-z]:", relative)
        ):
            raise _UnsafePath
        return relative

    @contextmanager
    def _directory(self, parts: list[str]) -> Iterator[int]:
        if (not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY")
                or os.open not in os.supports_dir_fd or os.stat not in os.supports_dir_fd
                or os.stat not in os.supports_follow_symlinks):
            raise _UnsafePath
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        directory = os.open(self.workspace, flags)
        try:
            if file_identity(os.fstat(directory))[:2] != self._root:
                raise _UnsafePath
            for component in parts:
                next_directory = os.open(component, flags, dir_fd=directory)
                os.close(directory)
                directory = next_directory
            yield directory
        finally:
            os.close(directory)

    @staticmethod
    def _regular(info: os.stat_result) -> FileIdentity:
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise _UnsafePath
        return file_identity(info)

    def _identity(self, relative: str) -> FileIdentity:
        *parents, name = relative.split("/")
        with self._directory(parents) as directory:
            return self._regular(os.stat(name, dir_fd=directory, follow_symlinks=False))

    @staticmethod
    def _unchanged(info: os.stat_result, original: FileIdentity) -> bool:
        return stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and file_identity(info) == original

    def _limit(self, plugin: str, reason: str, limit: int, unit: str) -> None:
        # Called while holding the recorder lock.
        self._incomplete.add(plugin)
        record_analysis_limit(self._limits.setdefault(plugin, []), AnalysisLimit(
            "artifact_provenance", reason, "skipped", limit, unit,
        ))

    def _reserve(self, plugin: str, size: int) -> bool:
        with self._lock:
            if size > MAX_STREAM_FILE_BYTES:
                self._limit(plugin, "file_byte_budget", MAX_STREAM_FILE_BYTES, "bytes")
            elif self._reads >= MAX_SCAN_FILES:
                self._limit(plugin, "file_count_budget", MAX_SCAN_FILES, "files")
            elif self._bytes + size > MAX_SCAN_DIRECTORY_BYTES:
                self._limit(plugin, "aggregate_byte_budget", MAX_SCAN_DIRECTORY_BYTES, "bytes")
            else:
                self._reads += 1
                self._bytes += size
                return True
        return False

    def _hash(
        self, plugin: str, relative: str, event: threading.Event | None,
        expected_identity: FileIdentity | None = None, *, cached: bool = False,
    ) -> _FileObservation:
        check_cancelled(event)
        *parents, name = relative.split("/")
        try:
            with self._directory(parents) as directory:
                initial = self._regular(os.stat(name, dir_fd=directory, follow_symlinks=False))
                if expected_identity is not None and initial != expected_identity:
                    return _FileObservation("changed")
                if cached:
                    with self._lock:
                        digest = self._known.get((relative, initial))
                    if digest is not None and self._identity(relative) == initial:
                        return _FileObservation("observed", digest, initial)
                if not self._reserve(plugin, initial[2]):
                    return _FileObservation("budget_exhausted")
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                source = os.open(name, flags, dir_fd=directory)
                try:
                    # Sample workspace membership before and after streaming.
                    # The pinned descriptor retains the file between checks.
                    if (not self._unchanged(os.fstat(source), initial)
                            or not self._same_path(relative, initial)):
                        return _FileObservation("changed")
                    digest_object = hashlib.sha256()
                    remaining = initial[2]
                    while remaining:
                        check_cancelled(event)
                        chunk = os.read(source, min(remaining, HASH_CHUNK_BYTES))
                        if not chunk:
                            return _FileObservation("changed")
                        digest_object.update(chunk)
                        remaining -= len(chunk)
                    check_cancelled(event)
                    if os.read(source, 1) or not self._unchanged(os.fstat(source), initial):
                        return _FileObservation("changed")
                finally:
                    os.close(source)
                if not self._same_path(relative, initial):
                    return _FileObservation("changed")
                check_cancelled(event)
                return _FileObservation("observed", digest_object.hexdigest(), initial)
        except _UnsafePath:
            return _FileObservation("unsafe")
        except OSError as exc:
            return _FileObservation("unsafe" if exc.errno in (errno.ELOOP, errno.ENOTDIR) else "unavailable")

    def _same_path(self, relative: str, identity: FileIdentity) -> bool:
        try:
            return self._identity(relative) == identity
        except (_UnsafePath, OSError):
            return False


class ArtifactRecorder:
    """Plugin-bound observation interface. Call it only at known production points."""

    def __init__(self, recorder: ProvenanceRecorder, plugin_id: str) -> None:
        self._recorder = recorder
        self.plugin_id = plugin_id

    @property
    def workspace(self) -> Path:
        return self._recorder.workspace

    def mark_incomplete(self) -> None:
        with self._recorder._lock:
            self._recorder._incomplete.add(self.plugin_id)

    def mark_observation_limit(self) -> None:
        with self._recorder._lock:
            self._recorder._limit(self.plugin_id, "observation_count_budget", MAX_SCAN_FILES, "files")

    def empty_directory(self, path: Path) -> bool:
        state = self._recorder
        try:
            parts = state._relative(path).split("/") if path.absolute() != state.workspace else []
            with state._directory(parts) as directory, os.scandir(directory) as entries:
                return next(entries, None) is None
        except (_UnsafePath, OSError, NotImplementedError, TypeError):
            return False

    def source_identity(self, source: Path) -> FileIdentity | None:
        state = self._recorder
        try:
            if source.absolute() == state.target:
                return file_identity(source.stat())
            return state._identity(state._relative(source))
        except (_UnsafePath, OSError):
            return None

    def parent(
        self, source: Path, event: threading.Event | None = None,
        *, expected_identity: FileIdentity | None = None,
    ) -> ParentObservation | None:
        check_cancelled(event)
        state = self._recorder
        if source.absolute() == state.target:
            observed = state._input
            finished = observed.finish(state.target)
            digest = finished.sha256 if expected_identity in (None, observed.identity) else None
            return ParentObservation(ArtifactParent("input", None, digest), observed.identity)
        try:
            relative = state._relative(source)
        except _UnsafePath:
            return None
        captured = state._hash(self.plugin_id, relative, event, expected_identity, cached=True)
        return ParentObservation(ArtifactParent("artifact", relative, captured.sha256), captured.identity)

    def _parent_after(self, parent: ParentObservation | None) -> ArtifactParent | None:
        if parent is None or parent.reference.sha256 is None:
            return parent.reference if parent is not None else None
        state = self._recorder
        if parent.reference.path is None:
            return replace(parent.reference, sha256=state._input.finish(state.target).sha256)
        try:
            if state._identity(parent.reference.path) == parent.identity:
                return parent.reference
        except (_UnsafePath, OSError):
            pass
        return replace(parent.reference, sha256=None)

    def record(
        self, path: Path, method: str, parent: ParentObservation | None = None, *,
        cancel_event: threading.Event | None = None, expected_identity: FileIdentity | None = None,
        expected_sha256: str | None = None,
        require_identity: bool = False,
    ) -> None:
        state = self._recorder
        try:
            relative = state._relative(path)
        except _UnsafePath:
            self.mark_incomplete()
            return
        cancelled = False
        with state._lock:
            if len(state._artifacts) >= MAX_SCAN_FILES:
                state._limit(self.plugin_id, "observation_count_budget", MAX_SCAN_FILES, "files")
                return
        try:
            check_cancelled(cancel_event)
            result = (
                _FileObservation("unavailable") if require_identity and expected_identity is None
                else state._hash(self.plugin_id, relative, cancel_event, expected_identity)
            )
            if expected_sha256 is not None and result.sha256 is not None and result.sha256 != expected_sha256:
                result = _FileObservation("changed")
            parent_reference = self._parent_after(parent)
        except WorkCancelled:
            result = _FileObservation("cancelled")
            parent_reference = replace(parent.reference, sha256=None) if parent is not None else None
            cancelled = True
        with state._lock:
            # Concurrent producers may complete after the initial cap check.
            if len(state._artifacts) >= MAX_SCAN_FILES:
                state._limit(self.plugin_id, "observation_count_budget", MAX_SCAN_FILES, "files")
            else:
                state._artifacts.append(ArtifactProvenance(
                    relative, result.sha256, result.identity[2] if result.identity else None,
                    self.plugin_id, method, result.status, parent_reference,
                ))
                if result.sha256 is not None and result.identity is not None:
                    state._known[(relative, result.identity)] = result.sha256
        if cancelled:
            raise WorkCancelled

    async def record_file(
        self, path: Path, method: str, parent: ParentObservation | None, *,
        expected_identity: FileIdentity | None = None, expected_sha256: str | None = None,
        require_identity: bool = False,
    ) -> None:
        await run_cancellable_thread(lambda event: self.record(
            path, method, parent, cancel_event=event,
            expected_identity=expected_identity, expected_sha256=expected_sha256,
            require_identity=require_identity,
        ))

    def record_tree(
        self, root: Path, excluded: Path, method: str, entry_limit: int,
        event: threading.Event,
    ) -> None:
        """Enumerate a single native operation's output with its existing entry limit."""
        state = self._recorder
        pending = [root]
        remaining = entry_limit
        try:
            while pending:
                directory = pending.pop()
                parts = state._relative(directory).split("/") if directory.absolute() != state.workspace else []
                children: list[tuple[str, bool]] = []
                with state._directory(parts) as descriptor, os.scandir(descriptor) as entries:
                    for entry in entries:
                        check_cancelled(event)
                        if not remaining:
                            with state._lock:
                                state._limit(self.plugin_id, "tree_entry_budget", entry_limit, "entries")
                            break
                        remaining -= 1
                        children.append((entry.name, entry.is_dir(follow_symlinks=False)))
                for name, is_directory in sorted(children, reverse=True):
                    path = directory / name
                    if is_directory:
                        pending.append(path)
                    elif path != excluded:
                        self.record(path, method, cancel_event=event)
                if not remaining and pending:
                    with state._lock:
                        state._limit(self.plugin_id, "tree_entry_budget", entry_limit, "entries")
                    break
        except WorkCancelled:
            self.mark_incomplete()
            raise
        except (_UnsafePath, OSError, NotImplementedError, TypeError):
            self.mark_incomplete()
