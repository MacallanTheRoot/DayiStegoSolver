"""Synthetic regression coverage for scan provenance and version observations."""
import asyncio
import dataclasses
import hashlib
import json
import os
import signal
import sys
import re
import threading
import time
import tracemalloc
from pathlib import Path

import pytest

from dayi import doctor, forensics
from dayi.cancellation import WorkCancelled, check_cancelled, run_cancellable_thread
from dayi.persona import TerminalUI
from dayi.reporter import ScanReport, ToolResult, write_json_report, write_txt_report
from dayi.runner import DayiRunner
from dayi.tools._plugin import PluginPhase, PluginRegistry, ToolPlugin


@pytest.mark.parametrize(("contents", "digest"), [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
])
def test_target_hash_vectors(tmp_path, contents, digest):
    target = tmp_path / "target"
    target.write_bytes(contents)
    observation = forensics.hash_target(target, threading.Event())
    result = observation.finish(target)
    assert (result.status, result.sha256, result.size_bytes) == (
        "metadata_unchanged", digest, len(contents),
    )


def test_large_target_hash_is_bounded(tmp_path):
    target = tmp_path / "large"
    block = b"dayi" * (256 * 1024)
    expected = hashlib.sha256()
    with target.open("wb") as stream:
        for _ in range(32):
            stream.write(block)
            expected.update(block)
    tracemalloc.start()
    try:
        result = forensics.hash_target(target, threading.Event()).finish(target)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert result.sha256 == expected.hexdigest()
    assert result.size_bytes == 32 * len(block)
    assert peak < 4 * 1024 * 1024


@pytest.mark.parametrize("action", ["mutate", "cancel", "fail"])
def test_read_checkpoints(tmp_path, monkeypatch, action):
    target = tmp_path / "target"
    target.write_bytes(b"abc" * 1024)
    monkeypatch.setattr(forensics, "HASH_CHUNK_BYTES", 128)
    fdopen = forensics.os.fdopen
    event = threading.Event()
    reads = []

    class ControlledReader:
        def __init__(self, *args, **kwargs):
            self.source = fdopen(*args, **kwargs)

        def __enter__(self):
            return self

        def __exit__(self, *_error):
            self.source.close()

        def fileno(self):
            return self.source.fileno()

        def read(self, size):
            reads.append(size)
            if len(reads) == 1:
                if action == "mutate":
                    with target.open("r+b") as mutated:
                        mutated.write(b"xyz")
                elif action == "cancel":
                    event.set()
                else:
                    raise OSError("synthetic read failure")
            return self.source.read(size)

    monkeypatch.setattr(forensics.os, "fdopen", ControlledReader)
    if action == "cancel":
        with pytest.raises(WorkCancelled):
            forensics.hash_target(target, event)
        assert reads == [128]
    else:
        result = forensics.hash_target(target, event).finish(target)
        assert result.status == ("changed" if action == "mutate" else "read_error")
        assert result.sha256 is None and result.size_bytes is None


def test_unreadable_missing_and_nonregular_targets(tmp_path, monkeypatch):
    target = tmp_path / "input"
    event = threading.Event()
    assert forensics.hash_target(target, event).finish(target).status == "read_error"
    os.mkfifo(target)
    assert forensics.hash_target(target, event).finish(target).status == "not_regular"
    target.unlink()
    target.write_bytes(b"a")

    def deny(*_args, **_kwargs):
        raise PermissionError("synthetic open failure")

    monkeypatch.setattr(forensics.os, "open", deny)
    result = forensics.hash_target(target, event).finish(target)
    assert (result.status, result.sha256, result.size_bytes) == ("read_error", None, None)


@pytest.fixture
def probe_paths(tmp_path, monkeypatch):
    trusted = tmp_path / "trusted-bin"
    challenge = tmp_path / "challenge"
    trusted.mkdir()
    challenge.mkdir()
    target = challenge / "input"
    target.write_bytes(b"input")
    monkeypatch.setattr(doctor, "SCAN_VERSION_DIRS", (trusted,))
    monkeypatch.setenv("PATH", str(trusted))
    return trusted, challenge, target


@pytest.mark.parametrize(("script", "status", "version"), [
    (r"printf '\033[31mGNU strings\033[0m 2.42\342\200\256\nsecond line\n'", "available", "2.42"),
    ("printf 'strings 2.42\n' >&2", "available", "2.42"),
    ("printf 'strings 2.42\n'; exit 2", "failed", None),
    ("printf 'invalid version\n'", "unavailable", None),
    ("printf 'configuration failed at offset 1.2\n'", "unavailable", None),
    ("printf 'strings: configuration failed at offset 1.2\n'", "unavailable", None),
    ("printf 'strings 2.42-rc1\n'", "available", "2.42-rc1"),
    ("printf 'GNU strings (GNU Binutils for Debian) 2.42.1+local\n'", "available", "2.42.1+local"),
    ("printf 'strings 2.42/broken\n'", "unavailable", None),
    (r"printf '\377 strings 2.42\n'", "unavailable", None),
    ("/usr/bin/head -c 20000 /dev/zero", "output_limit", None),
    ("/usr/bin/sleep 15 & exit 0", "timeout", None),
])
def test_scan_version_probe_is_bounded_and_sanitized(probe_paths, monkeypatch, script, status, version):
    trusted, _, target = probe_paths
    tool = trusted / "strings"
    tool.write_text("#!/bin/sh\n" + script + "\n")
    tool.chmod(0o700)
    monkeypatch.setattr(doctor, "SCAN_VERSION_TIMEOUT_SECONDS", 0.4)
    result = doctor.scan_tool_versions({"strings": True}, target, {}, threading.Event())
    assert dataclasses.asdict(result["strings"]) == {"status": status, "version": version}


@pytest.mark.skipif(sys.platform != "linux", reason="requires Linux process status")
@pytest.mark.parametrize(("exit_code", "status"), [(0, "available"), (2, "failed")])
def test_scan_probe_stops_same_group_child_after_parent_exit(probe_paths, exit_code, status):
    trusted, _, target = probe_paths
    pid_path = trusted / "child.pid"
    tool = trusted / "strings"
    tool.write_text(
        "#!/bin/sh\n"
        "/usr/bin/sleep 15 </dev/null >/dev/null 2>&1 &\n"
        f"printf '%s\\n' $! > '{pid_path}'\n"
        "printf 'strings 2.42\\n'\n"
        f"exit {exit_code}\n"
    )
    tool.chmod(0o700)

    result = doctor.scan_tool_versions({"strings": True}, target, {}, threading.Event())
    pid = int(pid_path.read_text())
    child_stat = Path(f"/proc/{pid}/stat")
    deadline = time.monotonic() + 1
    try:
        while True:
            try:
                state = child_stat.read_text().rsplit(")", 1)[1].split()[0]
            except (FileNotFoundError, ProcessLookupError):
                break
            if state == "Z":
                break  # The orphan is terminated and can be reaped by its adopter.
            assert time.monotonic() < deadline, "same-group child remained live"
            time.sleep(0.01)
    except AssertionError:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        raise
    assert result["strings"].status == status


def test_missing_untrusted_and_skipped_executables(probe_paths, monkeypatch):
    trusted, challenge, target = probe_paths
    event = threading.Event()
    assert doctor.scan_tool_versions({"strings": False}, target, {}, event)["strings"].status == "missing"
    marker = challenge / "ran"
    tool = challenge / "strings"
    tool.write_text(f"#!/bin/sh\n: > '{marker}'\nprintf '2.42\\n'\n")
    tool.chmod(0o700)
    monkeypatch.setenv("PATH", os.pathsep.join((str(challenge), str(trusted))))
    assert doctor.scan_tool_versions({"strings": True}, target, {}, event)["strings"].status == "untrusted_location"
    assert not marker.exists()
    (trusted / "strings").symlink_to(tool)
    monkeypatch.setenv("PATH", str(trusted))
    assert doctor.scan_tool_versions({"strings": True}, target, {}, event)["strings"].status == "untrusted_location"
    assert not marker.exists()
    (trusted / "strings").unlink()
    (trusted / "strings").hardlink_to(tool)
    assert doctor.scan_tool_versions({"strings": True}, tool, {}, event)["strings"].status == "untrusted_location"
    assert doctor.scan_tool_versions({"strings": False}, target, {}, event)["strings"].status == "not_probed"
    assert not marker.exists()


def test_scan_versions_use_no_credentials_and_cache_by_file_identity(probe_paths, monkeypatch):
    trusted, _, target = probe_paths
    counter = trusted / "count"
    monkeypatch.setenv("DAYI_TEST_SECRET", "synthetic-secret")
    tool = trusted / "strings"

    def install(version):
        tool.write_text(
            "#!/bin/sh\n"
            'test "$#" = 1 && test "$1" = --version && test -z "$DAYI_TEST_SECRET" || exit 1\n'
            f"printf 'call\\n' >> '{counter}'\n"
            f"printf 'GNU strings {version}\\n'\n"
        )
        tool.chmod(0o700)

    install("2.42")
    cache = {}
    event = threading.Event()
    for _ in range(2):
        result = doctor.scan_tool_versions({"strings": True}, target, cache, event)
        assert result["strings"].version == "2.42"
    assert counter.read_text().splitlines() == ["call"]
    install("3.42")
    result = doctor.scan_tool_versions({"strings": True}, target, cache, event)
    assert result["strings"].version == "3.42"
    assert counter.read_text().splitlines() == ["call", "call"]


def test_symlinked_tool_keeps_selected_invocation_name(probe_paths, monkeypatch):
    trusted, _, target = probe_paths
    canonical = trusted / "multicall"
    canonical.write_text("#!/bin/sh\nprintf 'strings 2.42\\n'\n")
    canonical.chmod(0o700)
    selected = trusted / "strings"
    selected.symlink_to(canonical)
    real_popen = doctor.subprocess.Popen
    calls = []

    def capture(args, **kwargs):
        calls.append((args, kwargs.get("executable")))
        return real_popen(args, **kwargs)

    monkeypatch.setattr(doctor.subprocess, "Popen", capture)
    version = doctor.scan_tool_versions({"strings": True}, target, {}, threading.Event())
    assert version["strings"].version == "2.42"
    assert calls == [([str(selected), "--version"], str(canonical))]


def test_python_tool_version_avoids_ambient_distribution_lookup(probe_paths, monkeypatch):
    _, _, target = probe_paths

    def unexpected_lookup(_name):
        pytest.fail("ambient package metadata must not be queried")

    monkeypatch.setattr(doctor.importlib.metadata, "version", unexpected_lookup)
    observed = doctor.scan_tool_versions({"python:pypdf": True}, target, {}, threading.Event())
    assert observed["pypdf"] == forensics.ToolVersion("not_probed")


@pytest.mark.asyncio
async def test_cancelled_version_probe_reaps_child(probe_paths, monkeypatch):
    trusted, _, target = probe_paths
    pid_path = trusted / "pid"
    tool = trusted / "strings"
    tool.write_text(f"#!/bin/sh\nprintf '%s\\n' $$ > '{pid_path}'\nexec /usr/bin/sleep 15\n")
    tool.chmod(0o700)
    monkeypatch.setattr(doctor, "SCAN_VERSION_TIMEOUT_SECONDS", 4.0)
    monkeypatch.setattr(doctor, "SCAN_VERSION_TOTAL_SECONDS", 4.0)

    async def wait_for_probe():
        while not pid_path.exists() or not pid_path.stat().st_size:
            await asyncio.sleep(0.01)

    scan = asyncio.create_task(run_cancellable_thread(
        lambda event: doctor.scan_tool_versions({"strings": True}, target, {}, event)
    ))
    await asyncio.wait_for(wait_for_probe(), 2)
    scan.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(scan, 2)
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid_path.read_text()), 0)


def _runner(target, plugins=(), *, full_scan=False):
    return DayiRunner(
        target, re.compile(r"FLAG\{[^}]+\}"), registry=PluginRegistry(tuple(plugins)),
        ui=TerminalUI(), full_scan=full_scan,
    )


def _result(name, flags=()):
    return ToolResult(name, [name], 0, "", "", list(flags), 0.0)


@pytest.mark.parametrize("full_scan", [False, True])
def test_runner_hashes_each_run_before_plugins_and_preserves_scan_mode(tmp_path, full_scan):
    target = tmp_path / "input"
    calls = []

    async def flagger(context):
        calls.append(("flagger", context.target.read_bytes()))
        return _result("flagger", ["FLAG{synthetic}"])

    async def archive(context):
        calls.append(("archive", context.target.read_bytes()))
        return _result("archive")

    runner = _runner(target, [
        ToolPlugin("flagger", PluginPhase.CONCURRENT, 10, flagger),
        ToolPlugin("archive", PluginPhase.ARCHIVE, 10, archive),
    ], full_scan=full_scan)
    for contents in (b"abc", b"replacement"):
        target.write_bytes(contents)
        calls.clear()
        report = asyncio.run(runner.run_all())
        assert report.all_flags == ["FLAG{synthetic}"]
        assert report.target_integrity is not None
        assert report.target_integrity.sha256 == hashlib.sha256(contents).hexdigest()
        assert report.target_integrity.size_bytes == len(contents)
        assert calls == [("flagger", contents)] + ([("archive", contents)] if full_scan else [])


@pytest.mark.parametrize("change", ["rewrite", "replace", "remove"])
def test_runner_withholds_digest_after_input_changes(tmp_path, change):
    target = tmp_path / "input"
    target.write_bytes(b"abc")

    async def changer(context):
        if change == "rewrite":
            before = context.target.stat()
            context.target.write_bytes(b"xyz")
            os.utime(context.target, ns=(before.st_atime_ns, before.st_mtime_ns))
        elif change == "replace":
            replacement = tmp_path / "replacement"
            replacement.write_bytes(b"abc")
            replacement.replace(context.target)
        else:
            context.target.unlink()
        return _result("changer")

    runner = _runner(target, [ToolPlugin("changer", PluginPhase.CONCURRENT, 10, changer)])
    report = asyncio.run(runner.run_all())
    assert report.target_integrity is not None
    assert report.target_integrity.status == "changed"
    assert report.target_integrity.sha256 is None and report.target_integrity.size_bytes is None


def test_resolved_report_path_must_agree_with_hashed_input(tmp_path, monkeypatch):
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.write_bytes(b"original")
    second.write_bytes(b"replacement")
    alias = tmp_path / "alias"
    alias.symlink_to(first)

    def retarget(path, event):
        alias.unlink()
        alias.symlink_to(second)
        return forensics.hash_target(path, event)

    monkeypatch.setattr("dayi.runner.hash_target", retarget)
    report = asyncio.run(_runner(alias).run_all())
    assert report.target_file == str(first)
    assert report.target_integrity is not None and report.target_integrity.status == "changed"
    assert report.target_integrity.sha256 is None


@pytest.mark.asyncio
async def test_hash_cancellation_stops_worker_before_runner_returns(tmp_path, monkeypatch):
    target = tmp_path / "input"
    target.write_bytes(b"abc")
    entered = asyncio.Event()
    ended = threading.Event()
    loop = asyncio.get_running_loop()

    def hash_until_cancel(_target, event):
        loop.call_soon_threadsafe(entered.set)
        try:
            assert event.wait(timeout=4)
            check_cancelled(event)
        finally:
            ended.set()

    monkeypatch.setattr("dayi.runner.hash_target", hash_until_cancel)
    runner = _runner(target)
    task = asyncio.create_task(runner.run_all())
    await asyncio.wait_for(entered.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 2)
    assert ended.is_set()
    report = runner._last_report
    assert report is not None and report.scan_status == "cancelled"
    assert report.target_integrity is not None and report.target_integrity.status == "cancelled"
    assert report.target_integrity.sha256 is None


def test_report_metadata_is_additive_and_explicit(tmp_path):
    target = tmp_path / "input"
    target.write_bytes(b"abc")
    legacy = ScanReport(str(target), "pattern", None, "start", "finish", [], [])
    baseline = tmp_path / "baseline.json"
    write_json_report(legacy, baseline)
    old = json.loads(baseline.read_text())
    assert "target_integrity" not in old["meta"]
    assert "tool_versions" not in old["meta"]

    report = dataclasses.replace(
        legacy, target_integrity=forensics.hash_target(target, threading.Event()).finish(target),
        tool_versions={"strings": forensics.ToolVersion("available", "2.42")},
    )
    json_path = tmp_path / "new.json"
    text_path = tmp_path / "new.txt"
    write_json_report(report, json_path)
    write_txt_report(report, text_path)
    current = json.loads(json_path.read_text())
    integrity = current["meta"].pop("target_integrity")
    assert integrity["status"] == "metadata_unchanged"
    assert integrity["scope"] == "pre_scan_path_observation"
    assert integrity["sha256"] == hashlib.sha256(b"abc").hexdigest()
    assert integrity["size_bytes"] == 3
    assert current["meta"].pop("tool_versions") == {
        "strings": {"status": "available", "version": "2.42"},
    }
    assert current == old
    text = text_path.read_text()
    assert integrity["sha256"] in text and "strings" in text and "2.42" in text
    assert "metadata_unchanged" in text
