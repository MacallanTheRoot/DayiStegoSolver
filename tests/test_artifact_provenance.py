"""Exercise materialized provenance with harmless local files."""

import asyncio
import hashlib
import json
import os
import re
import threading
import zipfile
from importlib import import_module
from importlib.resources import files
from pathlib import Path

import pytest

from dayi import provenance as provenance_module
from dayi.cancellation import WorkCancelled
from dayi.forensics import hash_target
from dayi.provenance import ProvenanceRecorder
from dayi.reporter import ToolResult, write_json_report
from dayi.runner import DayiRunner
from dayi.tools import binwalk, outguess, zip_cracker
from dayi.tools._plugin import PluginContext, PluginPhase, PluginRegistry, ToolPlugin


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_v2(payload: dict) -> None:
    validator = import_module("jsonschema").Draft202012Validator
    schema = json.loads(files("dayi").joinpath("schemas", "report-v2.json").read_text())
    validator.check_schema(schema)
    validator(schema).validate(payload)


def recorder(tmp_path: Path) -> ProvenanceRecorder:
    target = tmp_path / "original"
    target.write_bytes(b"synthetic original input")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    return ProvenanceRecorder(workspace, target, hash_target(target, threading.Event()))


def test_distinct_operations_and_unobserved_parent(tmp_path: Path) -> None:
    provenance = recorder(tmp_path)
    original = provenance.for_plugin("producer")
    other = provenance.for_plugin("other")
    first = provenance.workspace / "a"
    second = provenance.workspace / "z"
    for path in (first, second):
        path.write_bytes(b"same content")
    other.record(second, "test", original.parent(provenance.target))
    original.record(first, "test")
    observations = provenance.snapshot().artifacts
    assert [(item.path, item.plugin_id) for item in observations] == [("a", "producer"), ("z", "other")]
    assert [item.sha256 for item in observations] == [digest(b"same content")] * 2
    assert observations[0].parent is None
    parent = observations[1].parent
    assert parent is not None and parent.sha256 == digest(b"synthetic original input")


def test_changed_parent_is_not_reported_with_a_stale_hash(tmp_path: Path) -> None:
    provenance = recorder(tmp_path)
    tool = provenance.for_plugin("producer")
    root_parent = tool.parent(provenance.target)
    original = provenance.workspace / "original"
    original.write_bytes(b"first observed version")
    tool.record(original, "test", root_parent)
    parent = tool.parent(original)
    original.write_bytes(b"later version")
    child = provenance.workspace / "output"
    child.touch()
    tool.record(child, "test", parent)
    records = provenance.snapshot(input_unchanged=False).artifacts
    assert records[0].parent is not None and records[0].parent.sha256 is None
    assert records[1].parent is not None and records[1].parent.sha256 is None
    assert records[1].parent.path == "original"


@pytest.mark.parametrize("kind", ["symlink", "dangling", "linked-parent", "hard-link", "fifo", "traversal"])
def test_unsafe_paths_never_get_evidence(tmp_path: Path, kind: str) -> None:
    provenance = recorder(tmp_path)
    source = tmp_path / "sentinel"
    source.write_bytes(b"outside workspace")
    path = provenance.workspace / "suspect"
    if kind == "symlink":
        path.symlink_to(source)
    elif kind == "dangling":
        path.symlink_to(tmp_path / "absent")
    elif kind == "linked-parent":
        path.symlink_to(tmp_path, target_is_directory=True)
        path /= "sentinel"
    elif kind == "hard-link":
        os.link(source, path)
    elif kind == "fifo":
        os.mkfifo(path)
    else:
        path = provenance.workspace / ".." / "sentinel"
    provenance.for_plugin("producer").record(path, "test")
    assert source.read_bytes() == b"outside workspace"
    result = provenance.snapshot()
    assert all(item.sha256 is None for item in result.artifacts)
    assert result.incomplete_plugins == ("producer",)


def test_cancelled_capture_survives_cleanup(tmp_path: Path) -> None:
    provenance = recorder(tmp_path)
    output = provenance.workspace / "output"
    output.touch()
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(WorkCancelled):
        provenance.for_plugin("producer").record(output, "test", cancel_event=cancel)
    output.unlink()
    item, = provenance.snapshot().artifacts
    assert item.status == "cancelled"
    assert item.sha256 is None


def test_changed_unreadable_and_budget_limited_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(provenance_module, "MAX_SCAN_DIRECTORY_BYTES", 4)
    provenance = recorder(tmp_path)
    tool = provenance.for_plugin("producer")
    changed = provenance.workspace / "changed"
    changed.write_bytes(b"one")
    missing = provenance.workspace / "missing"
    too_large = provenance.workspace / "too-large"
    too_large.write_bytes(b"12345")
    tool.record(changed, "test", expected_sha256=digest(b"different"))
    tool.record(missing, "test")
    tool.record(too_large, "test")
    result = provenance.snapshot()
    assert [(item.path, item.status) for item in result.artifacts] == [
        ("changed", "changed"), ("missing", "unavailable"), ("too-large", "budget_exhausted"),
    ]
    assert all(item.sha256 is None and item.size_bytes is None for item in result.artifacts)
    assert provenance.limits()[0][1].source == "artifact_provenance"


def test_permission_denial_keeps_an_unavailable_observation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    provenance = recorder(tmp_path)
    output = provenance.workspace / "payload"
    output.write_bytes(b"synthetic data")

    def refused(_parts):
        raise PermissionError("synthetic unreadable workspace component")

    monkeypatch.setattr(provenance, "_directory", refused)
    provenance.for_plugin("producer").record(output, "test")
    item, = provenance.snapshot().artifacts
    assert item.status == "unavailable"
    assert item.sha256 is None and item.size_bytes is None


@pytest.mark.parametrize("change", ["grow", "replace"])
def test_in_flight_change_invalidates_size_and_digest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    provenance = recorder(tmp_path)
    output = provenance.workspace / "payload"
    output.write_bytes(b"initial content")
    constructor = hashlib.sha256

    class MutatingDigest:
        def __init__(self) -> None:
            self.digest = constructor()

        def update(self, data: bytes) -> None:
            if change == "grow":
                with output.open("ab") as stream:
                    stream.write(b"!")
            else:
                incoming = output.with_name("replacement")
                incoming.write_bytes(data)
                incoming.replace(output)
            self.digest.update(data)

        def hexdigest(self) -> str:
            return self.digest.hexdigest()

    monkeypatch.setattr(provenance_module.hashlib, "sha256", MutatingDigest)
    provenance.for_plugin("producer").record(output, "test")
    item, = provenance.snapshot().artifacts
    assert item.status == "changed"
    assert item.sha256 is None and item.size_bytes is None


def test_directory_replacement_before_first_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    provenance = recorder(tmp_path)
    directory = provenance.workspace / "nested"
    directory.mkdir()
    output = directory / "payload"
    output.write_bytes(b"safe original")
    unchanged = provenance._unchanged

    def move_before_read(info, original):
        directory.rename(tmp_path / "detached")
        directory.mkdir()
        output.write_bytes(b"replacement")
        return unchanged(info, original)

    def forbidden_read():
        raise AssertionError("Digest work began before workspace membership was checked")

    monkeypatch.setattr(provenance, "_unchanged", move_before_read)
    monkeypatch.setattr(provenance_module.hashlib, "sha256", forbidden_read)
    provenance.for_plugin("producer").record(output, "test")
    item, = provenance.snapshot().artifacts
    assert item.status == "changed"
    assert item.sha256 is None


@pytest.mark.asyncio
async def test_recorded_files_survive_a_cancelled_runner(tmp_path: Path) -> None:
    target = tmp_path / "input"
    target.touch()
    started = asyncio.Event()

    async def extract(context: PluginContext) -> ToolResult:
        sink = context.provenance
        assert sink is not None
        output = context.workspace / "temporary"
        output.write_bytes(b"retained metadata")
        await sink.record_file(output, "synthetic", sink.parent(context.target))
        output.unlink()
        started.set()
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    plugin = ToolPlugin("producer", PluginPhase.CONCURRENT, 1, extract)
    runner = DayiRunner(target, re.compile("FLAG"), registry=PluginRegistry((plugin,)))
    task = asyncio.create_task(runner.run_all())
    await asyncio.wait_for(started.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    report = runner._last_report
    assert report is not None and report.artifact_provenance is not None
    assert report.retained_workspace is None
    path = tmp_path / "report.json"
    write_json_report(report, path)
    payload = json.loads(path.read_text())
    assert payload["scan_status"] == "cancelled"
    assert payload["tool_results"] == []
    item, = payload["artifact_provenance"]["artifacts"]
    assert item["sha256"] == digest(b"retained metadata")
    validate_v2(payload)


@pytest.mark.parametrize("full_scan", [False, True])
def test_actual_v2_report_for_removed_payload(tmp_path: Path, full_scan: bool) -> None:
    target = tmp_path / "target.txt"
    target.write_bytes(b"input")

    async def extract(context: PluginContext) -> ToolResult:
        sink = context.provenance
        assert sink is not None
        parent = sink.parent(context.target)
        path = context.workspace / "output"
        path.write_bytes(b"derived")
        sink.record(path, "synthetic", parent)
        path.unlink()
        return ToolResult("display label", [], 0, "", "", ["FLAG{ordinary}"], 0)

    runner = DayiRunner(
        target, re.compile(r"FLAG\{[^}]+\}"), full_scan=full_scan,
        registry=PluginRegistry((ToolPlugin("synthetic", PluginPhase.CONCURRENT, 1, extract),)),
    )
    report = asyncio.run(runner.run_all())
    assert report.retained_workspace is None
    output = tmp_path / "report.json"
    write_json_report(report, output)
    payload = json.loads(output.read_text())
    validate_v2(payload)
    assert payload["schema_version"] == 2 and payload["full_scan"] is full_scan
    artifact, = payload["artifact_provenance"]["artifacts"]
    assert artifact == {
        "path": "output", "sha256": digest(b"derived"), "size_bytes": 7,
        "plugin_id": "synthetic", "method": "synthetic", "status": "observed",
        "parent": {"kind": "input", "path": None, "sha256": digest(b"input")},
    }
    for invalid_path in ("../outside", "direct/../outside", "/absolute", "C:drive", "path\\separator"):
        artifact["path"] = invalid_path
        with pytest.raises(import_module("jsonschema").ValidationError):
            validate_v2(payload)


def test_binwalk_and_zip_report_the_immediate_parent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    provenance = recorder(tmp_path)

    async def native(command, *_args, **_kwargs):
        working = Path(command[command.index("-C") + 1])
        root = working / f"_{provenance.target.name}.extracted"
        root.mkdir()
        with zipfile.ZipFile(root / "payload.zip", "w") as archive:
            archive.writestr("member.txt", "payload")
        sibling = working / "sibling-output"
        sibling.mkdir()
        (sibling / "data").write_bytes(b"additional native output")
        return 0, "", "", 0.0, False

    monkeypatch.setattr(binwalk, "is_tool_available", lambda _: True)
    monkeypatch.setattr(binwalk, "async_run_command", native)
    pattern = re.compile(r"FLAG\{[^}]+\}")
    result = asyncio.run(binwalk.run_binwalk(
        provenance.target, pattern, workspace=provenance.workspace / "binwalk",
        provenance=provenance.for_plugin("binwalk"),
    ))
    assert result.extracted_dir is not None
    extracted_dir = Path(result.extracted_dir)
    asyncio.run(zip_cracker.run_zip_cracker(
        extracted_dir, pattern, [], provenance=provenance.for_plugin("zip_cracker"),
    ))
    artifacts = provenance.snapshot().artifacts
    archive, = [item for item in artifacts if item.path.endswith("/payload.zip")]
    member, = [item for item in artifacts if item.plugin_id == "zip_cracker"]
    sibling, = [item for item in artifacts if item.path == "binwalk/sibling-output/data"]
    assert sibling.plugin_id == "binwalk" and sibling.sha256 == digest(b"additional native output")
    assert not any(item.path == "binwalk/original" for item in artifacts)
    assert archive.parent is None
    assert archive.sha256 == digest((extracted_dir / "payload.zip").read_bytes())
    assert member.parent is not None and member.parent.kind == "artifact"
    assert member.parent.path == archive.path
    assert member.parent.sha256 == archive.sha256
    assert member.sha256 == digest(b"payload") and member.size_bytes == 7


@pytest.mark.asyncio
async def test_native_payload_replacement_after_tool_completion(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "target.jpg"
    target.write_bytes(b"\xff\xd8\xff\xe0" + b"\0" * 16)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    tracker = ProvenanceRecorder(workspace, target, hash_target(target, threading.Event()))
    original_validator = outguess.validate_extracted_payload

    async def native(command, *_args, **_kwargs):
        Path(command[-1]).write_bytes(b"FLAG{observed_by_tool}")
        return 0, "", "", 0.0, False

    def replace_after_validation(path, pattern):
        result = original_validator(path, pattern)
        replacement = path.with_name("replacement")
        replacement.write_bytes(b"unrelated bytes")
        replacement.replace(path)
        return result

    monkeypatch.setattr(outguess, "is_tool_available", lambda _name: True)
    monkeypatch.setattr(outguess, "async_run_command", native)
    monkeypatch.setattr(outguess, "validate_extracted_payload", replace_after_validation)
    result = await outguess.run_outguess(
        target, re.compile(r"FLAG\{[^}]+\}"), provenance=tracker.for_plugin("outguess_empty"),
    )
    assert result.extraction_succeeded
    assert result.flags_found == ["FLAG{observed_by_tool}"]
    item, = tracker.snapshot().artifacts
    assert item.status == "changed" and item.sha256 is None and item.size_bytes is None
