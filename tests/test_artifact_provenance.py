"""Exercise materialized provenance with harmless local files."""

import asyncio
import base64
import hashlib
import json
import os
import re
import threading
import zipfile
from importlib import import_module
from importlib.resources import files
from pathlib import Path
from types import SimpleNamespace

import pytest

from dayi import provenance as provenance_module, runner
from dayi.cancellation import WorkCancelled
from dayi.document import DocumentAnalysis, DocumentType
from dayi.document.model import ExtractedDocumentArtifact
from dayi.forensics import file_identity, hash_target
from dayi.image_analysis import ImageSource
from dayi.provenance import ProvenanceRecorder
from dayi.reporter import ToolResult, write_json_report
from dayi.runner import DayiRunner
from dayi.tools import binwalk, document_stego_scanner, outguess, qr_scanner, steghide, zip_cracker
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


@pytest.mark.skipif(not Path("/proc/self/fd").is_dir(), reason="needs Linux descriptor inventory")
def test_regular_file_replaced_by_directory_does_not_leak_descriptor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    provenance = recorder(tmp_path)
    output = provenance.workspace / "payload"
    output.touch()
    original = provenance._reserve

    def swap(plugin, size):
        output.unlink()
        output.mkdir()
        return original(plugin, size)

    monkeypatch.setattr(provenance, "_reserve", swap)
    before = os.listdir("/proc/self/fd")
    provenance.for_plugin("producer").record(output, "test")
    item, = provenance.snapshot().artifacts
    assert item.sha256 is None
    assert sorted(os.listdir("/proc/self/fd")) == sorted(before)


def test_default_workspace_uses_canonical_temp_ancestor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = tmp_path / "real"
    real.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    monkeypatch.setattr(runner.tempfile, "gettempdir", lambda: str(alias))
    monkeypatch.setattr(runner.tempfile, "tempdir", str(alias))
    workspace = runner._create_scan_workspace(None)
    assert workspace.parent == real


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
        registry=PluginRegistry((ToolPlugin("Vendor.Extract", PluginPhase.CONCURRENT, 1, extract),)),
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
        "plugin_id": "Vendor.Extract", "method": "synthetic", "status": "observed",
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
async def test_binwalk_discovery_limit_marks_provenance_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    tracker = recorder(tmp_path)
    workspace = tracker.workspace / "binwalk"

    async def native(*_args, **_kwargs):
        for name in ("first", "second"):
            (workspace / name).mkdir()
            (workspace / name / "data").write_bytes(b"synthetic")
        return 0, "", "", 0.0, False

    monkeypatch.setattr(binwalk, "is_tool_available", lambda _: True)
    monkeypatch.setattr(binwalk, "async_run_command", native)
    monkeypatch.setattr(binwalk, "MAX_DISCOVERY_ENTRIES", 1)
    with pytest.raises(ValueError, match="binwalk extraction entry limit exceeded"):
        await binwalk.run_binwalk(
            tracker.target, re.compile("FLAG"), workspace=workspace,
            provenance=tracker.for_plugin("binwalk"),
        )
    assert tracker.snapshot().artifacts == ()
    assert tracker.snapshot().incomplete_plugins == ("binwalk",)
    assert (workspace / "first" / "data").read_bytes() == b"synthetic"


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", ["complete", "changed", "cancelled", "same_digest"])
async def test_document_analyzes_embedded_files_before_provenance_hashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str,
) -> None:
    from dayi.tools import exiftool, strings

    tracker = recorder(tmp_path)
    same_digest = outcome == "same_digest"
    first = tracker.workspace / "first.zip"
    second = tracker.workspace / ("second.zip" if same_digest else "second.bin")
    first.write_bytes(b"synthetic archive")
    second.write_bytes(first.read_bytes() if same_digest else b"synthetic second member")
    hashes = {path: digest(path.read_bytes()) for path in (first, second)}
    members = tuple(
        ExtractedDocumentArtifact(
            f"word/embeddings/{path.name}", path, kind, path.stat().st_size,
            hashes[path], 0, method="synthetic_extract",
            parent_path=tracker.target, parent_identity=file_identity(tracker.target.stat()),
            identity=file_identity(path.stat()),
        )
        for path, kind in ((first, "ZIP"), (second, "ZIP" if same_digest else "BIN"))
    )
    analyzers_done = threading.Event()
    child_bytes = b"FLAG{embedded_binwalk}"
    pattern = re.compile(r"FLAG\{[^}]+\}")

    async def analyze(*_args):
        return DocumentAnalysis("DOCX", (), members, (), (), len(members), sum(member.size for member in members))

    async def native(command, *_args, **_kwargs):
        workspace = Path(command[command.index("-C") + 1])
        output = workspace / f"_{Path(command[-1]).name}.extracted"
        output.mkdir()
        (output / "native-child").write_bytes(child_bytes)
        return 0, "", "", 0.0, False

    async def embedded(path, _pattern, _timeout):
        flags = []
        if path == second:
            if outcome == "cancelled":
                raise asyncio.CancelledError
            if outcome == "changed":
                second.write_bytes(b"replaced while being analyzed")
            analyzers_done.set()
            flags = ["FLAG{later_analyzer}"]
        return ToolResult("test", [], 0, "", "", flags, 0.0)

    original_hash = tracker._hash

    def observe(*args, **kwargs):
        assert analyzers_done.is_set()
        return original_hash(*args, **kwargs)

    monkeypatch.setattr(document_stego_scanner, "detect_document_type", lambda _path: DocumentType.DOCX)
    monkeypatch.setattr(document_stego_scanner, "_await_analysis", analyze)
    monkeypatch.setattr(exiftool, "run_exiftool", embedded)
    monkeypatch.setattr(strings, "run_strings", embedded)
    monkeypatch.setattr(binwalk, "is_tool_available", lambda _: True)
    monkeypatch.setattr(binwalk, "async_run_command", native)
    monkeypatch.setattr(tracker, "_hash", observe)
    task = document_stego_scanner.run_document_stego(
        tracker.target, tracker.workspace, pattern, provenance=tracker.for_plugin("document"),
    )
    if outcome == "cancelled":
        with pytest.raises(asyncio.CancelledError):
            await task
        assert tracker.snapshot().artifacts == ()
        assert tracker.snapshot().incomplete_plugins == ("document",)
        return
    result = await task
    observed_flags = {flag for flags in result.extracted_flags.values() for flag in flags}
    assert observed_flags == {"FLAG{embedded_binwalk}", "FLAG{later_analyzer}"}
    observations = tracker.snapshot().artifacts
    native_observations = [item for item in observations if item.method == "binwalk_recursive_extraction"]
    assert len(native_observations) == (2 if same_digest else 1)
    assert len({Path(item.path).parent.parent for item in native_observations}) == len(native_observations)
    assert all(Path(item.path).name == "native-child" for item in native_observations)
    recorded = {Path(item.path).name: item for item in observations}
    assert recorded["first.zip"].sha256 == hashes[first]
    first_parent = recorded["first.zip"].parent
    assert first_parent is not None and first_parent.sha256 == digest(tracker.target.read_bytes())
    assert recorded["native-child"].sha256 == digest(child_bytes)
    assert recorded["native-child"].parent is None
    if outcome == "changed":
        assert recorded[second.name].status == "changed"
        assert recorded[second.name].sha256 is None
    else:
        assert recorded[second.name].sha256 == hashes[second]
    # Recursive binwalk cannot establish the immediate parent of its child.
    assert tracker.snapshot().incomplete_plugins == ("document",)


@pytest.mark.asyncio
async def test_qr_provenance_does_not_spend_the_recursive_analysis_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dayi.tools import exiftool, lsb, zsteg

    tracker = recorder(tmp_path)
    source_bytes = tracker.target.read_bytes()
    nested = b"\x89PNG\r\n\x1a\nsynthetic image"
    payload = b"data:image/png;base64," + base64.b64encode(nested)
    source = ImageSource(tracker.target, "target", "PNG", len(source_bytes), digest(source_bytes))
    clock = SimpleNamespace(seconds=0.0)
    original_hash = tracker._hash

    def spend_time(*args, **kwargs):
        clock.seconds += 2.0
        return original_hash(*args, **kwargs)

    async def inspect(_path):
        pass

    async def decode(path, *_args, **_kwargs):
        output = payload if path == tracker.target else b"FLAG{recursive_qr}"
        return [("original", qr_scanner._DecodedSymbol(output))]

    async def follow_up(*_args):
        return ToolResult("test", [], 0, "", "", ["FLAG{follow_up}"], 0.0)

    monkeypatch.setattr(qr_scanner, "time", SimpleNamespace(monotonic=lambda: clock.seconds))
    monkeypatch.setattr(qr_scanner, "discover_images", lambda *_args, **_kwargs: (source,))
    monkeypatch.setattr(qr_scanner, "_inspect_dimensions", inspect)
    monkeypatch.setattr(qr_scanner, "_decode_native_isolated", decode)
    monkeypatch.setattr(exiftool, "run_exiftool", follow_up)
    monkeypatch.setattr(lsb, "run_lsb", follow_up)
    monkeypatch.setattr(zsteg, "run_zsteg", follow_up)
    monkeypatch.setattr(tracker, "_hash", spend_time)
    result = await qr_scanner.run_qr_scanner(
        tracker.target, tracker.workspace, re.compile(r"FLAG\{[^}]+\}"), timeout=1.0,
        backend=qr_scanner.QRBackend("opencv", None), provenance=tracker.for_plugin("qr_scanner"),
    )
    assert result.flags_found == ["FLAG{recursive_qr}", "FLAG{follow_up}"]
    assert result.elapsed_seconds >= 2.0 and not result.timed_out
    artifact, = tracker.snapshot().artifacts
    assert artifact.sha256 == digest(nested) and artifact.size_bytes == len(nested)
    assert artifact.parent is not None and artifact.parent.sha256 == digest(source_bytes)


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


@pytest.mark.asyncio
@pytest.mark.parametrize("tool,timeout_stage", [
    ("steghide", "password"), ("outguess", "baseline"), ("outguess", "password"),
    ("steghide", None), ("outguess", None),
])
async def test_passphrase_timeout_and_wrong_password_have_distinct_provenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tool: str, timeout_stage: str | None,
) -> None:
    tracker = recorder(tmp_path)
    tracker.target.write_bytes(b"\xff\xd8\xff\xe0" + b"\0" * 16)
    module = steghide if tool == "steghide" else outguess

    async def native(command, *_args, **_kwargs):
        baseline = tool == "outguess" and Path(command[-1]).name == "known_invalid_baseline.bin"
        stage = "baseline" if baseline else "password"
        if stage == timeout_stage:
            return None, "", "", 0.0, True
        if baseline:
            Path(command[-1]).write_bytes(b"baseline bytes")
            return 0, "", "", 0.0, False
        return 1, "", "", 0.0, False

    monkeypatch.setattr(module, "is_tool_available", lambda _command: True)
    monkeypatch.setattr(module, "async_run_command", native)
    run = steghide.run_steghide_bruteforce if tool == "steghide" else outguess.run_outguess_bruteforce
    await run(tracker.target, re.compile("FLAG"), wordlist_data=["synthetic"], provenance=tracker.for_plugin(tool))
    assert tracker.snapshot().incomplete_plugins == ((tool,) if timeout_stage else ())


@pytest.mark.asyncio
async def test_document_extraction_error_marks_provenance_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    tracker = recorder(tmp_path)

    async def partial(*_args):
        return DocumentAnalysis("DOCX", (), (), ("synthetic unreadable member",), (), 2, 12)

    monkeypatch.setattr(document_stego_scanner, "detect_document_type", lambda _path: DocumentType.DOCX)
    monkeypatch.setattr(document_stego_scanner, "_await_analysis", partial)
    await document_stego_scanner.run_document_stego(
        tracker.target, tracker.workspace, re.compile("FLAG"), provenance=tracker.for_plugin("document"),
    )
    assert tracker.snapshot().incomplete_plugins == ("document",)


@pytest.mark.asyncio
async def test_zip_keeps_prior_member_on_partial_extraction_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    tracker = recorder(tmp_path)
    archive = tracker.workspace / "nested.zip"
    with zipfile.ZipFile(archive, "w") as package:
        package.writestr("first.txt", "ordinary")
        package.writestr("blocked/second.txt", "ordinary")
    original = zip_cracker._safe_member_path
    count = 0

    def fail_on_extraction(name):
        nonlocal count
        if name == "blocked/second.txt":
            count += 1
            if count > 1:
                raise OSError("synthetic extraction write failure")
        return original(name)

    monkeypatch.setattr(zip_cracker, "_safe_member_path", fail_on_extraction)
    result = await zip_cracker.run_zip_cracker(
        tracker.workspace, re.compile("FLAG"), [], provenance=tracker.for_plugin("zip"),
    )
    assert result.return_code == 1
    artifact, = tracker.snapshot().artifacts
    assert artifact.path.endswith("/first.txt") and artifact.sha256 == digest(b"ordinary")
    assert tracker.snapshot().incomplete_plugins == ("zip",)


@pytest.mark.asyncio
async def test_zip_flag_analysis_runs_before_provenance_hashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    tracker = recorder(tmp_path)
    with zipfile.ZipFile(tracker.workspace / "nested.zip", "w") as package:
        package.writestr("first.txt", "FLAG{ordinary}")
    original = tracker._hash
    scanned = threading.Event()
    scan_directory = zip_cracker.scan_directory

    def scan(*args, **kwargs):
        scanned.set()
        return scan_directory(*args, **kwargs)

    def hash_file(*args, **kwargs):
        assert scanned.is_set()
        return original(*args, **kwargs)

    monkeypatch.setattr(zip_cracker, "scan_directory", scan)
    monkeypatch.setattr(tracker, "_hash", hash_file)
    result = await zip_cracker.run_zip_cracker(
        tracker.workspace, re.compile(r"FLAG\{[^}]+\}"), [], provenance=tracker.for_plugin("zip"),
    )
    assert result.flags_found == ["FLAG{ordinary}"]
    artifact, = tracker.snapshot().artifacts
    assert artifact.sha256 == digest(b"FLAG{ordinary}")


@pytest.mark.asyncio
async def test_zip_solver_deadline_is_visible_without_waiting_for_outer_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    tracker = recorder(tmp_path)
    with zipfile.ZipFile(tracker.workspace / "nested.zip", "w") as package:
        package.writestr("first.txt", "ordinary")

    def deadline_expired(*_args):
        raise zip_cracker.ArchiveCrackingCancelled

    monkeypatch.setattr(zip_cracker, "_extract_safely", deadline_expired)
    result = await zip_cracker.run_zip_cracker(
        tracker.workspace, re.compile("FLAG"), [], provenance=tracker.for_plugin("zip"),
    )
    assert result.timed_out and not result.skipped
    assert tracker.snapshot().incomplete_plugins == ("zip",)
