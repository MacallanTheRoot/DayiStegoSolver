"""Validate actual JSON scan reports with the packaged report schemas."""
import asyncio
import hashlib
import json
import os
import re
from importlib.resources import files
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from jsonschema import Draft202012Validator

from dayi import __version__, cli
from dayi.document.model import DocumentFinding
from dayi.forensics import ToolVersion
from dayi.image_analysis import OCRFinding, OCRVariant, QRFinding
from dayi.persona import TerminalUI
from dayi.provenance import ProvenanceObservations
from dayi.reporter import ScanReport, ToolResult, write_json_report
from dayi.runner import DayiRunner
from dayi.safe_output import UnsafeOutputPathError, write_output_text
from dayi.scanner import AnalysisLimit, ArtifactFinding
from dayi.tools._plugin import PluginContext, PluginPhase, PluginRegistry, ToolPlugin


FLAG = "FLAG{synthetic}"
SECOND = 'FLAG{ikinci_"quoted"}'
PATTERN = re.compile(r"FLAG\{[^}]+\}")


def _schema_validator(version: int) -> Draft202012Validator:
    schema = json.loads(
        files("dayi").joinpath("schemas", f"report-v{version}.json").read_text(encoding="utf-8")
    )
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


@pytest.fixture(scope="module")
def validator() -> Draft202012Validator:
    return _schema_validator(1)


@pytest.fixture(scope="module")
def v3_validator() -> Draft202012Validator:
    return _schema_validator(3)


def _serialize(report: ScanReport, path: Path) -> dict[str, Any]:
    write_json_report(report, path)
    return json.loads(path.read_text(encoding="utf-8"))


def _manual() -> ScanReport:
    return ScanReport("legacy.txt", "FLAG", None, "start", "finish", [], [])


def _runner(target: Path, *plugins: ToolPlugin, full_scan: bool = False) -> DayiRunner:
    return DayiRunner(
        target, PATTERN, registry=PluginRegistry(plugins),
        ui=TerminalUI(), full_scan=full_scan,
    )


def _plugin(
    plugin_id: str, result: ToolResult, *, phase: PluginPhase = PluginPhase.CONCURRENT,
    priority: int = 10,
) -> ToolPlugin:
    async def run(_context: PluginContext) -> ToolResult:
        return result

    return ToolPlugin(plugin_id, phase, priority, run)


def test_versioning_preserves_legacy_values(tmp_path: Path) -> None:
    data = _serialize(_manual(), tmp_path / "legacy.json")
    assert data.pop("schema_version") == 1
    assert data.pop("full_scan") is None
    assert data == {
        "meta": {
            "tool": f"Dayı Stego Solver v{__version__}",
            "target_file": "legacy.txt",
            "flag_pattern": "FLAG",
            "flag_pattern_source": "user",
            "wordlist": None,
            "started_at": "start",
            "finished_at": "finish",
        },
        "all_flags_found": [],
        "flag_attribution": {},
        "artifacts_found": [],
        "retained_workspace": None,
        "scan_status": None,
        "plugins_not_run": None,
        "analysis_limits": [],
        "tool_results": [],
    }


def test_untracked_report_and_packaged_schema(tmp_path: Path, validator: Draft202012Validator) -> None:
    validator.validate(_serialize(_manual(), tmp_path / "untracked.json"))
    original = files("dayi").joinpath("schemas", "report-v1.json").read_bytes()
    assert hashlib.sha256(original).hexdigest() == "dbcc1d4911be848beb390a8a4c3cc41edc476984e4b91de6cfdf8be62b90bc12"


def test_legacy_provenance_report_retains_v2_contract(tmp_path: Path) -> None:
    report = _manual()
    report.artifact_provenance = ProvenanceObservations()
    report.all_artifacts = [ArtifactFinding("base64", "YQ==", "synthetic", "a")]
    data = _serialize(report, tmp_path / "legacy-v2.json")
    assert data["schema_version"] == 2
    assert "flag_confidence" not in data
    assert data["artifacts_found"] == [
        {"type": "base64", "preview": "YQ==", "source": "synthetic", "decoded_preview": "a"},
    ]
    _schema_validator(2).validate(data)
    original = files("dayi").joinpath("schemas", "report-v2.json").read_bytes()
    assert hashlib.sha256(original).hexdigest() == "f0f2c75ab81557e576f7edb12ccfddc6fd0183cbb0b8ba09575c3d983d1f1772"


@pytest.mark.parametrize("full_scan", [False, True])
def test_mode_snapshot_and_early_stop(
    tmp_path: Path, v3_validator: Draft202012Validator, full_scan: bool,
) -> None:
    target = tmp_path / "input"
    contents = FLAG.encode()
    target.write_bytes(contents)

    async def winner(_context: PluginContext) -> ToolResult:
        runner.full_scan = not full_scan
        return ToolResult("first_source", [], 0, "", "", [FLAG], 0.02)

    runner = _runner(
        target,
        ToolPlugin("first_plugin", PluginPhase.CONCURRENT, 10, winner),
        _plugin(
            "archive_plugin", ToolResult("archive_source", [], 0, "", "", [FLAG, SECOND], 0.02),
            phase=PluginPhase.ARCHIVE,
        ),
        full_scan=full_scan,
    )
    data = _serialize(asyncio.run(runner.run_all()), tmp_path / "scan.json")
    v3_validator.validate(data)
    assert data["full_scan"] is full_scan
    assert data["meta"]["target_integrity"] == {
        "scope": "pre_scan_path_observation", "status": "metadata_unchanged",
        "sha256": hashlib.sha256(contents).hexdigest(), "size_bytes": len(contents),
    }
    assert "tool_versions" not in data["meta"]
    assert data["analysis_limits"] == []
    assert data["all_flags_found"] == ([FLAG, SECOND] if full_scan else [FLAG])
    assert data["scan_status"] == ("completed" if full_scan else "early_stopped")
    if full_scan:
        assert data["flag_attribution"] == {FLAG: ["first_source", "archive_source"], SECOND: ["archive_source"]}
        assert data["plugins_not_run"] == []
    else:
        assert data["plugins_not_run"] == [
            {"plugin_id": "archive_plugin", "reason": "not_started_early_stop"},
        ]


def test_completed_no_flag_with_unrun_skipped_error_and_timeout(
    tmp_path: Path, v3_validator: Draft202012Validator,
) -> None:
    target = tmp_path / "input"
    target.write_bytes(b"plain synthetic note")

    async def crash(_context: PluginContext) -> ToolResult:
        raise RuntimeError("synthetic failure")

    timeout = ToolResult("timeout_label", [], None, "", "", [], 0.125, timed_out=True)
    timeout.analysis_limits = [
        AnalysisLimit("subprocess_stdout", "subprocess_output_limit", "partial", 1024, "bytes", count=2),
    ]
    skip = ToolResult("skip_label", [], None, "", "", [], 0, skipped=True, skip_reason="optional dependency absent")
    runner = _runner(
        target,
        ToolPlugin("crash_id", PluginPhase.CONCURRENT, 10, crash),
        _plugin("timeout_id", timeout, priority=20),
        _plugin("skip_id", skip, priority=30),
        ToolPlugin(
            "needs_words", PluginPhase.ARCHIVE, 10, crash,
            requires_wordlist=True,
        ),
    )
    data = _serialize(asyncio.run(runner.run_all()), tmp_path / "outcomes.json")
    v3_validator.validate(data)
    assert data["scan_status"] == "completed"
    assert data["all_flags_found"] == []
    assert data["flag_attribution"] == {}
    assert data["plugins_not_run"] == [{"plugin_id": "needs_words", "reason": "wordlist_missing"}]
    results = {result["tool"]: result for result in data["tool_results"]}
    assert results["crash_id"]["error"] is True
    assert results["timeout_label"]["timed_out"] is True
    assert results["timeout_label"]["return_code"] is None
    assert results["skip_label"]["skipped"] is True
    assert results["skip_label"]["skip_reason"] == "optional dependency absent"
    assert "plugin_id" not in results["timeout_label"]
    assert data["analysis_limits"] == [{
        "tool": "timeout_label", "source": "subprocess_stdout", "reason": "subprocess_output_limit",
        "action": "partial", "limit": 1024, "unit": "bytes", "observed": None, "count": 2,
    }]


@pytest.mark.asyncio
async def test_actual_partial_scan_after_cancellation(tmp_path: Path, v3_validator: Draft202012Validator) -> None:
    target = tmp_path / "input"
    target.write_bytes(FLAG.encode())
    started = asyncio.Event()

    async def pending(_context: PluginContext) -> ToolResult:
        started.set()
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    runner = _runner(
        target,
        _plugin("first", ToolResult("first", [], 0, "", "", [FLAG], 0)),
        ToolPlugin("pending", PluginPhase.ARCHIVE, 10, pending),
        full_scan=True,
    )
    task = asyncio.create_task(runner.run_all())
    await asyncio.wait_for(started.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    report = runner._last_report
    assert report is not None
    data = _serialize(report, tmp_path / "cancelled.json")
    v3_validator.validate(data)
    assert data["scan_status"] == "cancelled"
    assert data["full_scan"] is True
    assert data["all_flags_found"] == [FLAG]
    assert data["plugins_not_run"] == [{"plugin_id": "pending", "reason": "cancelled_user_cancel"}]
    assert [result["tool"] for result in data["tool_results"]] == ["first"]


def test_fatal_runner_failure_serializes_existing_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, v3_validator: Draft202012Validator,
) -> None:
    target = tmp_path / "input"
    target.touch()
    runner = _runner(target, _plugin("unreached", ToolResult("unreached", [], 0, "", "", [], 0)))

    async def fail() -> None:
        raise OSError("synthetic runner failure")

    monkeypatch.setattr(runner, "_run_concurrent_phase", fail)
    with pytest.raises(OSError, match="synthetic runner failure"):
        asyncio.run(runner.run_all())
    report = runner._last_report
    assert report is not None
    data = _serialize(report, tmp_path / "failed.json")
    v3_validator.validate(data)
    assert data["full_scan"] is False
    assert data["scan_status"] == "failed"
    assert data["plugins_not_run"] == [{"plugin_id": "unreached", "reason": "not_started_runner_failure"}]


@pytest.mark.parametrize("mutation", ["changed", "read_error"])
def test_unavailable_input_integrity(tmp_path: Path, v3_validator: Draft202012Validator, mutation: str) -> None:
    target = tmp_path / "input"
    if mutation == "changed":
        target.write_bytes(b"original")

    async def run(context: PluginContext) -> ToolResult:
        if mutation == "changed":
            context.target.write_bytes(b"synthetic replacement with different size")
        return ToolResult("synthetic", [], 0, "", "", [], 0)

    runner = _runner(target, ToolPlugin("synthetic", PluginPhase.CONCURRENT, 10, run))
    data = _serialize(asyncio.run(runner.run_all()), tmp_path / "unavailable.json")
    v3_validator.validate(data)
    assert data["meta"]["target_integrity"] == {
        "scope": "pre_scan_path_observation", "status": mutation,
        "sha256": None, "size_bytes": None,
    }


@pytest.fixture
def nested_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    target = tmp_path / "input"
    target.write_bytes(b"synthetic")
    monkeypatch.setattr("dayi.runner.scan_tool_versions", lambda *_args: {
        "strings": ToolVersion("available", "2.42-rc1"),
        "steghide": ToolVersion("unavailable"),
        "pypdf": ToolVersion("not_probed"),
    })
    result = ToolResult(
        "ocr_scanner", ["internal:fixture"], 0, '"quoted"\x00\nDayı', "", [FLAG], 0.012345,
        extracted_flags={"image": [FLAG]},
        stream_flags={"stdout": [FLAG]},
        artifacts_found=[ArtifactFinding("base64", "YQ==", "synthetic", "a")],
        document_findings=[DocumentFinding("hidden", "synthetic", "note.xml", "sample", "high")],
        ocr_findings=[
            OCRFinding(
                "text", "text", "confirmed", 86.0, "image", OCRVariant("plain"),
                bounding_boxes=((1, 2, 3, 4),), flags_found=(FLAG,),
                flag_decoder_chains=((FLAG, ("base64",)),),
            )
        ],
        qr_findings=[
            QRFinding("text", SECOND, None, "synthetic", "plain", "image", polygon=((0.0, 1.0),)),
        ],
        extraction_confidence="medium",
    )
    report = asyncio.run(_runner(target, _plugin("ocr", result), full_scan=True).run_all())
    path = tmp_path / "nested.json"
    data = _serialize(report, path)
    assert '\\u0000' in path.read_text(encoding="utf-8")
    return data


def test_nested_findings_attribution_escaping_and_versions(
    nested_report: dict[str, Any], v3_validator: Draft202012Validator,
) -> None:
    v3_validator.validate(nested_report)
    assert nested_report["flag_attribution"] == {FLAG: ["ocr:image:plain>base64"]}
    assert nested_report["meta"]["tool_versions"] == {
        "pypdf": {"status": "not_probed", "version": None},
        "steghide": {"status": "unavailable", "version": None},
        "strings": {"status": "available", "version": "2.42-rc1"},
    }
    result = nested_report["tool_results"][0]
    assert result["stdout"] == '"quoted"\x00\nDayı'
    assert result["elapsed_seconds"] == 0.012
    assert result["ocr_findings"][0]["flag_decoder_chains"] == [{"flag": FLAG, "decoder_chain": ["base64"]}]
    assert result["ocr_findings"][0]["normalized_confidence"] == "confirmed"
    assert result["document_findings"][0]["normalized_confidence"] == "likely"
    assert result["qr_findings"][0]["normalized_confidence"] == "likely"
    assert result["extraction_confidence"] == {"raw_confidence": "medium", "normalized_confidence": "likely"}


def test_schema_rejects_invalid_confidence(
    nested_report: dict[str, Any], v3_validator: Draft202012Validator,
) -> None:
    assert not _schema_validator(2).is_valid(nested_report)
    nested_report["flag_confidence"][FLAG]["normalized_confidence"] = "high"
    assert not v3_validator.is_valid(nested_report)


def test_nonfinite_image_observations_use_json_missing_values(
    tmp_path: Path, v3_validator: Draft202012Validator,
) -> None:
    target = tmp_path / "input"
    target.write_bytes(b"synthetic")
    result = ToolResult(
        "synthetic_image", [], 0, "", "", [], 0.1,
        ocr_findings=[
            OCRFinding("text", "text", "low", float("inf"), "image", OCRVariant("plain")),
        ],
        qr_findings=[
            QRFinding(
                "text", "sample", None, "synthetic", "plain", "image",
                polygon=((0.0, 1.0), (float("nan"), float("-inf"))),
            ),
        ],
    )
    report = asyncio.run(_runner(target, _plugin("image", result)).run_all())
    path = tmp_path / "nonfinite.json"
    write_json_report(report, path)

    def reject_non_json(value: str) -> None:
        pytest.fail(f"Unexpected JSON numeric constant {value}")

    data = json.loads(path.read_text(encoding="utf-8"), parse_constant=reject_non_json)
    v3_validator.validate(data)
    tool = data["tool_results"][0]
    assert tool["ocr_findings"][0]["mean_word_confidence"] is None
    assert tool["qr_findings"][0]["polygon"] == []


@pytest.mark.parametrize("existing", [False, True], ids=["new", "replacement"])
def test_nonfinite_required_number_fails_serialization(tmp_path: Path, existing: bool) -> None:
    output = tmp_path / "report.json"
    original = None
    if existing:
        write_json_report(_manual(), output)
        original = output.read_bytes()
    before = set(tmp_path.iterdir())
    report = _manual()
    report.tool_results.append(ToolResult("synthetic", [], 0, "", "", [], float("inf")))
    with patch("dayi.reporter.write_output_text", wraps=write_output_text) as publish:
        with pytest.raises(ValueError, match="Out of range float values"):
            write_json_report(report, output)
        publish.assert_not_called()
    assert set(tmp_path.iterdir()) == before
    if original is not None:
        assert output.read_bytes() == original


@pytest.mark.parametrize(("scan_exit", "existing"), [(0, False), (130, True)])
def test_json_cli_serialization_failure_preserves_exit_and_output(
    tmp_path: Path, scan_exit: int, existing: bool,
) -> None:
    output = tmp_path / "report.json"
    if existing:
        write_json_report(_manual(), output)
    before = {file.name: file.read_bytes() for file in tmp_path.iterdir()}
    report = _manual()
    report.scan_status = "cancelled" if scan_exit else "completed"
    report.tool_results.append(ToolResult("synthetic", [], 0, "", "", [], float("inf")))
    args = cli.parse_cli_args(["scan", "synthetic", "--format", "json", "--output", str(output)])
    with (
        patch("dayi.cli.setup_logger") as setup,
        patch("dayi.cli._run_analysis", new=AsyncMock(return_value=(report, scan_exit))),
    ):
        assert asyncio.run(cli.async_main(args)) == (scan_exit or 1)
        setup.return_value.error.assert_called_once()
    assert {file.name: file.read_bytes() for file in tmp_path.iterdir()} == before


@pytest.mark.parametrize("placement", ["existing", "dangling", "parent"])
def test_json_report_refuses_symlinks_without_side_effects(tmp_path: Path, placement: str) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    sentinel = real_dir / "report.json"
    sentinel.write_bytes(b"unrelated sentinel\n")
    if placement == "parent":
        link = tmp_path / "alias"
        target = real_dir
        output = link / sentinel.name
        link.symlink_to(target, target_is_directory=True)
    else:
        output = link = tmp_path / "alias.json"
        target = sentinel if placement == "existing" else real_dir / "absent.json"
        link.symlink_to(target)

    with pytest.raises(UnsafeOutputPathError):
        write_json_report(_manual(), output)

    assert link.readlink() == target
    assert sentinel.read_bytes() == b"unrelated sentinel\n"
    assert set(tmp_path.iterdir()) == {real_dir, link}
    assert set(real_dir.iterdir()) == {sentinel}


def test_replacing_hardlinked_json_report_preserves_other_link(
    tmp_path: Path, validator: Draft202012Validator,
) -> None:
    other = tmp_path / "other.json"
    write_json_report(_manual(), other)
    original = other.read_bytes()
    output = tmp_path / "report.json"
    os.link(other, output)
    report = _manual()
    report.all_flags.append(FLAG)

    result = _serialize(report, output)

    validator.validate(result)
    assert result["all_flags_found"] == [FLAG]
    assert other.read_bytes() == original
    assert not output.samefile(other)
    assert set(tmp_path.iterdir()) == {other, output}


@pytest.mark.parametrize(("path", "invalid"), [
    (("schema_version",), 1),
    (("schema_version",), True),
    (("full_scan",), "false"),
    (("scan_status",), "solved"),
    (("plugins_not_run",), [{"plugin_id": "one", "reason": "guess"}]),
    (("analysis_limits",), [{"tool": "t", "source": "s", "reason": "r", "action": "ok",
                             "limit": 10, "unit": "bytes", "observed": None, "count": 1}]),
    (("tool_results", 0, "return_code"), "0"),
    (("tool_results", 0, "timed_out"), 0),
    (("tool_results", 0, "command"), [3]),
    (("tool_results", 0, "ocr_findings", 0, "bounding_boxes"), [[1, 2, 3]]),
    (("tool_results", 0, "qr_findings", 0, "polygon"), [[0.0, 1.0, 2.0]]),
    (("tool_results", 0, "document_findings", 0, "confidence"), "guessed"),
    (("meta", "target_integrity", "scope"), "analyzed_bytes"),
    (("meta", "target_integrity", "status"), "changed"),
    (("meta", "target_integrity", "sha256"), "not-a-digest"),
    (("meta", "target_integrity", "size_bytes"), -1),
    (("meta", "tool_versions", "strings", "status"), "unknown-status"),
    (("meta", "tool_versions", "strings", "version"), "2.42\nprivate-path"),
    (("meta", "tool_versions", "strings", "version"), None),
    (("meta", "tool_versions", "pypdf", "version"), "1.2.0"),
])
def test_schema_rejects_invalid_values(
    nested_report: dict[str, Any], v3_validator: Draft202012Validator,
    path: tuple[str | int, ...], invalid: object,
) -> None:
    v3_validator.validate(nested_report)
    container: Any = nested_report
    for key in path[:-1]:
        container = container[key]
    container[path[-1]] = invalid
    assert not v3_validator.is_valid(nested_report)


def test_schema_requires_mode_and_rejects_unknown_keys(
    nested_report: dict[str, Any], v3_validator: Draft202012Validator,
) -> None:
    mode = nested_report.pop("full_scan")
    assert not v3_validator.is_valid(nested_report)
    nested_report["full_scan"] = mode
    nested_report["tool_results"][0]["guessed_state"] = "complete"
    assert not v3_validator.is_valid(nested_report)
