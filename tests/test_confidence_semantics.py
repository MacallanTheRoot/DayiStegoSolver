"""Exercise reporting classifications without contacting a submission service."""

import base64
import hashlib
import json
import logging
import re
from importlib.resources import files
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from jsonschema import Draft202012Validator

from dayi.image_analysis import ImageSource, OCRFinding, OCRVariant
from dayi.integrations import DeliveryResult, IntegrationManager
from dayi.persona import PlainTerminalUI
from dayi.reporter import (
    FlagConfidence, FlagEvidence, ScanReport, ToolResult, collect_flag_confidence,
    collect_ocr_evidence, write_json_report,
)
from dayi.runner import DayiRunner
from dayi.tools import ocr_scanner
from dayi.tools._plugin import PluginContext, PluginPhase, PluginRegistry, ToolPlugin


PATTERN = re.compile(r"FLAG\{[a-z_]+\}")
DIRECT = "FLAG{direct}"
REPAIRED = "FLAG{repaired}"
ENCODED_HINT = "FLAG{artifact_only}"


def _repair_finding(source: str = "target") -> OCRFinding:
    return OCRFinding(
        "FLAG{repaired }", "FLAG{repaired }", "confirmed", 92.0, source,
        OCRVariant("repair"), flags_found=(REPAIRED,),
        flag_decoder_chains=((REPAIRED, ("ocr-repair",)),),
    )


def test_displayed_ocr_variant_has_its_own_confidence(tmp_path: Path) -> None:
    exact = OCRFinding(
        REPAIRED, REPAIRED, "confirmed", 75.0, "target", OCRVariant("exact"),
        flags_found=(REPAIRED,), flag_decoder_chains=((REPAIRED, ()),),
    )
    raw = [exact, _repair_finding()]
    displayed = ocr_scanner._deduplicate(raw)
    finding, = displayed
    assert finding.variant.name == "repair"
    assert finding.decoder_chain_for(REPAIRED) == ()  # Legacy group-level chain.
    result = ToolResult(
        "ocr_scanner", [], 0, "", "", [REPAIRED], 0.0,
        ocr_findings=displayed, ocr_flag_evidence=collect_ocr_evidence("ocr_scanner", raw),
    )
    report = ScanReport("image", "FLAG", None, "start", "finish", [REPAIRED], [result])
    report.flag_confidence = collect_flag_confidence([result], report.all_flags)
    path = tmp_path / "report.json"
    write_json_report(report, path)
    data = json.loads(path.read_bytes())
    schema = json.loads(files("dayi").joinpath("schemas", "report-v3.json").read_bytes())
    Draft202012Validator(schema).validate(data)
    serialized = data["tool_results"][0]["ocr_findings"][0]
    assert serialized["normalized_confidence"] == "likely"
    assert serialized["variant_flag_decoder_chains"] == [
        {"flag": REPAIRED, "decoder_chain": ["ocr-repair"]},
    ]
    aggregate = data["flag_confidence"][REPAIRED]
    assert aggregate["normalized_confidence"] == "confirmed"
    assert {item["source"] for item in aggregate["evidence"]} == {"ocr:target:exact", "ocr:target:repair"}


@pytest.mark.parametrize("independent_extraction", [False, True])
def test_partial_ocr_metadata_preserves_mixed_evidence(independent_extraction: bool) -> None:
    sources = {"ocr:target:repair>ocr-repair": [REPAIRED]}
    if independent_extraction:
        sources["extracted.txt"] = [REPAIRED]
    result = ToolResult(
        "mixed", [], 0, "", "", [DIRECT, REPAIRED], 0.0,
        extracted_flags=sources, ocr_findings=[_repair_finding()],
        ocr_flag_evidence={DIRECT: [FlagEvidence("mixed", "image", "ocr", "confirmed", "confirmed")]},
    )
    report = collect_flag_confidence([result], [DIRECT, REPAIRED])
    evidence = report[REPAIRED].evidence
    assert [item.decoder_chain for item in evidence if item.kind == "ocr"] == [("ocr-repair",)]
    assert [item.source for item in evidence if item.kind == "pattern_match"] == (
        ["extracted.txt"] if independent_extraction else []
    )
    assert report[REPAIRED].normalized_confidence == ("confirmed" if independent_extraction else "likely")
    # A complete explicit map must keep independent extracted matches too.
    result.ocr_flag_evidence[REPAIRED] = collect_ocr_evidence("mixed", result.ocr_findings)[REPAIRED]
    assert collect_flag_confidence([result], [DIRECT, REPAIRED]) == report


@pytest.mark.asyncio
async def test_classified_terminal_source_stays_on_one_line(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    target = tmp_path / "image"
    target.write_bytes(b"synthetic")
    name = "line\nbreak.png"

    async def run(_context: PluginContext) -> ToolResult:
        return ToolResult("ocr_scanner", [], 0, "", "", [REPAIRED], 0.0, ocr_findings=[_repair_finding(name)])

    caplog.set_level(logging.INFO, logger="dayi")
    runner = DayiRunner(
        target, PATTERN, ui=PlainTerminalUI(),
        registry=PluginRegistry((ToolPlugin("ocr_scanner", PluginPhase.CONCURRENT, 1, run),)),
    )
    report = await runner.run_all()
    assert report.flag_confidence is not None
    assert report.flag_confidence[REPAIRED].evidence[0].source == f"ocr:{name}:repair"
    line, = [line for line in caplog.messages if REPAIRED in line and "[likely]" in line]
    assert "\n" not in line
    assert r"line\nbreak.png" in line


def test_v3_accepts_label_preserved_from_ocr_producer(tmp_path: Path) -> None:
    evidence = FlagEvidence("ocr", "image", "ocr", "unrated", "possible")
    report = ScanReport("image", "FLAG", None, "start", "finish", [REPAIRED], [])
    report.flag_confidence = {REPAIRED: FlagConfidence("possible", (evidence,))}
    path = tmp_path / "report.json"
    write_json_report(report, path)
    schema = json.loads(files("dayi").joinpath("schemas", "report-v3.json").read_bytes())
    data = json.loads(path.read_bytes())
    Draft202012Validator(schema).validate(data)
    assert data["flag_confidence"][REPAIRED]["evidence"][0]["raw_confidence"] == "unrated"


@pytest.mark.asyncio
@pytest.mark.parametrize("exact_ocr_duplicate", [False, True])
@pytest.mark.parametrize("full_scan", [False, True])
async def test_report_and_submission_keep_distinct_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
    exact_ocr_duplicate: bool, full_scan: bool,
) -> None:
    target = tmp_path / "input"
    target.write_text(DIRECT, encoding="ascii")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    source = ImageSource(target, "target", "PNG", len(DIRECT), digest)

    def observation(text: str, variant: str) -> OCRFinding:
        flags, chains = ocr_scanner._analyze_ocr_text(text, PATTERN)
        return OCRFinding(
            text, text, "confirmed", 80.0, "target", OCRVariant(variant),
            flags_found=flags, flag_decoder_chains=tuple(chains.items()),
        )

    repair = observation("FLAG[repaired]", "repair")
    raw = [repair, observation("FLAG[direct]", "repair"), repair]
    if exact_ocr_duplicate:
        raw.append(observation(REPAIRED, "verbatim"))
    monkeypatch.setattr(ocr_scanner, "discover_images", lambda *args, **kwargs: (source,))
    monkeypatch.setattr(ocr_scanner, "_load_ocr_dependencies", lambda: SimpleNamespace(pytesseract=object()))
    monkeypatch.setattr(ocr_scanner, "_probe_ocr_languages", AsyncMock(return_value={"eng"}))
    monkeypatch.setattr(ocr_scanner.shutil, "which", lambda _: "/mock/tesseract")
    monkeypatch.setattr(ocr_scanner, "_process_image_sync", lambda *args, **kwargs: (raw, len(raw), 50, False))

    async def plain(context: PluginContext) -> ToolResult:
        with context.target.open(encoding="ascii") as stream:
            exact = context.flag_pattern.search(stream.read())
        assert exact is not None
        artifact = base64.b64encode(ENCODED_HINT.encode()).decode()
        return ToolResult("strings", [], 0, artifact, "", [exact.group(0)], 0.0)

    async def ocr(context: PluginContext) -> ToolResult:
        return await ocr_scanner.run_ocr_scanner(context.target, context.workspace, context.flag_pattern)

    integration = IntegrationManager(ctfd_url="https://ctfd.invalid", ctfd_token="fake", challenge_id=1)
    send = AsyncMock(return_value=DeliveryResult("ctfd", True, True, 200, None))
    monkeypatch.setattr(integration, "_send_ctfd_aiohttp", send)
    monkeypatch.setattr(integration, "_send_ctfd_urllib", send)
    caplog.set_level(logging.INFO, logger="dayi")
    runner = DayiRunner(
        target, PATTERN, full_scan=full_scan, ui=PlainTerminalUI(), integration=integration,
        registry=PluginRegistry((
            ToolPlugin("strings", PluginPhase.CONCURRENT if full_scan else PluginPhase.ARCHIVE, 1, plain),
            ToolPlugin("ocr_scanner", PluginPhase.ARCHIVE if full_scan else PluginPhase.CONCURRENT, 2, ocr),
        )),
    )
    report = await runner.run_all()
    await integration.drain()
    path = tmp_path / "report.json"
    write_json_report(report, path)
    payload = json.loads(path.read_text())
    assert payload["schema_version"] == 3
    schema = json.loads(files("dayi").joinpath("schemas", "report-v3.json").read_text())
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(payload)
    assert payload["artifact_provenance"] == {"artifacts": [], "incomplete_plugins": []}
    assert payload["meta"]["target_integrity"]["sha256"] == digest
    assert payload["full_scan"] is full_scan
    assert set(payload["all_flags_found"]) == {DIRECT, REPAIRED}
    assert {call.args[0] for call in send.await_args_list} == {DIRECT, REPAIRED}
    assert send.await_count == 2

    flags = payload["flag_confidence"]
    if not full_scan:
        assert payload["scan_status"] == "early_stopped"
        assert payload["plugins_not_run"] == [{"plugin_id": "strings", "reason": "not_started_early_stop"}]
        assert flags[DIRECT]["normalized_confidence"] == "likely"
        return
    assert flags[DIRECT]["normalized_confidence"] == "confirmed"
    assert {item["normalized_confidence"] for item in flags[DIRECT]["evidence"]} == {"confirmed", "likely"}
    assert flags[REPAIRED]["normalized_confidence"] == ("confirmed" if exact_ocr_duplicate else "likely")
    repaired = next(item for item in flags[REPAIRED]["evidence"] if item["decoder_chain"])
    assert len(flags[REPAIRED]["evidence"]) == (2 if exact_ocr_duplicate else 1)
    assert repaired["source"] == "ocr:target:repair"
    assert repaired["raw_confidence"] == "confirmed"
    assert repaired["normalized_confidence"] == "likely"
    assert repaired["decoder_chain"] == ["ocr-repair"]
    preview = next(item for item in payload["artifacts_found"] if item["decoded_preview"] == ENCODED_HINT)
    assert preview["source"] == "strings/stdout"
    assert preview["normalized_confidence"] == "possible"
    assert any(DIRECT in line and "[confirmed]" in line for line in caplog.messages)
    assert any(REPAIRED in line and ("[confirmed]" if exact_ocr_duplicate else "[likely]") in line
               for line in caplog.messages)
    if not exact_ocr_duplicate:
        assert any(REPAIRED in line and "ocr:target:repair>ocr-repair" in line for line in caplog.messages)
    assert any("strings/stdout" in line and "[possible]" in line for line in caplog.messages)


def test_source_mapping() -> None:
    from dayi.reporter import normalize_confidence

    for source in ("document", "ocr", "qr"):
        for raw, normalized in (
            ("confirmed", "confirmed"), ("high", "likely"), ("medium", "likely"), ("low", "possible"),
        ):
            assert normalize_confidence(source, raw) == normalized
    for raw, normalized in (("high", "likely"), ("medium", "likely"), ("low", "possible"), ("none", "possible")):
        assert normalize_confidence("extraction", raw) == normalized
    assert normalize_confidence("ocr", "confirmed", ("ocr-repair",)) == "likely"
    assert normalize_confidence("artifact", None) == "possible"
