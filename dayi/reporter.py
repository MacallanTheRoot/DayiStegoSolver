"""
dayi/reporter.py
~~~~~~~~~~~~~~~~
Report generation for TXT, JSON, HTML and Markdown.

v3.0 Addition — export_markdown_writeup():
    Converts a ScanReport into a professional Markdown writeup by constructing
    a minimal mock CTF workspace in a temporary directory and delegating to
    the optional ctfshit writeup exporter.

    Mock workspace layout (inside a TemporaryDirectory):
        <tmpdir>/
        └── <target_stem>/
            ├── .challenge.json   ← Dayı-generated metadata
            └── notes.txt         ← Full scan findings (tools, flags, stdout)

    Library resolution:
        1. The ctfshit resolver — rich Markdown with
           category grouping, timestamps, and solve.py/notes.txt embedding.
        2. Fallback (ctfshit unavailable): a hand-written Markdown generator
           that produces a clean, concise writeup from the ScanReport directly.

    The temporary directory is always cleaned up, even on exceptions.
"""
import json
import logging
import math
import re
import shutil
import tempfile
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from dayi import __version__
from dayi.messages import message as ui_message
from dayi.ctfshit_resolver import resolve_writeup_exporter
from dayi.document.model import DocumentFinding
from dayi.extraction import ExtractionConfidence
from dayi.forensics import TargetIntegrity, ToolVersion
from dayi.image_analysis import OCRFinding, QRFinding
from dayi.provenance import ProvenanceObservations
from dayi.report_html import render_html_report
from dayi.safe_output import open_regular_file, write_output_bytes, write_output_text
from dayi.scanner import AnalysisLimit, ArtifactFinding

logger = logging.getLogger("dayi")

REPORT_SCHEMA_VERSION = 3

Confidence = Literal["confirmed", "likely", "possible"]
ConfidenceSource = Literal["pattern_match", "document", "ocr", "qr", "extraction", "artifact"]
_CONFIDENCE_RANK: dict[Confidence, int] = {"possible": 0, "likely": 1, "confirmed": 2}


class JsonReportSerializationError(ValueError):
    """The JSON encoder rejected report data before publication."""


# ---------------------------------------------------------------------------
# Data Models (plain dataclasses, zero external dependencies)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FlagEvidence:
    """A flag's classification and the source that supports it."""

    tool: str
    source: str
    kind: Literal["pattern_match", "ocr"]
    raw_confidence: str | None
    normalized_confidence: Confidence
    decoder_chain: tuple[str, ...] = ()


@dataclass(frozen=True)
class FlagConfidence:
    normalized_confidence: Confidence
    evidence: tuple[FlagEvidence, ...]


@dataclass
class ToolResult:
    """Stores the outcome of a single tool execution."""
    tool_name: str
    command: list[str]
    return_code: int | None
    stdout: str
    stderr: str
    flags_found: list[str]
    elapsed_seconds: float
    timed_out: bool = False
    skipped: bool = False
    error: bool = False
    skip_reason: str = ""
    extracted_dir: str | None = None
    extracted_flags: dict[str, list[str]] = field(default_factory=dict)
    stream_flags: dict[str, list[str]] = field(default_factory=dict)
    artifacts_found: list[ArtifactFinding] = field(default_factory=list)
    extraction_succeeded: bool = False
    document_findings: list[DocumentFinding] = field(default_factory=list)
    ocr_findings: list[OCRFinding] = field(default_factory=list)
    qr_findings: list[QRFinding] = field(default_factory=list)
    analysis_limits: list[AnalysisLimit] = field(default_factory=list)
    extraction_confidence: ExtractionConfidence | None = field(default=None, kw_only=True)
    ocr_flag_evidence: dict[str, list[FlagEvidence]] = field(default_factory=dict, kw_only=True)


@dataclass(frozen=True)
class PluginNotRun:
    """A registry plugin that has no recorded ToolResult, with a reason code."""
    plugin_id: str
    reason: str


@dataclass
class ScanReport:
    """Top-level report aggregating all tool results for a single target file.

    ``scan_status``, ``plugins_not_run``, and ``full_scan`` are filled by the runner. They are
    ``None`` on reports built without runner lifecycle tracking (for example
    manually constructed reports), meaning "not recorded", not "complete".
    """
    target_file: str
    flag_pattern: str
    wordlist: str | None
    started_at: str
    finished_at: str
    all_flags: list[str]
    tool_results: list[ToolResult]
    all_artifacts: list[ArtifactFinding] = field(default_factory=list)
    retained_workspace: str | None = None
    flag_pattern_source: str = "user"
    scan_status: str | None = None
    plugins_not_run: list[PluginNotRun] | None = None
    target_integrity: TargetIntegrity | None = None
    tool_versions: dict[str, ToolVersion] = field(default_factory=dict)
    full_scan: bool | None = None
    artifact_provenance: ProvenanceObservations | None = None
    provenance_limits: tuple[tuple[str, AnalysisLimit], ...] = ()
    flag_confidence: dict[str, FlagConfidence] | None = None


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _truncate(text: str, max_chars: int = 4096) -> str:
    """Truncate long strings for report readability."""
    if len(text) <= max_chars:
        return text
    half = max_chars // 2
    return (
        text[:half]
        + f"\n... [TRUNCATED — {len(text) - max_chars} chars omitted] ...\n"
        + text[-half:]
    )


def _markdown_inline(value: object) -> str:
    """Escape untrusted content used in Markdown prose and table-free lists."""
    text = str(value).replace("\\", "\\\\")
    return re.sub(r"([`*_{}\[\]()<>#+.!|~-])", r"\\\1", text)


def _markdown_fence(text: str) -> str:
    """Return a code fence longer than any backtick run in untrusted text."""
    longest = max((len(match.group(0)) for match in re.finditer(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


_SCAN_STATUS_LABELS = {
    "completed": "analiz hattı normal şekilde bitti "
                 "(her aracın başarılı olduğu anlamına gelmez)",
    "early_stopped": "bildirilen flag sonrası kalan analiz çalıştırılmadı; "
                     "tarama tam değil",
    "cancelled": "tarama iptal edildi; sonuçlar kısmi olabilir",
    "failed": "çalıştırıcı ölümcül bir hatayla durdu; sonuçlar kısmi olabilir",
}


def _scan_status_text(report: ScanReport) -> str:
    """Scan termination summary; flags found are reported separately."""
    if report.scan_status is None:
        return "kayıtlı değil"
    label = _SCAN_STATUS_LABELS.get(report.scan_status)
    return f"{report.scan_status} — {label}" if label else report.scan_status


def _plugins_not_run_lines(report: ScanReport, indent: str) -> list[str]:
    return [
        f"{indent}→ {item.plugin_id}: {item.reason}"
        for item in report.plugins_not_run or ()
    ]


_LIMIT_ACTION_LABELS = {
    "skipped": "atlandı",
    "partial": "kısmen analiz edildi",
    "stopped": "bütçe doldu, işlem durdu",
}
ANALYSIS_LIMITS_HEADING = "KAYNAK SINIRLARI (analiz kapsamı eksik):"
ANALYSIS_LIMITS_NOTE = (
    "Not: tarama durumundan bağımsızdır; yalnızca ölçülen sınırlar listelenir."
)


def _analysis_limits(report: ScanReport) -> list[tuple[str, AnalysisLimit]]:
    """Flatten per-result events in result order, then a stable field order."""
    return [
        (tr.tool_name, item)
        for tr in report.tool_results
        for item in sorted(
            tr.analysis_limits,
            key=lambda e: (e.source, e.reason, e.action, e.unit, e.limit),
        )
    ] + list(report.provenance_limits)


def _format_analysis_limit(tool: str, item: AnalysisLimit) -> str:
    details = [f"sınır: {item.limit} {item.unit}"]
    if item.observed is not None:
        details.append(f"gözlenen: {item.observed} {item.unit}")
    if item.count > 1:
        details.append(f"{item.count} kez")
    action = _LIMIT_ACTION_LABELS.get(item.action, item.action)
    return (
        f"{tool} / {item.source}: {item.reason} — {action} ({', '.join(details)})"
    )


def _analysis_limit_lines(report: ScanReport, indent: str) -> list[str]:
    return [
        f"{indent}→ {_format_analysis_limit(tool, item)}"
        for tool, item in _analysis_limits(report)
    ]


def _display_omitted(indent: str, omitted: int, noun: str) -> list[str]:
    """Mark report-only shortening, distinct from analysis limits."""
    if omitted <= 0:
        return []
    return [f"{indent}(+{omitted} {noun} yalnızca bu rapor görünümünde gösterilmedi)"]


def _build_flag_attribution(tool_results: list[ToolResult]) -> dict[str, list[str]]:
    """
    Build a mapping from flag string → list of tool names that found it.

    Enables the report to show "CTF{flag} ← bulan: exiftool, binwalk"
    rather than just listing flags without discovery context.

    Args:
        tool_results: All ToolResult objects from the scan.

    Returns:
        Dict mapping each unique flag to an insertion-ordered list of
        tool names that found it (first finder first).
    """
    attribution: dict[str, list[str]] = {}

    for tr in tool_results:
        attributed: list[tuple[str, str]] = [
            (flag, tr.tool_name) for flag in tr.flags_found
            if tr.tool_name not in {"ocr_scanner", "qr_scanner"}
            or not any(flag in hits for hits in tr.extracted_flags.values())
        ]
        for label, hits in tr.extracted_flags.items():
            if tr.tool_name in {"text_stego", "document_stego"} and label.startswith(
                ("text_stego:", "document:", "document_style:")
            ):
                attributed.extend((flag, label) for flag in hits)
            elif tr.tool_name == "ocr_scanner":
                for flag in hits:
                    if label.startswith(("ocr:", "document:ocr:")):
                        attributed.append((flag, label))
                        continue
                    matching = next(
                        (
                            item for item in tr.ocr_findings
                            if item.source == label and flag in item.flags_found
                        ),
                        None,
                    )
                    if matching is not None:
                        source = f"ocr:{label}:{matching.variant.name}"
                        chain = matching.decoder_chain_for(flag)
                        if chain:
                            source += ">" + ">".join(chain)
                        if label.startswith("document_extracted/"):
                            source = f"document:{source}"
                    elif label.startswith("document_extracted/"):
                        source = f"document:{label}>ocr"
                    else:
                        source = tr.tool_name
                    attributed.append((flag, source))
            elif tr.tool_name == "qr_scanner" and ">qr:" in label:
                attributed.extend((flag, label) for flag in hits)
            else:
                attributed.extend((flag, tr.tool_name) for flag in hits)

        for flag, source in attributed:
            if flag not in attribution:
                attribution[flag] = []
            if source not in attribution[flag]:
                attribution[flag].append(source)

    return attribution


def normalize_confidence(
    source: ConfidenceSource, raw: str | None, decoder_chain: tuple[str, ...] = (),
) -> Confidence:
    """Map producer values to evidence strength without making delivery decisions."""
    if source == "pattern_match":
        return "confirmed"
    if source == "artifact":
        return "possible"
    if source == "ocr" and "ocr-repair" in decoder_chain:
        return "likely" if raw in {"confirmed", "high", "medium"} else "possible"
    if raw == "confirmed":
        return "confirmed"
    if raw in {"high", "medium"}:
        return "likely"
    return "possible"


def _strongest_confidence(values: Iterable[Confidence], default: Confidence = "possible") -> Confidence:
    strongest: Confidence | None = None
    for value in values:
        if strongest is None or _CONFIDENCE_RANK[value] > _CONFIDENCE_RANK[strongest]:
            strongest = value
    return default if strongest is None else strongest


def _ocr_flag_source(finding: OCRFinding) -> str:
    prefix = "document:ocr" if finding.source.startswith("document_extracted/") else "ocr"
    return f"{prefix}:{finding.source}:{finding.variant.name}"


def collect_ocr_evidence(tool: str, findings: list[OCRFinding]) -> dict[str, list[FlagEvidence]]:
    """Keep the actual variant and chain before text and display deduplication."""
    evidence: dict[str, dict[FlagEvidence, None]] = {}
    for finding in findings:
        source = _ocr_flag_source(finding)
        for flag, chain in finding.iter_flag_decoder_chains():
            item = FlagEvidence(
                tool, source, "ocr", finding.confidence,
                normalize_confidence("ocr", finding.confidence, chain), chain,
            )
            evidence.setdefault(flag, {})[item] = None
    return {flag: list(items) for flag, items in evidence.items()}


def collect_flag_confidence(
    results: list[ToolResult], flags: list[str],
) -> dict[str, FlagConfidence]:
    """Deduplicate identical evidence and keep the strongest class per flag."""
    seen: dict[str, dict[FlagEvidence, None]] = {flag: {} for flag in flags}
    for result in results:
        ocr = {flag: items for flag, items in result.ocr_flag_evidence.items() if items}
        legacy_ocr_sources: set[tuple[str, str]] = set()
        for finding in result.ocr_findings:
            legacy_ocr_sources.update((flag, finding.source) for flag in finding.flags_found)
        if any(flag not in ocr for flag, _ in legacy_ocr_sources):
            for flag, items in collect_ocr_evidence(result.tool_name, result.ocr_findings).items():
                ocr.setdefault(flag, items)
        reported = set(result.flags_found)
        for hits in result.extracted_flags.values():
            reported.update(hits)
        attributed: set[str] = set()
        for flag, items in ocr.items():
            if flag in reported and flag in seen:
                seen[flag].update(dict.fromkeys(items))
        for sources, is_stream in ((result.stream_flags, True), (result.extracted_flags, False)):
            for source, hits in sources.items():
                for flag in hits:
                    if flag in reported and flag in seen:
                        attributed.add(flag)
                        ocr_source = (
                            source.startswith(("ocr:", "document:ocr:"))
                            or (flag, source) in legacy_ocr_sources
                        )
                        if is_stream or flag not in ocr or not ocr_source:
                            item = FlagEvidence(result.tool_name, source, "pattern_match", None, "confirmed")
                            seen[flag][item] = None
        for flag in result.flags_found:
            if flag in seen and flag not in attributed and flag not in ocr:
                item = FlagEvidence(result.tool_name, result.tool_name, "pattern_match", None, "confirmed")
                seen[flag][item] = None
    return {
        flag: FlagConfidence(
            _strongest_confidence(item.normalized_confidence for item in items),
            tuple(items),
        )
        for flag, items in seen.items()
    }


def _ocr_finding_confidence(finding: OCRFinding) -> Confidence:
    observations = finding.variant_flag_decoder_chains
    if observations is None:
        observations = tuple(finding.iter_flag_decoder_chains())
    return _strongest_confidence(
        (normalize_confidence("ocr", finding.confidence, chain) for _, chain in observations),
        default=normalize_confidence("ocr", finding.confidence, finding.decoder_chain),
    )


def _format_artifact(finding: ArtifactFinding) -> str:
    """Render one bounded artifact preview for text-based reports."""
    rendered = f"[{finding.artifact_type}] {finding.preview} ({finding.source})"
    if finding.decoded_preview is not None:
        rendered += f" → decoded: {finding.decoded_preview}"
    return rendered


def _format_document_finding(finding: DocumentFinding) -> str:
    """Render one already-sanitized, bounded document finding."""
    chain = (
        f" | chain: {'>'.join(finding.decoder_chain)}"
        if finding.decoder_chain else ""
    )
    return (
        f"[{finding.confidence}] {finding.category}/{finding.mechanism} "
        f"@ {finding.source_member}: {finding.preview}{chain}"
    )


def _format_ocr_finding(finding: OCRFinding) -> str:
    """Render one bounded OCR result without raw control characters."""
    confidence = (
        f"{finding.mean_word_confidence:.1f}"
        if finding.mean_word_confidence is not None else "n/a"
    )
    if finding.flag_decoder_chains:
        rendered_chains = ", ".join(
            f"{flag}={'>'.join(flag_chain) if flag_chain else 'direct'}"
            for flag, flag_chain in finding.flag_decoder_chains
        )
        chain = f" | flag chains: {rendered_chains}"
    else:
        chain = (
            f" | chain: {'>'.join(finding.decoder_chain)}"
            if finding.decoder_chain else ""
        )
    evidence = (
        f" | evidence: {', '.join(finding.evidence)}"
        if finding.evidence else ""
    )
    return (
        f"[{finding.confidence}] {finding.source} / {finding.variant.name} "
        f"(PSM {finding.variant.psm}; mean confidence: {confidence}): "
        f"{finding.sanitized_text}{chain}{evidence}"
    )


def _format_qr_finding(finding: QRFinding) -> str:
    """Render one passive QR result using its already-sanitized preview."""
    preview = finding.payload_text or finding.payload_bytes_preview or "binary payload"
    return (
        f"[{finding.confidence}] {finding.source} / {finding.backend}:"
        f"{finding.variant} [{finding.payload_type}] {preview}"
    )


def _artifact_to_dict(finding: ArtifactFinding) -> dict[str, str | None]:
    """Serialize one artifact without exposing unbounded raw tool output."""
    return {
        "type": finding.artifact_type,
        "preview": finding.preview,
        "source": finding.source,
        "decoded_preview": finding.decoded_preview,
    }


def _build_notes_text(report: ScanReport) -> str:
    """
    Build a structured notes.txt body from the ScanReport.

    This text is written into the mock workspace so that writeup_exporter
    can embed it verbatim under the "Notes" section of the Markdown output.

    Args:
        report: Populated ScanReport.

    Returns:
        Multi-line string suitable for writing to notes.txt.
    """
    attribution = _build_flag_attribution(report.tool_results)
    sep = "=" * 60
    lines: list[str] = [
        sep,
        "  DAYI STEGO SOLVER — ANALIZ NOTLARI",
        sep,
        f"  Hedef Dosya : {report.target_file}",
        f"  Flag Regex  : {report.flag_pattern}",
        f"  Desen Kaynağı: {report.flag_pattern_source}",
        f"  Wordlist    : {report.wordlist or 'Belirtilmedi'}",
        f"  Başlangıç   : {report.started_at}",
        f"  Bitiş       : {report.finished_at}",
        f"  Tarama Durumu: {_scan_status_text(report)}",
        sep,
        "",
    ]

    if report.all_flags:
        lines.append("BULUNAN FLAGLER:")
        for flag in report.all_flags:
            finders = attribution.get(flag, ["?"])
            lines.append(f"  → {flag}  ← bulan: [{', '.join(finders)}]")
        lines.append("")

    if report.all_artifacts:
        lines.append("SONRAKI AŞAMA OLABİLECEK ARTIFACT/IPUÇLARI:")
        for finding in report.all_artifacts:
            lines.append(f"  → {_format_artifact(finding)}")
        lines.append("")

    if report.plugins_not_run:
        lines.append("ÇALIŞTIRILMAYAN EKLENTİLER:")
        lines += _plugins_not_run_lines(report, "  ")
        lines.append("")

    limit_lines = _analysis_limit_lines(report, "  ")
    if limit_lines:
        lines.append(ANALYSIS_LIMITS_HEADING)
        lines += limit_lines
        lines.append(f"  {ANALYSIS_LIMITS_NOTE}")
        lines.append("")

    lines.append("ARAÇ SONUÇLARI:")
    lines.append("")

    for tr in report.tool_results:
        if tr.skipped:
            lines.append(f"  [{tr.tool_name.upper()}] ATLANDI — {tr.skip_reason}")
            continue

        status = f"TIMEOUT ({tr.elapsed_seconds:.1f}s)" if tr.timed_out else f"RC={tr.return_code} ({tr.elapsed_seconds:.2f}s)"
        lines.append(f"  [{tr.tool_name.upper()}] {status}")

        if tr.flags_found:
            lines.append(f"    Flagler: {', '.join(tr.flags_found)}")

        if tr.stream_flags:
            lines.append("    Stream flag sources:")
            for source, flags in tr.stream_flags.items():
                lines.append(f"      [{source}]: {', '.join(flags)}")

        if tr.artifacts_found:
            lines.append("    Artifact/ipucu:")
            for finding in tr.artifacts_found:
                lines.append(f"      {_format_artifact(finding)}")

        if tr.document_findings:
            lines.append("    Document findings:")
            for finding in tr.document_findings[:50]:
                lines.append(f"      {_format_document_finding(finding)}")
            lines += _display_omitted("      ", len(tr.document_findings) - 50, "bulgu")

        if tr.ocr_findings:
            lines.append("    OCR findings:")
            for finding in tr.ocr_findings[:25]:
                lines.append(f"      {_format_ocr_finding(finding)}")
            lines += _display_omitted("      ", len(tr.ocr_findings) - 25, "bulgu")

        if tr.qr_findings:
            lines.append("    QR findings:")
            for finding in tr.qr_findings[:25]:
                lines.append(f"      {_format_qr_finding(finding)}")
            lines += _display_omitted("      ", len(tr.qr_findings) - 25, "bulgu")

        if tr.stdout.strip():
            lines.append("    STDOUT (özet):")
            out_lines = _truncate(tr.stdout, 1024).splitlines()
            for out_line in out_lines[:20]:
                lines.append(f"      {out_line}")
            lines += _display_omitted("      ", len(out_lines) - 20, "satır")

        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Markdown writeup export (v3.0)
# ---------------------------------------------------------------------------

def _fallback_markdown(report: ScanReport, output_path: Path) -> None:
    """
    Generate a minimal Markdown writeup without ctfshit.

    Produces a clean, self-contained CTF writeup document directly from
    the ScanReport when the writeup_exporter module is not available.

    Args:
        report:      Populated ScanReport.
        output_path: Destination .md file path.
    """
    attribution = _build_flag_attribution(report.tool_results)
    target_name = Path(report.target_file).name
    safe_target_name = _markdown_inline(target_name)
    solved       = bool(report.all_flags)
    first_flag   = report.all_flags[0] if report.all_flags else "N/A"
    timestamp    = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines: list[str] = [
        "# CTF Writeups",
        f"\n*Generated automatically on {timestamp}*",
        "\n---",
        "\n## Steganography\n",
        f"### {safe_target_name}\n",
    ]

    # Brief challenge description block
    lines += [
        "**Dosya:** " + safe_target_name + "  ",
        "**Kategori:** Steganography  ",
        f"**Durum:** {'✅ Çözüldü' if solved else '❌ Çözülemedi'}  ",
        f"**Tarama Durumu:** {_markdown_inline(_scan_status_text(report))}  ",
        f"**Flag:** {_markdown_inline(first_flag)}  ",
        "",
    ]

    if report.all_flags:
        lines.append("#### Bulunan Flagler\n")
        for flag in report.all_flags:
            finders = attribution.get(flag, ["?"])
            lines.append(
                f"- {_markdown_inline(flag)} ← "
                f"{_markdown_inline(', '.join(finders))} tarafından bulundu"
            )
        lines.append("")

    if report.all_artifacts:
        lines.append("#### Sonraki Aşama Olabilecek Artifact/İpuçları\n")
        for finding in report.all_artifacts:
            lines.append(f"- {_markdown_inline(_format_artifact(finding))}")
        lines.append("")

    limit_entries = _analysis_limits(report)
    if limit_entries:
        lines.append("#### Kaynak Sınırları\n")
        for tool, item in limit_entries:
            lines.append(f"- {_markdown_inline(_format_analysis_limit(tool, item))}")
        lines.append(f"\n*{_markdown_inline(ANALYSIS_LIMITS_NOTE)}*\n")

    notes = _build_notes_text(report)
    fence = _markdown_fence(notes)
    lines += [
        "#### Analiz Notları\n",
        f"{fence}text",
        notes,
        f"{fence}\n",
        "---\n",
    ]

    write_output_text(output_path, "\n".join(lines), create_parents=True)
    logger.info(ui_message("reporter.markdown", output_path=output_path))


def export_markdown_writeup(
    report: ScanReport,
    output_md_path: Path,
    *,
    ctfshit_path: Path | str | None = None,
    builtin_only: bool = False,
) -> None:
    """
    Convert a ScanReport into a professional Markdown writeup document.

    Strategy:
        1. Resolve the optional ctfshit exporter.
        2. If available: build a minimal mock CTF workspace in a TemporaryDirectory
           containing a .challenge.json and notes.txt, then call export_writeups()
           to produce a rich, consistently-formatted Markdown document.
        3. If unavailable: fall back to _fallback_markdown(), which
           produces a clean Markdown writeup directly from the ScanReport.

    The temporary directory is always cleaned up in a finally block.

    Args:
        report:        Populated ScanReport from the completed scan.
        output_md_path: Destination path for the Markdown file (e.g. writeup.md).
                        Parent directories are created automatically.
        ctfshit_path:  Optional authoritative ctfshitcli checkout path.
        builtin_only: Use the built-in renderer without resolving external code.
    """
    if builtin_only:
        _fallback_markdown(report, output_md_path)
        return

    try:
        resolution = resolve_writeup_exporter(explicit_path=ctfshit_path)
    except Exception as exc:
        logger.warning(
            ui_message("reporter.export_resolution_failed"),
            type(exc).__name__,
        )
        _fallback_markdown(report, output_md_path)
        return

    export_writeups = resolution.exporter
    if not resolution.available or not callable(export_writeups):
        log_unavailable = (
            logger.warning
            if resolution.source_kind == "explicit-path"
            else logger.info
        )
        log_unavailable(
            ui_message("reporter.export_unavailable")
        )
        logger.debug(
            "[reporter] ctfshit resolver sonucu: %s (%s)",
            resolution.status_code,
            resolution.safe_detail,
        )
        _fallback_markdown(report, output_md_path)
        return

    # Enforce .md extension
    if output_md_path.suffix.lower() != ".md":
        output_md_path = output_md_path.with_suffix(".md")

    target_path = Path(report.target_file)
    # Use the stem of the target filename as the challenge directory name.
    # Sanitise to avoid path traversal or illegal filesystem characters.
    challenge_slug = "".join(
        c if (c.isalnum() or c in "_-.") else "_"
        for c in target_path.stem
    ) or "dayi_challenge"

    solved    = bool(report.all_flags)
    first_flag = report.all_flags[0] if report.all_flags else ""

    # The exporter writes into a private directory; the result is then
    # published with the same no-follow rules as every other output (TM-C02).
    with tempfile.TemporaryDirectory(prefix="dayi_writeup_") as tmp_root, \
            tempfile.TemporaryDirectory(prefix="dayi_writeup_out_") as private_out:
        private_output = Path(private_out) / output_md_path.name
        tmp_dir       = Path(tmp_root)
        challenge_dir = tmp_dir / challenge_slug
        challenge_dir.mkdir(parents=True, exist_ok=True)

        # ── .challenge.json ─────────────────────────────────────────────────
        # writeup_exporter looks for .challenge.json and checks:
        #   solved: true  (or flag present) → include in export
        meta = {
            "name":     target_path.name,
            "category": "Steganography",
            "solved":   solved,
            "flag":     first_flag,
            "points":   0,
        }
        challenge_json = challenge_dir / ".challenge.json"
        challenge_json.write_text(
            json.dumps(meta, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        logger.debug(f"[reporter] Mock .challenge.json yazıldı: {challenge_json}")

        # ── notes.txt ────────────────────────────────────────────────────────
        # writeup_exporter embeds notes.txt verbatim inside a ```text block
        # when no solve.py is present in the challenge directory.
        notes_path = challenge_dir / "notes.txt"
        notes_path.write_text(_build_notes_text(report), encoding="utf-8")
        logger.debug(f"[reporter] Mock notes.txt yazıldı: {notes_path}")

        # ── Invoke writeup_exporter ──────────────────────────────────────────
        try:
            success, total, stats = export_writeups(
                workspace_root=tmp_dir,
                output_file=private_output,
            )
        except Exception as exc:
            logger.warning(
                ui_message("reporter.export_failed"),
                type(exc).__name__,
            )
            _fallback_markdown(report, output_md_path)
            return

        if not success:
            # export_writeups returned success=False (no solved challenges?)
            # This can happen if solved=False in the meta; fall back gracefully.
            logger.warning(
                ui_message("reporter.export_unsolved")
            )
            _fallback_markdown(report, output_md_path)
            return

        try:
            exported = open_regular_file(private_output)
        except OSError as exc:
            logger.warning(
                ui_message("reporter.export_unreadable"),
                type(exc).__name__,
            )
            _fallback_markdown(report, output_md_path)
            return
        with exported:
            write_output_bytes(
                output_md_path,
                lambda target: shutil.copyfileobj(exported, target),
                create_parents=True,
            )
        logger.info(
            ui_message("reporter.export_written", output_md_path=output_md_path)
        )
        # TemporaryDirectory __exit__ cleans up both private directories here


def export_ai_pilot_writeups(
    trace: dict[str, Any],
    output_dir: Path,
    *,
    style_sample: str | None = None,
    style: Any | None = None,
    protected_source: Path | None = None,
) -> tuple[Path, Path]:
    """Export bilingual (TR/EN) Markdown writeups from an AI pilot trace."""
    from dayi.ai_writeup import write_ai_pilot_writeups

    return write_ai_pilot_writeups(
        trace,
        output_dir,
        style_sample=style_sample,
        style=style,
        protected_source=protected_source,
    )


# ---------------------------------------------------------------------------
# TXT report writer
# ---------------------------------------------------------------------------

def _forensic_header(report: ScanReport) -> list[str]:
    lines = []
    if (integrity := report.target_integrity) is not None:
        lines.append(f"  Hedef bütünlüğü (tarama öncesi yol gözlemi): {integrity.status}")
        if integrity.sha256 is not None:
            lines.extend([
                f"  SHA-256     : {integrity.sha256}",
                f"  Boyut       : {integrity.size_bytes} bayt",
            ])
    for name, version in sorted(report.tool_versions.items()):
        lines.append(f"  Yerel sürüm ({name}): {version.version or version.status}")
    return lines


def write_txt_report(report: ScanReport, output_path: Path) -> None:
    """
    Serialize a ScanReport to a human-readable plain-text file.

    The "BULUNAN FLAGLER" section shows which tool(s) found each flag,
    giving the analyst immediate discovery-method context.

    Args:
        report:      The populated ScanReport dataclass.
        output_path: Destination file path.
    """
    separator = "=" * 70

    lines: list[str] = [
        separator,
        "  DAYI STEGO SOLVER — ANALIZ RAPORU",
        separator,
        f"  Hedef Dosya : {report.target_file}",
        *_forensic_header(report),
        f"  Flag Regex  : {report.flag_pattern}",
        f"  Desen Kaynağı: {report.flag_pattern_source}",
        f"  Wordlist    : {report.wordlist or 'Belirtilmedi'}",
        f"  Başlangıç   : {report.started_at}",
        f"  Bitiş       : {report.finished_at}",
        f"  Tarama Durumu: {_scan_status_text(report)}",
        separator,
        "",
    ]

    if report.all_flags:
        attribution = _build_flag_attribution(report.tool_results)
        lines.append("🎯  BULUNAN FLAGLER:")
        for flag in report.all_flags:
            finders = attribution.get(flag, ["?"])
            finder_str = ", ".join(finders)
            lines.append(f"    → {flag}  ← bulan: [{finder_str}]")
    else:
        lines.append("😤  Hiçbir flag bulunamadı. Manuel inceleme önerilir.")

    if report.all_artifacts:
        lines += ["", "🔎  SONRAKİ AŞAMA OLABİLECEK ARTIFACT/IPUÇLARI:"]
        for finding in report.all_artifacts:
            lines.append(f"    → {_format_artifact(finding)}")

    if report.plugins_not_run:
        lines += ["", "⏭️  ÇALIŞTIRILMAYAN EKLENTİLER:"]
        lines += _plugins_not_run_lines(report, "    ")

    limit_lines = _analysis_limit_lines(report, "    ")
    if limit_lines:
        lines += ["", f"⚠️  {ANALYSIS_LIMITS_HEADING}"]
        lines += limit_lines
        lines.append(f"    {ANALYSIS_LIMITS_NOTE}")

    if report.retained_workspace:
        lines += [
            "",
            f"📁  Korunan çalışma alanı: {report.retained_workspace}",
            "    Uyarı: Çıkarılan dosyalar güvenilmeyen içeriktir.",
        ]

    lines += ["", separator, "  ARAÇ SONUÇLARI", separator, ""]

    for tr in report.tool_results:
        lines.append(f"[ {tr.tool_name.upper()} ]")
        if tr.skipped:
            lines.append(f"  Durum  : ATLANDI (Neden: {tr.skip_reason})")
        elif tr.timed_out:
            lines.append(f"  Durum  : TIMEOUT ({tr.elapsed_seconds:.1f}s)")
        else:
            lines.append(f"  Durum  : RC={tr.return_code} ({tr.elapsed_seconds:.2f}s)")

        lines.append(f"  Komut  : {' '.join(tr.command)}")

        if tr.flags_found:
            lines.append(f"  Flagler: {', '.join(tr.flags_found)}")

        if tr.stream_flags:
            lines.append("  Stream Flag Kaynakları:")
            for source, flags in tr.stream_flags.items():
                lines.append(f"    [{source}]: {', '.join(flags)}")

        if tr.extracted_flags:
            lines.append("  Çıkarılan Dosyalardaki Flagler:")
            for fname, flags in tr.extracted_flags.items():
                lines.append(f"    [{fname}]: {', '.join(flags)}")

        if tr.artifacts_found:
            lines.append("  Artifact/İpuçları:")
            for finding in tr.artifacts_found:
                lines.append(f"    {_format_artifact(finding)}")

        if tr.document_findings:
            lines.append("  Document Findings:")
            for finding in tr.document_findings[:50]:
                lines.append(
                    f"    {_markdown_inline(_format_document_finding(finding))}"
                )
            lines += _display_omitted("    ", len(tr.document_findings) - 50, "bulgu")

        if tr.ocr_findings:
            lines.append("  OCR Findings:")
            for finding in tr.ocr_findings[:25]:
                lines.append(f"    {_markdown_inline(_format_ocr_finding(finding))}")
            lines += _display_omitted("    ", len(tr.ocr_findings) - 25, "bulgu")

        if tr.qr_findings:
            lines.append("  QR Findings:")
            for finding in tr.qr_findings[:25]:
                lines.append(f"    {_markdown_inline(_format_qr_finding(finding))}")
            lines += _display_omitted("    ", len(tr.qr_findings) - 25, "bulgu")

        if tr.stdout.strip():
            lines.append("  STDOUT:")
            for out_line in _truncate(tr.stdout).splitlines():
                lines.append(f"    {out_line}")

        if tr.stderr.strip():
            lines.append("  STDERR:")
            for err_line in _truncate(tr.stderr).splitlines():
                lines.append(f"    {err_line}")

        lines.append("")

    write_output_text(output_path, "\n".join(lines))
    logger.info(ui_message("reporter.txt", output_path=output_path))


# ---------------------------------------------------------------------------
# JSON report writer
# ---------------------------------------------------------------------------

def _report_payload(report: ScanReport) -> dict[str, Any]:
    """Build the versioned JSON model shared by JSON and HTML reports."""
    attribution = _build_flag_attribution(report.tool_results)
    classified = report.flag_confidence is not None

    def _artifact(finding: ArtifactFinding) -> dict[str, str | None]:
        result = _artifact_to_dict(finding)
        if classified:
            result["raw_confidence"] = None
            result["normalized_confidence"] = normalize_confidence("artifact", None)
        return result

    def _document(finding: DocumentFinding) -> dict[str, object]:
        result = finding.to_dict()
        if classified:
            result["normalized_confidence"] = normalize_confidence("document", finding.confidence)
        return result

    def _ocr_to_dict(finding: OCRFinding) -> dict[str, object]:
        result = finding.to_dict()
        confidence = finding.mean_word_confidence
        if confidence is not None and not math.isfinite(confidence):
            result["mean_word_confidence"] = None
        if classified:
            result["normalized_confidence"] = _ocr_finding_confidence(finding)
            if finding.variant_flag_decoder_chains is not None:
                result["variant_flag_decoder_chains"] = [
                    {"flag": flag, "decoder_chain": chain}
                    for flag, chain in finding.variant_flag_decoder_chains
                ]
        return result

    def _qr_to_dict(finding: QRFinding) -> dict[str, object]:
        result = finding.to_dict()
        if any(not math.isfinite(coordinate) for point in finding.polygon for coordinate in point):
            result["polygon"] = []
        if classified:
            result["normalized_confidence"] = normalize_confidence("qr", finding.confidence)
        return result

    def _tool_to_dict(tr: ToolResult) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "tool":            tr.tool_name,
            "command":         tr.command,
            "return_code":     tr.return_code,
            "elapsed_seconds": round(tr.elapsed_seconds, 3),
            "timed_out":       tr.timed_out,
            "skipped":         tr.skipped,
            "error":           tr.error,
            "skip_reason":     tr.skip_reason,
            "extraction_succeeded": tr.extraction_succeeded,
            "flags_found":     tr.flags_found,
            "extracted_dir":   tr.extracted_dir,
            "extracted_flags": tr.extracted_flags,
            "stream_flags":    tr.stream_flags,
            "artifacts_found": [_artifact(item) for item in tr.artifacts_found],
            "document_findings": [_document(item) for item in tr.document_findings],
            "ocr_findings": [_ocr_to_dict(item) for item in tr.ocr_findings],
            "qr_findings": [_qr_to_dict(item) for item in tr.qr_findings],
            "stdout":          _truncate(tr.stdout),
            "stderr":          _truncate(tr.stderr),
        }
        if classified and tr.extraction_confidence is not None:
            payload["extraction_confidence"] = {
                "raw_confidence": tr.extraction_confidence,
                "normalized_confidence": normalize_confidence("extraction", tr.extraction_confidence),
            }
        return payload

    forensic_meta: dict[str, Any] = {}
    if report.target_integrity is not None:
        forensic_meta["target_integrity"] = asdict(report.target_integrity)
    if report.tool_versions:
        forensic_meta["tool_versions"] = {
            name: asdict(version) for name, version in sorted(report.tool_versions.items())
        }

    payload: dict[str, Any] = {
        "schema_version": REPORT_SCHEMA_VERSION if classified else (2 if report.artifact_provenance is not None else 1),
        "full_scan": report.full_scan,
        "meta": {
            "tool":         f"Dayı Stego Solver v{__version__}",
            "target_file":  report.target_file,
            "flag_pattern": report.flag_pattern,
            "flag_pattern_source": report.flag_pattern_source,
            "wordlist":     report.wordlist,
            "started_at":   report.started_at,
            "finished_at":  report.finished_at,
            **forensic_meta,
        },
        "all_flags_found":  report.all_flags,
        "flag_attribution": attribution,
        "artifacts_found":  [_artifact(item) for item in report.all_artifacts],
        "retained_workspace": report.retained_workspace,
        "scan_status":      report.scan_status,
        "plugins_not_run":  (
            None
            if report.plugins_not_run is None
            else [
                {"plugin_id": item.plugin_id, "reason": item.reason}
                for item in report.plugins_not_run
            ]
        ),
        "analysis_limits":  [
            {
                "tool": tool,
                "source": item.source,
                "reason": item.reason,
                "action": item.action,
                "limit": item.limit,
                "unit": item.unit,
                "observed": item.observed,
                "count": item.count,
            }
            for tool, item in _analysis_limits(report)
        ],
        "tool_results":     [_tool_to_dict(tr) for tr in report.tool_results],
    }
    if report.artifact_provenance is not None:
        payload["artifact_provenance"] = asdict(report.artifact_provenance)
    if report.flag_confidence is not None:
        payload["flag_confidence"] = {flag: asdict(item) for flag, item in report.flag_confidence.items()}
    return payload


def serialize_json_report(report: ScanReport) -> str:
    """Serialize one complete report before a caller writes any of it."""
    payload = _report_payload(report)
    try:
        return json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False)
    except ValueError as exc:
        raise JsonReportSerializationError(str(exc)) from exc


def write_json_report(report: ScanReport, output_path: Path) -> None:
    """Serialize a ScanReport to a structured JSON file."""
    write_output_text(output_path, serialize_json_report(report))
    logger.info(ui_message("reporter.json", output_path=output_path))


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

def report_output_path(output_path: Path, fmt: str) -> Path:
    """Return the path used by the report writer, including its extension."""
    suffix = {"json": ".json", "html": ".html"}.get(fmt.lower(), ".txt")
    if output_path.suffix.lower() == suffix or (suffix == ".txt" and output_path.suffix.lower() == ".log"):
        return output_path
    return output_path.with_suffix(suffix)


def write_report(
    report: ScanReport, output_path: Path, fmt: str = "txt", *, protected_source: Path | None = None,
) -> None:
    """Write a report with the appropriate extension and optional HTML input protection."""
    fmt = fmt.lower()
    output_path = report_output_path(output_path, fmt)
    if fmt == "json":
        write_json_report(report, output_path)
    elif fmt == "html":
        write_output_text(
            output_path, render_html_report(_report_payload(report)), protected_source=protected_source,
        )
    else:
        write_txt_report(report, output_path)
