"""
dayi/tools/stegseek.py
~~~~~~~~~~~~~~~~~~~~~~~
Async runner for `stegseek`: ultra-fast steghide brute-force tool.

stegseek is purpose-built for cracking steghide-protected files and is
significantly faster than iterating steghide manually. Requires the wordlist
to be passed directly.
"""
import asyncio
import logging
import re
from pathlib import Path

from dayi.provenance import ArtifactRecorder, temporary_extraction
from dayi.reporter import ToolResult
from dayi.scanner import AnalysisLimit, SubprocessFlagScanner, scan_file
from dayi.tools._base import (
    FileType,
    async_run_command,
    describe_file_type,
    get_file_type,
    is_tool_available,
    make_skipped_result,
)
from dayi.persona import TOOL_INTROS, TOOL_SKIP_MESSAGES, TOOL_SUCCESS_MESSAGES
from dayi.tools._plugin import (
    PluginContext,
    PluginPhase,
    ToolPlugin,
    extraction_evidence_success,
)

logger = logging.getLogger("dayi")

TOOL_NAME = "stegseek"
BINARY    = "stegseek"

_SUPPORTED_FORMATS: frozenset[FileType] = frozenset({
    FileType.JPEG,
    FileType.BMP,
    FileType.WAV,
})


async def run_stegseek(
    target: Path,
    flag_pattern: re.Pattern,
    wordlist_path: Path | None,
    timeout: float = 300.0,
    *,
    provenance: ArtifactRecorder | None = None,
) -> ToolResult:
    """
    Run stegseek against the target file with an optional wordlist.

    If no wordlist is provided, stegseek's default wordlist (if configured)
    is used, or the tool is invoked in info mode.

    Args:
        target:       Path to the target file.
        flag_pattern: Compiled regex pattern to search for flags.
        wordlist_path: Path to the password wordlist; None to use stegseek default.
        timeout:      Subprocess timeout in seconds.

    Returns:
        Populated ToolResult.
    """
    file_type = get_file_type(target)
    if file_type not in _SUPPORTED_FORMATS:
        fmt_label = describe_file_type(file_type)
        skip_reason = (
            f"stegseek requires JPEG/BMP/WAV; detected format: {file_type.name}"
        )
        logger.info(
            f"[-] Yeğenim bu dosya {fmt_label} formatında, "
            f"stegseek buna yaramaz, boşuna yormayalım aleti. Atlıyorum..."
        )
        return make_skipped_result(TOOL_NAME, skip_reason, [BINARY, str(target)])

    if not is_tool_available(BINARY):
        logger.warning(TOOL_SKIP_MESSAGES[TOOL_NAME])
        return make_skipped_result(
            TOOL_NAME,
            f"{BINARY} not found on PATH (install from GitHub: RickdeJager/stegseek)",
            [BINARY],
        )

    with temporary_extraction("dayi_stegseek_", provenance) as tmpdir:
        out_path = tmpdir / "stegseek_extracted"

        if (
            wordlist_path
            and wordlist_path.exists()
            and wordlist_path.suffix.lower() != ".gz"
        ):
            cmd = [BINARY, str(target), str(wordlist_path), str(out_path), "--quiet"]
        else:
            # info mode: attempt with empty passphrase
            cmd = [BINARY, "--crack", str(target), "/dev/null", str(out_path), "--quiet"]

        logger.info(TOOL_INTROS[TOOL_NAME])
        stream_scanner = SubprocessFlagScanner(flag_pattern)
        limits: list[AnalysisLimit] = []
        rc, stdout, stderr, elapsed, timed_out = await async_run_command(
            cmd,
            TOOL_NAME,
            timeout,
            stdout_observer=stream_scanner.stdout,
            stderr_observer=stream_scanner.stderr,
            limits=limits,
        )
        identity = provenance.source_identity(out_path) if provenance is not None and not timed_out else None

        stream_flags = stream_scanner.findings(stdout, stderr)
        flags = list(dict.fromkeys(
            flag for hits in stream_flags.values() for flag in hits
        ))
        extracted_flags: dict[str, list[str]] = {}
        extraction_succeeded = False
        if timed_out and provenance is not None:
            provenance.mark_incomplete()

        if not timed_out:
            logger.info(TOOL_SUCCESS_MESSAGES.get(TOOL_NAME, TOOL_SUCCESS_MESSAGES["default"]))
            # Scan extracted output file if it was created
            if out_path.is_file() and out_path.stat().st_size > 0:
                extraction_succeeded = True
                if provenance is not None:
                    await provenance.record_file(
                        out_path, "stegseek_extract", provenance.parent(target),
                        expected_identity=identity, require_identity=True,
                    )
                hits = await asyncio.to_thread(
                    scan_file, out_path, flag_pattern, limits=limits, stream=True
                )
                if hits:
                    extracted_flags["stegseek_extracted"] = hits
                    flags = list(dict.fromkeys(flags + hits))
                    logger.log(25, f"[stegseek] 🎯 Çıkarılan dosyada {len(hits)} flag bulundu!")

        return ToolResult(
            tool_name=TOOL_NAME,
            command=cmd,
            return_code=rc,
            stdout=stdout,
            stderr=stderr,
            flags_found=flags,
            elapsed_seconds=elapsed,
            timed_out=timed_out,
            extraction_succeeded=extraction_succeeded,
            extracted_flags=extracted_flags,
            stream_flags=stream_flags,
            analysis_limits=limits,
        )


async def _plugin_run(context: PluginContext) -> ToolResult:
    timeout = context.timeout * 5 if context.wordlist else context.timeout
    return await run_stegseek(
        context.target,
        context.flag_pattern,
        context.wordlist,
        timeout,
        provenance=context.provenance,
    )


PLUGIN_SPECS = (
    ToolPlugin(
        plugin_id="stegseek_main",
        phase=PluginPhase.MAIN_PRIMARY,
        priority=10,
        run=_plugin_run,
        skip_if_phase_succeeded=(PluginPhase.MINI_BRUTE_FORCE,),
        success_evaluator=extraction_evidence_success,
        required_executables=(BINARY,),
    ),
)
