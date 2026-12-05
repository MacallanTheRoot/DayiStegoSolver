"""
dayi/tools/steghide.py
~~~~~~~~~~~~~~~~~~~~~~~
Async runners for `steghide`:
  1. Single-pass info extraction (no password).
  2. Brute-force extraction using a streaming wordlist iterator OR an
     in-memory wordlist (for the dynamic mini-wordlist feature in runner.py).

steghide works on JPEG and BMP files.

SMART ROUTING: A magic-byte format check runs before any subprocess is spawned.
    If the target file is not JPEG, BMP, or WAV, the tool is skipped immediately.

MINI-WORDLIST SUPPORT: run_steghide_bruteforce() accepts an optional
    `wordlist_data` list. When provided, it is used instead of streaming from
    the wordlist file, enabling the dynamic in-memory mini-wordlist feature.
"""
import asyncio
import logging
import re
import time
import uuid
from pathlib import Path
from typing import Callable, Iterator

from dayi.reporter import ToolResult
from dayi.scanner import (
    AnalysisLimit,
    SubprocessFlagScanner,
    record_analysis_limit,
    scan_file,
)
from dayi.tools._base import (
    FileType,
    async_run_command,
    describe_file_type,
    get_file_type,
    is_tool_available,
    iter_wordlist_lines,
    make_skipped_result,
)
from dayi.persona import TOOL_INTROS, TOOL_SKIP_MESSAGES, TOOL_SUCCESS_MESSAGES
from dayi.tools._plugin import (
    PluginContext, PluginPhase, ToolPlugin, extraction_evidence_success,
)
from dayi.provenance import ArtifactRecorder, temporary_extraction

logger = logging.getLogger("dayi")

TOOL_NAME    = "steghide"
BINARY       = "steghide"
BF_TOOL_NAME = "steghide_bf"

# Formats natively supported by steghide
_SUPPORTED_FORMATS: frozenset[FileType] = frozenset({
    FileType.JPEG,
    FileType.BMP,
    FileType.WAV,
})


async def run_steghide(
    target: Path,
    flag_pattern: re.Pattern,
    timeout: float = 30.0,
    *,
    provenance: ArtifactRecorder | None = None,
) -> ToolResult:
    """
    Run steghide info and attempt extraction with an empty passphrase.

    Performs a magic-byte format check before spawning any subprocess. If the
    file is not JPEG, BMP, or WAV, the tool is skipped immediately.

    Args:
        target:       Path to the target file.
        flag_pattern: Compiled regex pattern to search for flags.
        timeout:      Subprocess timeout in seconds.

    Returns:
        Populated ToolResult.
    """
    cmd = [BINARY, "info", "-p", "", str(target)]

    # ── Smart routing: magic-byte format guard ──────────────────────────────
    file_type = get_file_type(target)
    if file_type not in _SUPPORTED_FORMATS:
        fmt_label = describe_file_type(file_type)
        skip_reason = (
            f"steghide requires JPEG/BMP/WAV; detected format: {file_type.name}"
        )
        logger.info(
            f"[-] Yeğenim bu dosya {fmt_label} formatında, "
            f"steghide buna yaramaz, boşuna yormayalım aleti. Atlıyorum..."
        )
        return make_skipped_result(TOOL_NAME, skip_reason, cmd)

    if not is_tool_available(BINARY):
        logger.warning(TOOL_SKIP_MESSAGES[TOOL_NAME])
        return make_skipped_result(
            TOOL_NAME,
            f"{BINARY} not found on PATH (sudo apt install steghide)",
            cmd,
        )

    logger.info(TOOL_INTROS[TOOL_NAME])
    stream_scanner = SubprocessFlagScanner(flag_pattern)
    limits: list[AnalysisLimit] = []
    rc, stdout, stderr, elapsed, timed_out = await async_run_command(
        cmd,
        TOOL_NAME,
        timeout,
        stdin_data=b"\n",
        stdout_observer=stream_scanner.stdout,
        stderr_observer=stream_scanner.stderr,
        limits=limits,
    )

    stream_flags = stream_scanner.findings(stdout, stderr)
    flags = list(dict.fromkeys(
        flag for hits in stream_flags.values() for flag in hits
    ))
    extracted_flags: dict[str, list[str]] = {}

    if not timed_out:
        logger.info(TOOL_SUCCESS_MESSAGES.get(TOOL_NAME, TOOL_SUCCESS_MESSAGES["default"]))
        # Attempt actual extraction with empty passphrase
        with temporary_extraction("dayi_steghide_", provenance) as tmpdir:
            out_path = tmpdir / "steghide_extracted.bin"
            extract_cmd = [
                BINARY, "extract", "-sf", str(target),
                "-p", "", "-xf", str(out_path), "-f",
            ]
            extract_rc, _, _, _, extract_timed_out = await async_run_command(
                extract_cmd, TOOL_NAME, timeout, stdin_data=b"\n",
            )
            if provenance is not None:
                if extract_rc == 0 and not extract_timed_out:
                    identity = provenance.source_identity(out_path)
                    await provenance.record_file(
                        out_path, "steghide_extract", provenance.parent(target),
                        expected_identity=identity, require_identity=True,
                    )
                elif extract_timed_out:
                    provenance.mark_incomplete()
            if out_path.exists():
                hits = await asyncio.to_thread(
                    scan_file, out_path, flag_pattern, limits=limits, stream=True
                )
                if hits:
                    extracted_flags["steghide_extracted"] = hits
                    flags = list(dict.fromkeys(flags + hits))
                    logger.info(
                        f"[steghide] Boş şifreyle dosya çıkarıldı ve {len(hits)} flag bulundu!"
                    )

    return ToolResult(
        tool_name=TOOL_NAME,
        command=cmd,
        return_code=rc,
        stdout=stdout,
        stderr=stderr,
        flags_found=flags,
        elapsed_seconds=elapsed,
        timed_out=timed_out,
        extracted_flags=extracted_flags,
        stream_flags=stream_flags,
        analysis_limits=limits,
    )


async def run_steghide_bruteforce(
    target: Path,
    flag_pattern: re.Pattern,
    wordlist_path: Path | None = None,
    wordlist_data: list[str] | None = None,
    timeout_per_attempt: float = 10.0,
    max_concurrent: int = 8,
    bf_limit: int = 1000,
    progress_callback: Callable[[int, int | None], None] | None = None,
    *,
    provenance: ArtifactRecorder | None = None,
) -> ToolResult:
    """
    Brute-force steghide extraction using a wordlist source.

    Accepts EITHER a wordlist file (streamed lazily, memory-efficient) OR an
    in-memory list of passwords (for the dynamic mini-wordlist feature). The
    `wordlist_data` parameter takes precedence when both are provided.

    Also performs a magic-byte format guard — non-supported formats are skipped
    without spawning any subprocess.

    Args:
        target:              Path to the target file.
        flag_pattern:        Compiled regex pattern to search for flags.
        wordlist_path:       Path to the password wordlist file (file-based BF).
        wordlist_data:       In-memory list of passwords (mini-wordlist BF).
                             When provided, wordlist_path and bf_limit are ignored.
        timeout_per_attempt: Per-password timeout in seconds.
        max_concurrent:      Maximum simultaneous steghide processes.
        bf_limit:            Max passwords from wordlist_path (0 = unlimited).
                             Ignored when wordlist_data is provided.
        progress_callback:   Optional dependency-free attempt counter callback.

    Returns:
        Populated ToolResult. Stops at first successful extraction.
    """
    cmd_template = [BINARY, "extract", "-sf", str(target), "-p", "<PASSWORD>", "-xf", "<OUTFILE>", "-f"]

    # ── Smart routing: magic-byte format guard ──────────────────────────────
    file_type = get_file_type(target)
    if file_type not in _SUPPORTED_FORMATS:
        fmt_label = describe_file_type(file_type)
        skip_reason = (
            f"steghide_bf requires JPEG/BMP/WAV; detected format: {file_type.name}"
        )
        logger.info(
            f"[-] Yeğenim bu dosya {fmt_label}, steghide brute-force'u atlıyorum..."
        )
        return make_skipped_result(BF_TOOL_NAME, skip_reason, cmd_template)

    if not is_tool_available(BINARY):
        logger.warning(TOOL_SKIP_MESSAGES[BF_TOOL_NAME])
        return make_skipped_result(BF_TOOL_NAME, f"{BINARY} not found on PATH", cmd_template)

    # ── Determine password source ─────────────────────────────────────────────
    using_mini_wordlist = wordlist_data is not None

    if using_mini_wordlist:
        password_iter: Iterator[str] = iter(wordlist_data)  # type: ignore[assignment]
        source_desc = f"mini-wordlist ({len(wordlist_data)} token)"
        # No subprocess limit needed — list is already bounded
    elif wordlist_path and wordlist_path.exists():
        password_iter = iter_wordlist_lines(wordlist_path, limit=bf_limit)
        source_desc = f"wordlist: {wordlist_path.name}"
        if bf_limit:
            logger.warning(
                f"[steghide_bf] Yeğenim bu Python'la rockyou'yu baştan sona denemek "
                f"aylar sürer, ben ilk {bf_limit} şifreyi deniyorum. "
                f"Daha fazlası için stegseek'e bak!"
            )
    else:
        msg = f"No valid wordlist source provided (wordlist_path={wordlist_path}, wordlist_data={'set' if wordlist_data else 'None'})"
        logger.error(f"[steghide_bf] {msg}")
        return make_skipped_result(BF_TOOL_NAME, msg, cmd_template)

    logger.info(TOOL_INTROS[BF_TOOL_NAME])

    found_password: str | None = None
    found_flags: list[str] = []
    total_tested = 0
    progress_total = len(wordlist_data) if wordlist_data is not None else (
        bf_limit or None
    )
    start = time.monotonic()
    semaphore = asyncio.Semaphore(max_concurrent)
    limits: list[AnalysisLimit] = []

    async def try_password(password: str, tmpdir: Path) -> tuple[bool, list[str], str]:
        """Attempt extraction with a single password. Returns (success, flags, password)."""
        out_path = tmpdir / f"out_{uuid.uuid4().hex}.bin"
        cmd = [
            BINARY, "extract", "-sf", str(target),
            "-p", password, "-xf", str(out_path), "-f",
        ]
        async with semaphore:
            rc, _, _, _, timed_out = await async_run_command(
                cmd, BF_TOOL_NAME, timeout_per_attempt, stdin_data=b"\n"
            )
        if timed_out and provenance is not None:
            provenance.mark_incomplete()
        identity = provenance.source_identity(out_path) if provenance is not None and rc == 0 else None
        if (
            not timed_out
            and rc == 0
            and out_path.is_file()
            and out_path.stat().st_size > 0
        ):
            if provenance is not None:
                await provenance.record_file(
                    out_path, "steghide_extract", provenance.parent(target),
                    expected_identity=identity, require_identity=True,
                )
            attempt_limits: list[AnalysisLimit] = []
            hits = await asyncio.to_thread(
                scan_file, out_path, flag_pattern, limits=attempt_limits
            )
            # Merged on the event loop thread; worker threads never share it.
            for event in attempt_limits:
                record_analysis_limit(limits, event)
            return True, hits, password
        return False, [], password

    with temporary_extraction("dayi_steghide_bf_", provenance) as tmpdir:
        batch_size = max_concurrent * 4
        batch: list[str] = []

        for password in password_iter:
            batch.append(password)
            if len(batch) < batch_size:
                continue

            tasks = [try_password(pw, tmpdir) for pw in batch]
            results = await asyncio.gather(*tasks)
            total_tested += len(batch)
            if progress_callback is not None:
                try:
                    progress_callback(total_tested, progress_total)
                except Exception as exc:
                    logger.debug(f"[steghide_bf] İlerleme bildirimi iletilemedi yeğenim: {exc}")
            batch = []

            for success, flags, pw in results:
                if success:
                    found_password = pw
                    found_flags.extend(flags)
                    logger.log(
                        25,
                        f"[steghide_bf] 🎯 Şifre bulundu: '{pw}' — Yeğenim bu işi hallettik!",
                    )

            if found_password:
                break

            if not using_mini_wordlist and total_tested % 1000 == 0:
                logger.info(f"[steghide_bf] {total_tested} şifre denendi...")

        # Flush the last partial batch
        if batch and not found_password:
            tasks = [try_password(pw, tmpdir) for pw in batch]
            results = await asyncio.gather(*tasks)
            total_tested += len(batch)
            if progress_callback is not None:
                try:
                    progress_callback(total_tested, progress_total)
                except Exception as exc:
                    logger.debug(f"[steghide_bf] İlerleme bildirimi iletilemedi yeğenim: {exc}")
            for success, flags, pw in results:
                if success:
                    found_password = pw
                    found_flags.extend(flags)
                    logger.log(
                        25,
                        f"[steghide_bf] 🎯 Şifre bulundu: '{pw}' — Yeğenim bu işi hallettik!",
                    )

    elapsed = time.monotonic() - start
    found_flags = list(dict.fromkeys(found_flags))
    stdout_summary = (
        f"Brute-force tamamlandı [{source_desc}]. {total_tested} şifre denendi.\n"
        f"Bulunan şifre: {found_password or 'Yok'}\n"
    )

    return ToolResult(
        tool_name=BF_TOOL_NAME,
        command=cmd_template,
        return_code=0 if found_password else 1,
        stdout=stdout_summary,
        stderr="",
        flags_found=found_flags,
        elapsed_seconds=elapsed,
        timed_out=False,
        extraction_succeeded=found_password is not None,
        analysis_limits=limits,
    )


async def _plugin_run_empty(context: PluginContext) -> ToolResult:
    return await run_steghide(
        context.target, context.flag_pattern, context.timeout, provenance=context.provenance,
    )


async def _plugin_run_mini(context: PluginContext) -> ToolResult:
    return await run_steghide_bruteforce(
        context.target,
        context.flag_pattern,
        wordlist_data=list(context.mini_wordlist),
        timeout_per_attempt=5.0,
        max_concurrent=context.bf_threads,
        progress_callback=context.report_progress,
        provenance=context.provenance,
    )


async def _plugin_run_main(context: PluginContext) -> ToolResult:
    return await run_steghide_bruteforce(
        context.target,
        context.flag_pattern,
        wordlist_path=context.wordlist,
        timeout_per_attempt=10.0,
        max_concurrent=context.bf_threads,
        bf_limit=context.bf_limit,
        progress_callback=context.report_progress,
        provenance=context.provenance,
    )


PLUGIN_SPECS = (
    ToolPlugin(
        plugin_id="steghide_empty",
        phase=PluginPhase.CONCURRENT,
        priority=80,
        run=_plugin_run_empty,
        required_executables=(BINARY,),
    ),
    ToolPlugin(
        plugin_id="steghide_mini_bf",
        phase=PluginPhase.MINI_BRUTE_FORCE,
        priority=10,
        run=_plugin_run_mini,
        requires_mini_wordlist=True,
        success_evaluator=extraction_evidence_success,
        required_executables=(BINARY,),
    ),
    ToolPlugin(
        plugin_id="steghide_main_bf",
        phase=PluginPhase.MAIN_FALLBACK,
        priority=10,
        run=_plugin_run_main,
        requires_wordlist=True,
        skip_if_phase_succeeded=(PluginPhase.MINI_BRUTE_FORCE,),
        skip_if_plugins_succeeded=("stegseek_main",),
        success_evaluator=extraction_evidence_success,
        required_executables=(BINARY,),
    ),
)
