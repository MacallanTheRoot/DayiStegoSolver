"""Dynamic, phase-aware asynchronous orchestrator for Dayı Stego Solver."""
from __future__ import annotations

import asyncio
import binascii
import logging
import os
import re
import shutil
import stat
import tempfile
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING

from dayi.cancellation import run_cancellable_thread
from dayi.doctor import ScanVersionCache, scan_tool_versions
from dayi.forensics import TargetIntegrity, TargetObservation, ToolVersion, hash_target
from dayi.persona import PlainTerminalUI, TerminalUI, create_terminal_ui
from dayi.provenance import ProvenanceObservations, ProvenanceRecorder
from dayi.reporter import PluginNotRun, ScanReport, ToolResult, collect_flag_confidence
from dayi.scanner import (
    MAX_ARTIFACT_FINDINGS,
    AnalysisLimit,
    ArtifactFinding,
    BoundedFlagPattern,
    decode_base64_text,
    record_analysis_limit,
    scan_artifacts,
)
from dayi.text_stego import escape_unsafe_text
from dayi.tools._base import sanitize_token
from dayi.tools._plugin import (
    PluginContext,
    PluginPhase,
    PluginRegistry,
    ToolPlugin,
    discover_plugins,
    tool_name_sources,
)

MAX_WORKSPACE_RETENTION_ENTRIES = 16_384
_TIMEOUT_EXCEPTIONS = (
    (TimeoutError,)
    if asyncio.TimeoutError is TimeoutError
    else (TimeoutError, asyncio.TimeoutError)
)


class WorkspaceConfigurationError(RuntimeError):
    """Raised when a scan workspace parent cannot be used safely."""


def _prepare_workspace_parent(parent: Path) -> Path:
    """Expand, resolve, and create a custom workspace parent directory."""
    try:
        resolved = parent.expanduser().resolve(strict=False)
        if resolved.exists() and not resolved.is_dir():
            raise WorkspaceConfigurationError(
                f"workspace parent is not a directory: {resolved}"
            )
        resolved.mkdir(parents=True, exist_ok=True)
        if not resolved.is_dir():
            raise WorkspaceConfigurationError(
                f"workspace parent is not a directory: {resolved}"
            )
        return resolved
    except WorkspaceConfigurationError:
        raise
    except (OSError, RuntimeError) as exc:
        raise WorkspaceConfigurationError(
            f"cannot prepare workspace parent {parent}: {exc}"
        ) from exc


def validate_workspace_parent(parent: Path) -> Path:
    """Validate a custom parent with an authoritative temporary child probe."""
    resolved = _prepare_workspace_parent(parent)
    probe: Path | None = None
    try:
        probe = Path(tempfile.mkdtemp(prefix=".dayi_workspace_probe_", dir=resolved))
        probe.rmdir()
        return resolved
    except OSError as exc:
        if probe is not None:
            try:
                probe.rmdir()
            except OSError:
                pass
        raise WorkspaceConfigurationError(
            f"cannot create a workspace under {resolved}: {exc}"
        ) from exc


def _create_scan_workspace(parent: Path | None) -> Path:
    """Create one unique runner-owned workspace under a custom or system parent."""
    try:
        if parent is None:
            # Resolve the trusted temporary parent once so image discovery and
            # provenance use the same spelling without resolving artifact links.
            system_parent = Path(tempfile.gettempdir()).resolve()
            return Path(tempfile.mkdtemp(prefix="dayi_runner_", dir=system_parent))
        resolved_parent = _prepare_workspace_parent(parent)
        return Path(tempfile.mkdtemp(prefix="dayi_runner_", dir=resolved_parent))
    except WorkspaceConfigurationError:
        raise
    except OSError as exc:
        location = "the system temporary directory" if parent is None else str(parent)
        raise WorkspaceConfigurationError(
            f"cannot create scan workspace under {location}: {exc}"
        ) from exc

if TYPE_CHECKING:
    from collections.abc import Awaitable
    from dayi.integrations import IntegrationManager

logger = logging.getLogger("dayi")

_MINI_WL_TOKEN_PATTERN: re.Pattern = re.compile(r"[^\s]{5,30}")
_HEX_TOKEN_PATTERN: re.Pattern = re.compile(r"[0-9a-fA-F]+")
_MINI_WL_MAX_TOKENS = 300
_DEFAULT_MINI_WL_SOURCE_TOOLS: frozenset[str] = frozenset(
    {"exiftool", "exiv2", "strings", "binwalk"}
)

_ARTIFACT_LABELS: dict[str, str] = {
    "url": "URL",
    "ipv4": "IPv4 adresi",
    "ipv6": "IPv6 adresi",
    "domain": "alan adı",
    "base64": "Base64 metni",
    "credential": "kimlik bilgisi ipucu",
    "coordinates_decimal": "ondalık koordinat",
    "coordinates_dms": "DMS koordinatı",
}

_STEGSEEK_SELF_URL = "https://github.com/RickdeJager/StegSeek"


def _artifact_scan_content(tool_name: str, content: str) -> str:
    """Exclude StegSeek-owned boilerplate only from its artifact scan copy."""
    if tool_name == "stegseek":
        return content.replace(_STEGSEEK_SELF_URL, "")
    return content


def _decode_hex_ascii(token: str) -> str | None:
    """Decode an even-length hexadecimal token into printable ASCII."""
    if len(token) % 2 != 0 or _HEX_TOKEN_PATTERN.fullmatch(token) is None:
        return None
    try:
        decoded = binascii.unhexlify(token)
    except (binascii.Error, ValueError):
        return None
    if not decoded or any(byte < 0x20 or byte > 0x7E for byte in decoded):
        return None
    text = decoded.decode("ascii")
    return text if text.strip() else None


def _decoded_token_variants(token: str) -> list[str]:
    """Return safe in-memory Hex/Base64 decodings for one sanitized token."""
    variants: list[str] = []
    hex_decoded = _decode_hex_ascii(token)
    if hex_decoded is not None:
        variants.append(hex_decoded)

    base64_decoded = decode_base64_text(token)
    if (
        base64_decoded is not None
        and base64_decoded.strip()
        and all(char.isprintable() for char in base64_decoded)
        and base64_decoded not in variants
    ):
        variants.append(base64_decoded)
    return variants


def _extract_mini_wordlist(
    results: list[ToolResult],
    source_tool_names: frozenset[str] | set[str] | None = None,
) -> list[str]:
    """Build a bounded, decoded mini-wordlist from declared source tools."""
    sources = (
        _DEFAULT_MINI_WL_SOURCE_TOOLS
        if source_tool_names is None
        else frozenset(source_tool_names)
    )
    seen: dict[str, None] = {}

    for result in results:
        if result.tool_name not in sources:
            continue
        for text in (result.stdout, result.stderr):
            for raw_token in _MINI_WL_TOKEN_PATTERN.findall(text):
                clean = sanitize_token(raw_token)
                if clean is None:
                    continue

                variants = (clean, *_decoded_token_variants(clean))
                new_variants = [
                    candidate for candidate in variants if candidate not in seen
                ]
                if len(seen) + len(new_variants) > _MINI_WL_MAX_TOKENS:
                    return list(seen)
                for candidate in new_variants:
                    seen[candidate] = None
    return list(seen)


async def _capture_outcome(
    awaitable: Awaitable[ToolResult],
) -> ToolResult | BaseException:
    """Return the result, or the exception for any non-cancellation error.

    BaseException subclasses such as KeyboardInterrupt would otherwise escape
    the event loop from a child task instead of reaching the awaiting caller.
    """
    try:
        return await awaitable
    except asyncio.CancelledError:
        raise
    except BaseException as exc:
        return exc


class DayiRunner:
    """Discover plugins and execute their declared phases safely.

    An ``integration`` manager carries per-scan notification budgets; give
    each scan its own manager (the CLI builds one per scan).
    """

    def __init__(
        self,
        target: Path,
        pattern: re.Pattern[str] | BoundedFlagPattern,
        wordlist: Path | None = None,
        timeout: float = 60.0,
        bf_threads: int = 8,
        bf_limit: int = 1000,
        integration: IntegrationManager | None = None,
        registry: PluginRegistry | None = None,
        ui: TerminalUI | None = None,
        workspace_parent: Path | None = None,
        pattern_display: str | None = None,
        pattern_source: str = "user",
        include_possible_artifacts: bool = False,
        ocr_language: str = "eng",
        ocr_exhaustive: bool = False,
        full_scan: bool = False,
    ) -> None:
        self.target = target
        self.pattern = pattern
        self.wordlist = wordlist
        self.timeout = timeout
        self.bf_threads = bf_threads
        self.bf_limit = bf_limit
        self.integration = integration
        self.registry = registry if registry is not None else discover_plugins()
        self.ui = ui if ui is not None else create_terminal_ui(logger)
        self.workspace_parent = workspace_parent
        self.pattern_display = pattern_display or pattern.pattern
        self.pattern_source = pattern_source
        self.include_possible_artifacts = include_possible_artifacts
        self.ocr_language = ocr_language
        self.ocr_exhaustive = ocr_exhaustive
        self.full_scan = full_scan

        self._partial_results: list[ToolResult] = []
        self._results_by_plugin: dict[str, ToolResult] = {}
        # Plugin that produced each recorded result (by object identity).
        self._result_plugins: dict[int, ToolPlugin] = {}
        self._broken_source_formatters: set[str] = set()
        self._successful_plugins: set[str] = set()
        self._successful_phases: set[PluginPhase] = set()
        self._started_at = ""
        self._announced_artifacts: set[tuple[str, str, str | None]] = set()
        self._workspace: Path | None = None
        self._provenance: ProvenanceRecorder | None = None
        self._retained_workspace: Path | None = None
        self._last_report: ScanReport | None = None
        self._mini_wordlist: list[str] = []
        self._flag_found = False
        # Policy in effect for the current run; fixed when run_all starts.
        self._active_full_scan = full_scan
        # Execution tracking for ScanReport.scan_status / plugins_not_run.
        # _termination: None (no run_all lifecycle), "completed", "cancelled"
        # or "failed". _plugin_states maps plugin_id to "started", "recorded"
        # or a reason code observed when the runner decided not to run it.
        self._termination: str | None = None
        self._plugin_states: dict[str, str] = {}
        self._mini_wordlist_built = False
        self._report_target: str | None = None
        self._target_integrity: TargetIntegrity | None = None
        self._tool_versions: dict[str, ToolVersion] = {}
        self._version_cache: ScanVersionCache = {}

    async def run_all(self) -> ScanReport:
        """Execute discovered plugins and return a complete or partial report."""
        self._started_at = datetime.now(timezone.utc).isoformat()
        self._active_full_scan = self.full_scan
        self._partial_results.clear()
        self._results_by_plugin.clear()
        self._result_plugins.clear()
        self._broken_source_formatters.clear()
        self._successful_plugins.clear()
        self._successful_phases.clear()
        self._announced_artifacts.clear()
        self._mini_wordlist.clear()
        self._flag_found = False
        self._retained_workspace = None
        self._provenance = None
        self._last_report = None
        self._termination = None
        self._plugin_states.clear()
        self._mini_wordlist_built = False
        self._target_integrity = None
        self._tool_versions = {}
        target = self.target.absolute()
        try:
            reported_target = target.resolve()
        except (OSError, RuntimeError):
            reported_target = target
        self._report_target = str(reported_target)
        try:
            self._workspace = _create_scan_workspace(self.workspace_parent)
        except WorkspaceConfigurationError:
            self._termination = "failed"
            self._last_report = self._build_report()
            self._ui_call("close")
            raise
        cancelled = False
        fatal_error: BaseException | None = None
        observation: TargetObservation | None = None

        try:
            observation = await run_cancellable_thread(
                lambda cancel_event: hash_target(target, cancel_event)
            )
            self._provenance = ProvenanceRecorder(self._workspace, target, observation)
            if isinstance(self.pattern, BoundedFlagPattern):
                self.pattern.start_scan(budget_seconds=self.timeout)
            await self._run_concurrent_phase()
            if not self._should_stop_early():
                self._mini_wordlist = self._build_dynamic_mini_wordlist()
                self._mini_wordlist_built = True
                await self._run_archive_phase(self._mini_wordlist)
            if not self._should_stop_early():
                mini_succeeded = await self._run_mini_wordlist_phase(
                    self._mini_wordlist
                )

                if mini_succeeded and not self._should_stop_early():
                    main_phases = {
                        PluginPhase.MAIN_PRIMARY,
                        PluginPhase.MAIN_FALLBACK,
                        PluginPhase.MAIN_FINAL,
                    }
                    redundant_plugins = tuple(
                        plugin.plugin_id
                        for plugin in self.registry.plugins
                        if plugin.phase in main_phases
                        and PluginPhase.MINI_BRUTE_FORCE
                        in plugin.skip_if_phase_succeeded
                    )
                    logger.info(
                        "[runner] 🏆 Mini-wordlist şifreyi buldu! "
                        "Registry'de mini başarıdan sonra gereksiz ilan edilen "
                        f"eklentiler çalıştırılmayacak: {', '.join(redundant_plugins) or 'yok'}. "
                        "Bağımsız ana faz eklentilerini yine değerlendiriyorum yeğenim."
                    )
            if not self._should_stop_early():
                await self._run_main_wordlist_phase()
            self._termination = "completed"

        except asyncio.CancelledError:
            cancelled = True
            self._termination = "cancelled"
            self._stop_notifications()
            self._ui_call(
                "show_warning",
                "\n[!] Yeğenim acelen var galiba, durdurduk! "
                "Ama o ana kadar bulduklarımı rapora yazıyorum... "
                "Boşa gitmez hiçbir şey!",
            )
        except BaseException as exc:
            fatal_error = exc
            self._termination = (
                "cancelled" if isinstance(exc, KeyboardInterrupt) else "failed"
            )
            if isinstance(exc, KeyboardInterrupt):
                self._stop_notifications()
            logger.error(
                f"[runner] Analiz yaşam döngüsü tökezledi yeğenim: {exc}"
            )
        finally:
            if observation is not None:
                current_target = self.target.absolute()
                self._target_integrity = (
                    observation.finish(target, reported_target) if target == current_target
                    else TargetIntegrity("changed")
                )
            elif self._termination == "cancelled":
                self._target_integrity = TargetIntegrity("cancelled")
            try:
                if self.integration:
                    try:
                        await self.integration.drain()
                    except asyncio.CancelledError:
                        self._termination = "cancelled"
                        raise
                    except Exception as exc:
                        logger.warning(
                            "[runner] Yeğenim bildirim kuyruğu kapanırken "
                            f"tökezledi; raporu yine kurtarıyorum. ({exc})"
                        )
            finally:
                if isinstance(self.pattern, BoundedFlagPattern):
                    self.pattern.close()
                workspace_path = self._workspace
                if workspace_path is not None and self._workspace_has_useful_files(
                    workspace_path
                ):
                    self._retained_workspace = workspace_path
                    logger.warning(
                        "[+] Yeğenim, içinden işe yarar dosyalar çıktı; "
                        f"emanetleri burada sakladım: {workspace_path}"
                    )
                elif workspace_path is not None:
                    shutil.rmtree(workspace_path, ignore_errors=True)
                    logger.debug(
                        f"[runner] Geçici analiz alanı temizlendi: {workspace_path}"
                    )
                self._workspace = None

        try:
            if self._termination == "completed":
                commands: dict[str, bool] = {}
                for result in self._partial_results:
                    if result.command:
                        name = result.command[0]
                        commands[name] = commands.get(name, False) or not result.skipped
                if commands:
                    try:
                        self._tool_versions = await run_cancellable_thread(
                            lambda cancel_event: scan_tool_versions(
                                commands, target, self._version_cache, cancel_event
                            )
                        )
                    except asyncio.CancelledError:
                        self._termination = "cancelled"
                        self._stop_notifications()
                        cancelled = True
            report = self._build_report()
            self._last_report = report
        finally:
            self._ui_call("close")
        if cancelled:
            raise asyncio.CancelledError
        if fatal_error is not None:
            raise fatal_error
        return report

    def _workspace_has_useful_files(self, workspace: Path) -> bool:
        """Return whether declared extraction outputs contain useful files."""
        declared: list[Path] = []
        for result in self._partial_results:
            if result.extracted_dir:
                declared.append(Path(result.extracted_dir))
        try:
            workspace_root = workspace.resolve()
        except (OSError, RuntimeError):
            return False
        copied_target = workspace / "binwalk" / self.target.name
        for directory in declared:
            try:
                lexical = Path(os.path.abspath(directory))
                relative = lexical.relative_to(workspace_root)
                current = workspace_root
                if any(
                    (current := current / part).is_symlink()
                    for part in relative.parts
                ):
                    continue
                resolved = directory.resolve()
                if not resolved.is_relative_to(workspace_root) or not resolved.is_dir():
                    continue
                visited = 0
                for current, dirs, files in os.walk(resolved, followlinks=False):
                    safe_dirs: list[str] = []
                    for name in dirs:
                        visited += 1
                        if visited > MAX_WORKSPACE_RETENTION_ENTRIES:
                            return False
                        if not (Path(current) / name).is_symlink():
                            safe_dirs.append(name)
                    dirs[:] = safe_dirs
                    for name in files:
                        visited += 1
                        if visited > MAX_WORKSPACE_RETENTION_ENTRIES:
                            return False
                        candidate = Path(current) / name
                        try:
                            file_stat = candidate.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if not stat.S_ISREG(file_stat.st_mode):
                            continue
                        if candidate == copied_target:
                            continue
                        if file_stat.st_size > 0:
                            return True
            except (OSError, RuntimeError, ValueError):
                continue
        return False

    def _make_context(
        self,
        mini_wordlist: list[str] | tuple[str, ...] | None = None,
        plugin_id: str = "unknown",
    ) -> PluginContext:
        """Snapshot current runner state for a plugin invocation."""
        # Preserve direct/internal callers that populated only partial_results.
        for result in self._partial_results:
            self._results_by_plugin.setdefault(result.tool_name, result)

        workspace = self._workspace or self.target.parent
        loop = asyncio.get_running_loop()
        candidates = self._mini_wordlist if mini_wordlist is None else mini_wordlist
        return PluginContext(
            target=self.target,
            flag_pattern=(
                self.pattern.for_plugin()
                if isinstance(self.pattern, BoundedFlagPattern)
                else self.pattern
            ),
            timeout=self.timeout,
            wordlist=self.wordlist,
            mini_wordlist=tuple(candidates),
            bf_threads=self.bf_threads,
            bf_limit=self.bf_limit,
            workspace=workspace,
            verbose=self.include_possible_artifacts,
            ocr_language=self.ocr_language,
            ocr_exhaustive=self.ocr_exhaustive,
            results_by_plugin=MappingProxyType(dict(self._results_by_plugin)),
            progress_reporter=lambda attempted, total: loop.call_soon_threadsafe(
                self._ui_call, "plugin_progress", plugin_id, attempted, total
            ),
            artifact_reporter=lambda message: loop.call_soon_threadsafe(
                self._ui_call, "show_artifact", message
            ),
            provenance=self._provenance.for_plugin(plugin_id) if self._provenance else None,
        )

    async def _run_concurrent_phase(self) -> None:
        plugins = self.registry.for_phase(PluginPhase.CONCURRENT)
        if not plugins:
            self._ui_call(
                "show_warning",
                "[runner] Çalışacak concurrent eklenti bulunamadı yeğenim."
            )
            return

        self._ui_call(
            "phase_started",
            PluginPhase.CONCURRENT.name,
            tuple(plugin.plugin_id for plugin in plugins),
        )
        tasks: dict[asyncio.Task[ToolResult], ToolPlugin] = {}
        cancelled_children: set[asyncio.Task[ToolResult]] = set()

        async def cancel_children() -> None:
            for task in tasks:
                if not task.done() and task not in cancelled_children:
                    task.cancel()
                    cancelled_children.add(task)
            # A caller may cancel the scan while an early-stop child is cleaning
            # up. Shield its cleanup from a second cancellation in that case.
            try:
                await asyncio.shield(asyncio.gather(*tasks, return_exceptions=True))
            finally:
                # Children that finished on their own are not recorded on this
                # path (existing behaviour); do not report them as cancelled.
                for task, plugin in tasks.items():
                    if (
                        task.done()
                        and not task.cancelled()
                        and self._plugin_states.get(plugin.plugin_id) != "recorded"
                    ):
                        self._plugin_states[plugin.plugin_id] = "result_discarded"

        try:
            for plugin in plugins:
                context = self._make_context((), plugin.plugin_id)
                task = asyncio.create_task(self._execute_plugin(plugin, context))
                tasks[task] = plugin
            pending = set(tasks)
            while pending:
                done, pending = await asyncio.wait(
                    pending, return_when=asyncio.FIRST_COMPLETED
                )
                # Also keep tasks that finished just after wait returned.
                done.update(task for task in pending if task.done())
                pending.difference_update(done)
                # Dict insertion order follows the registry's priority/ID order.
                for task, plugin in tasks.items():
                    if task not in done:
                        continue
                    try:
                        result = task.result()
                    except asyncio.CancelledError:
                        raise
                    except BaseException as exc:
                        logger.error(
                            f"[runner] '{plugin.plugin_id}' eklentisi çöktü: {exc}"
                        )
                        result = self._error_result(plugin.plugin_id, exc)
                    self._record_result(plugin, result)
                if self._should_stop_early():
                    # Record the early-stop cause now: a user cancellation
                    # arriving during child cleanup must not relabel these.
                    for task, plugin in tasks.items():
                        if not task.done():
                            self._plugin_states[plugin.plugin_id] = (
                                "cancelled_early_stop"
                                if self._plugin_states.get(plugin.plugin_id)
                                == "started"
                                else "not_started_early_stop"
                            )
                    await cancel_children()
                    break
        except asyncio.CancelledError:
            # Stop queued deliveries before waiting for children to clean up.
            self._stop_notifications()
            await cancel_children()
            raise
        except BaseException:
            await cancel_children()
            raise
        finally:
            self._ui_call("phase_finished", PluginPhase.CONCURRENT.name)

    async def _run_sequential_phase(self, phase: PluginPhase) -> bool:
        """Execute one phase in deterministic priority order."""
        if self._should_stop_early():
            return phase in self._successful_phases
        plugins = self.registry.for_phase(phase)
        if not plugins:
            return False
        initial_reasons = tuple(
            self._plugin_skip_reason(plugin) for plugin in plugins
        )
        if all(reason is not None for reason in initial_reasons):
            for plugin, reason in zip(plugins, initial_reasons, strict=True):
                logger.debug(f"[runner] {plugin.plugin_id} atlandı: {reason}")
                self._mark_skipped(plugin)
                self._ui_call("plugin_finished", plugin.plugin_id, "skipped")
            logger.info(
                f"[runner] {phase.name} fazında çalışacak eklenti kalmadı; "
                "kayıtlı atlama kurallarını uyguladım yeğenim."
            )
            return phase in self._successful_phases
        self._ui_call(
            "phase_started",
            phase.name,
            tuple(plugin.plugin_id for plugin in plugins),
        )
        try:
            for plugin, initial_reason in zip(
                plugins, initial_reasons, strict=True
            ):
                if self._should_stop_early():
                    break
                reason = initial_reason or self._plugin_skip_reason(plugin)
                if reason is not None:
                    logger.debug(
                        f"[runner] {plugin.plugin_id} atlandı: {reason}"
                    )
                    self._mark_skipped(plugin)
                    self._ui_call("plugin_finished", plugin.plugin_id, "skipped")
                    continue
                context = self._make_context(plugin_id=plugin.plugin_id)
                result = await self._execute_sequential_plugin(plugin, context)
                self._record_result(plugin, result)
        finally:
            self._ui_call("phase_finished", phase.name)
        return phase in self._successful_phases

    async def _run_archive_phase(self, mini_wordlist: list[str]) -> None:
        """Compatibility wrapper for the dynamically declared archive phase."""
        self._mini_wordlist = list(mini_wordlist)
        await self._run_sequential_phase(PluginPhase.ARCHIVE)

    async def _run_mini_wordlist_phase(
        self, mini_wordlist: list[str] | None = None
    ) -> bool:
        """Execute declared mini-wordlist operations sequentially."""
        if mini_wordlist is not None:
            self._mini_wordlist = list(mini_wordlist)
        if not self._mini_wordlist:
            logger.info(
                "[runner] Metadata çıktısından aday token bulunamadı, "
                "mini-wordlist turu atlanıyor."
            )
            for plugin in self.registry.for_phase(PluginPhase.MINI_BRUTE_FORCE):
                self._plugin_states[plugin.plugin_id] = "mini_wordlist_missing"
            return False

        logger.info(
            f"[runner] Yeğenim, dosyanın sağından solundan "
            f"{len(self._mini_wordlist)} kelime topladım (temizlenmiş). "
            "Bence şifre bunlardan biri, ana wordlist'e girmeden önce "
            "şunları bir deneyeyim..."
        )
        logger.debug(
            f"[runner] Mini-wordlist sample: "
            f"{self._mini_wordlist[:10]}"
            f"{'...' if len(self._mini_wordlist) > 10 else ''}"
        )
        succeeded = await self._run_sequential_phase(
            PluginPhase.MINI_BRUTE_FORCE
        )
        if succeeded:
            logger.log(
                25,
                "[runner] 🎯 Mini-wordlist işe yaradı! "
                "Dedim ya yeğenim, şifre dosyanın içindeydi!",
            )
        else:
            logger.info(
                "[runner] Mini-wordlist turunda şifre bulunamadı. "
                "Asıl wordlist'e geçiyorum, sabret yeğenim..."
            )
        return succeeded

    async def _run_main_wordlist_phase(self) -> None:
        """Execute generic primary, fallback, and final main phases."""
        for phase in (
            PluginPhase.MAIN_PRIMARY,
            PluginPhase.MAIN_FALLBACK,
            PluginPhase.MAIN_FINAL,
        ):
            if self._should_stop_early():
                break
            await self._run_sequential_phase(phase)

    def _plugin_skip_reason(self, plugin: ToolPlugin) -> str | None:
        rule = self._plugin_skip_rule(plugin)
        return None if rule is None else rule[1]

    def _plugin_skip_rule(
        self, plugin: ToolPlugin, *, log: bool = True
    ) -> tuple[str, str] | None:
        """Return the (reason code, message) of the first matching skip rule."""
        if plugin.requires_wordlist and self.wordlist is None:
            return "wordlist_missing", "wordlist is required"
        if plugin.requires_mini_wordlist and not self._mini_wordlist:
            return "mini_wordlist_missing", "mini-wordlist is required"
        successful_phase = next(
            (
                phase
                for phase in plugin.skip_if_phase_succeeded
                if phase in self._successful_phases
            ),
            None,
        )
        if successful_phase is not None:
            return (
                "redundant_after_success",
                f"phase {successful_phase.name} already succeeded",
            )
        successful_dependency = next(
            (
                plugin_id
                for plugin_id in plugin.skip_if_plugins_succeeded
                if plugin_id in self._successful_plugins
            ),
            None,
        )
        if successful_dependency is not None:
            if log:
                logger.info(
                    f"[runner] '{successful_dependency}' başarılı oldu; "
                    f"'{plugin.plugin_id}' turunu atlıyorum yeğenim."
                )
            return (
                "redundant_after_success",
                f"plugin {successful_dependency} already succeeded",
            )
        return None

    def _mark_skipped(self, plugin: ToolPlugin) -> None:
        rule = self._plugin_skip_rule(plugin, log=False)
        if rule is not None:
            self._plugin_states[plugin.plugin_id] = rule[0]

    def _unreached_skip_code(self, plugin: ToolPlugin) -> str | None:
        """Return a skip code that certainly applies to a plugin never reached.

        Wordlist presence is fixed and success sets only grow, so those rules
        hold whenever the plugin would have been evaluated. Mini-wordlist rules
        are only known once the mini-wordlist was built. CONCURRENT plugins
        have no skip rules.
        """
        if plugin.phase == PluginPhase.CONCURRENT:
            return None
        rule = self._plugin_skip_rule(plugin, log=False)
        code = None if rule is None else rule[0]
        if code == "mini_wordlist_missing" and not self._mini_wordlist_built:
            return None
        if (
            code is None
            and plugin.phase == PluginPhase.MINI_BRUTE_FORCE
            and self._mini_wordlist_built
            and not self._mini_wordlist
        ):
            return "mini_wordlist_missing"
        return code

    def _execution_summary(self) -> tuple[str | None, list[PluginNotRun] | None]:
        """Account for every registry plugin without a recorded result."""
        if self._termination is None:
            return None, None
        cause = {
            "cancelled": "user_cancel",
            "failed": "runner_failure",
        }.get(self._termination, "early_stop")
        # Without full scan, after a plugin reports a flag the runner only cleans up,
        # so plugins it never reached were curtailed by the early stop even if
        # a later cancellation ends the scan. Started concurrent siblings are
        # marked explicitly.
        unreached_cause = "early_stop" if self._should_stop_early() else cause
        not_run: list[PluginNotRun] = []
        for plugin in self.registry.plugins:
            state = self._plugin_states.get(plugin.plugin_id)
            if state == "recorded":
                continue
            if state == "started":
                reason = (
                    "interrupted_runner_failure"
                    if cause == "runner_failure"
                    else f"cancelled_{cause}"
                )
            elif state is None:
                reason = (
                    self._unreached_skip_code(plugin)
                    or f"not_started_{unreached_cause}"
                )
            else:
                reason = state
            not_run.append(PluginNotRun(plugin.plugin_id, reason))

        if self._termination in ("cancelled", "failed"):
            status = self._termination
        elif any(
            item.reason.endswith("_early_stop")
            or (self._should_stop_early() and item.reason == "result_discarded")
            for item in not_run
        ):
            status = "early_stopped"
        else:
            status = "completed"
        return status, not_run

    def _should_stop_early(self) -> bool:
        """Apply the existing stop policy to reported flags in default mode."""
        return self._flag_found and not self._active_full_scan

    async def _execute_sequential_plugin(
        self, plugin: ToolPlugin, context: PluginContext
    ) -> ToolResult:
        """Run one sequential plugin so that cancellation reaches the runner first.

        Awaited inline, a scan cancellation would land inside the plugin, and
        queued notifications could still be sent while the plugin cleans up.
        In a child task the runner stops notifications, then forwards the
        cancellation and waits for the plugin to finish, as an inline await
        would. Other exceptions are re-raised here unchanged.
        """
        task = asyncio.create_task(
            _capture_outcome(self._execute_plugin(plugin, context))
        )
        try:
            outcome = await asyncio.shield(task)
        except asyncio.CancelledError:
            self._stop_notifications()
            task.cancel()
            while not task.done():
                try:
                    await asyncio.wait((task,))
                except asyncio.CancelledError:
                    task.cancel()
            # The plugin may have finished just before the cancellation was
            # delivered; keep its result (its flags may already be notified).
            if not task.cancelled():
                outcome = task.result()
                if isinstance(outcome, ToolResult):
                    self._record_result(plugin, outcome)
            raise
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    async def _execute_plugin(
        self, plugin: ToolPlugin, context: PluginContext
    ) -> ToolResult:
        self._plugin_states[plugin.plugin_id] = "started"
        self._ui_call("plugin_started", plugin.plugin_id)
        try:
            result = await self._wrap_notify(plugin.run(context), plugin.plugin_id)
        except asyncio.CancelledError:
            self._ui_call("plugin_finished", plugin.plugin_id, "cancelled")
            raise
        if isinstance(context.flag_pattern, BoundedFlagPattern):
            # User-regex coverage reductions belong to the plugin that matched.
            for event in list(context.flag_pattern.limit_events):
                record_analysis_limit(result.analysis_limits, event)
        self._ui_call(
            "plugin_finished",
            plugin.plugin_id,
            self._result_outcome(result),
        )
        return result

    @staticmethod
    def _result_outcome(result: ToolResult) -> str:
        if result.error:
            return "failed"
        if result.skipped:
            return "skipped"
        if result.timed_out:
            return "timed_out"
        if result.return_code not in (None, 0):
            return "failed"
        return "complete"

    def _ui_call(self, method_name: str, *args: object) -> None:
        """Invoke UI events without allowing presentation failures to abort scans."""
        try:
            method = getattr(self.ui, method_name)
            method(*args)
        except Exception as exc:
            logger.warning(
                "[!] Yeğenim terminal süsü tökezledi; düz ekrana dönüyorum. "
                f"({exc})"
            )
            failed_ui = self.ui
            self.ui = PlainTerminalUI(logger)
            if method_name != "close":
                try:
                    failed_ui.close()
                except Exception:
                    pass
                try:
                    getattr(self.ui, method_name)(*args)
                except Exception:
                    pass

    async def _wrap_notify(
        self,
        coro: Awaitable[ToolResult],
        plugin_id: str = "unknown",
    ) -> ToolResult:
        """Execute one operation, normalize failures, and notify immediately."""
        try:
            result = await coro
            if not isinstance(result, ToolResult):
                raise TypeError(
                    f"plugin returned {type(result).__name__}, expected ToolResult"
                )
        except asyncio.CancelledError:
            raise
        except _TIMEOUT_EXCEPTIONS as exc:
            logger.warning(
                f"[runner] '{plugin_id}' eklentisinin süre bütçesi doldu: {exc}"
            )
            return self._timeout_result(plugin_id, exc)
        except Exception as exc:
            logger.error(
                f"[runner] '{plugin_id}' eklentisinde beklenmedik hata: {exc}"
            )
            return self._error_result(plugin_id, exc)

        self._attach_artifacts(result)
        if self.integration:
            for flag in result.flags_found:
                self._notify_safely(flag, result.tool_name)
            for extracted_hits in result.extracted_flags.values():
                for flag in extracted_hits:
                    self._notify_safely(flag, result.tool_name)
        return result

    def _stop_notifications(self) -> None:
        """Tell the integration that the scan was cancelled (no new sends)."""
        stop = getattr(self.integration, "cancel_pending", None)
        if not callable(stop):
            return
        try:
            stop()
        except Exception:
            logger.warning(
                "[runner] Bildirim kuyruğu durdurulamadı; tarama yine kapanıyor."
            )

    def _notify_safely(self, flag: str, tool_name: str) -> None:
        """Keep ordinary optional-notification setup failures out of scans."""
        if self.integration is None:
            return
        try:
            self.integration.notify(flag, tool_name)
        except Exception:
            logger.warning(
                "[runner] Bildirim görevi başlatılamadı; tarama devam ediyor."
            )

    async def _run_and_track(
        self,
        coro: Awaitable[ToolResult],
        plugin_id: str = "unknown",
    ) -> ToolResult:
        """Backward-compatible helper for direct sequential callers."""
        result = await self._wrap_notify(coro, plugin_id)
        self._partial_results.append(result)
        self._results_by_plugin[plugin_id] = result
        plugin = self.registry.get(plugin_id)
        if plugin is not None:
            self._result_plugins[id(result)] = plugin
        self._plugin_states[plugin_id] = "recorded"
        self._flag_found |= self._result_has_reported_flag(result)
        return result

    @staticmethod
    def _timeout_result(plugin_id: str, exc: BaseException) -> ToolResult:
        detail = str(exc).strip() or "plugin time budget exhausted"
        return ToolResult(
            tool_name=plugin_id,
            command=[],
            return_code=None,
            stdout="",
            stderr=f"Plugin timed out: {detail}",
            flags_found=[],
            elapsed_seconds=0.0,
            timed_out=True,
        )

    @staticmethod
    def _error_result(plugin_id: str, exc: BaseException) -> ToolResult:
        return ToolResult(
            tool_name=plugin_id,
            command=[],
            return_code=None,
            stdout="",
            stderr=str(exc),
            flags_found=[],
            elapsed_seconds=0.0,
            skipped=True,
            error=True,
            skip_reason=f"Unhandled plugin exception: {exc}",
        )

    @staticmethod
    def _result_has_reported_flag(result: ToolResult) -> bool:
        return bool(result.flags_found) or any(result.extracted_flags.values())

    def _flag_sources(self, result: ToolResult, flag: str) -> list[str]:
        """Terminal sources for ``flag`` in ``result``, as its plugin declares."""
        # A formatter only labels flags its own result found.
        if flag not in result.flags_found and not any(
            flag in hits for hits in result.extracted_flags.values()
        ):
            return []
        plugin = self._result_plugins.get(id(result))
        if (
            plugin is not None
            and plugin.source_formatter is not None
            and plugin.plugin_id not in self._broken_source_formatters
        ):
            try:
                found = plugin.source_formatter(result, flag)
                if isinstance(found, str):
                    raise TypeError("expected an iterable of labels, not a string")
                sources = list(found)
                if not all(isinstance(source, str) for source in sources):
                    raise TypeError("source labels must be strings")
                return sources
            except Exception as exc:
                # Warn once; the tool name is used for the rest of this scan.
                self._broken_source_formatters.add(plugin.plugin_id)
                logger.warning(
                    f"[runner] '{plugin.plugin_id}' kaynak etiketi bozuk çıktı "
                    f"yeğenim, araç adını yazıyorum. ({exc})"
                )
        return tool_name_sources(result, flag)

    def _record_result(self, plugin: ToolPlugin, result: ToolResult) -> None:
        self._partial_results.append(result)
        self._results_by_plugin[plugin.plugin_id] = result
        self._result_plugins[id(result)] = plugin
        self._plugin_states[plugin.plugin_id] = "recorded"
        self._flag_found |= self._result_has_reported_flag(result)
        try:
            succeeded = bool(plugin.success_evaluator(result))
        except Exception as exc:
            logger.warning(
                f"[runner] '{plugin.plugin_id}' başarı denetimi bozuk çıktı "
                f"yeğenim, başarısız sayıyorum. ({exc})"
            )
            succeeded = False
        if succeeded:
            self._successful_plugins.add(plugin.plugin_id)
            self._successful_phases.add(plugin.phase)

    def _build_dynamic_mini_wordlist(self) -> list[str]:
        source_results: list[ToolResult] = []
        source_names: set[str] = set()
        for plugin in self.registry.plugins:
            if not plugin.contributes_to_mini_wordlist:
                continue
            result = self._results_by_plugin.get(plugin.plugin_id)
            if result is not None:
                source_results.append(result)
                source_names.add(result.tool_name)
        return _extract_mini_wordlist(
            source_results,
            source_tool_names=source_names,
        )

    def _attach_artifacts(self, result: ToolResult) -> None:
        """Attach passive next-stage artifacts and announce each value once."""
        budget_event = AnalysisLimit(
            "artifact_scan", "artifact_finding_limit", "stopped",
            MAX_ARTIFACT_FINDINGS, "findings",
        )
        if len(result.artifacts_found) > MAX_ARTIFACT_FINDINGS:
            record_analysis_limit(
                result.analysis_limits,
                replace(budget_event, observed=len(result.artifacts_found)),
            )
            del result.artifacts_found[MAX_ARTIFACT_FINDINGS:]
        existing = {
            (item.artifact_type, item.preview, item.decoded_preview)
            for item in result.artifacts_found
        }
        refused: dict[str, set[tuple[str, str, str | None]]] = {}
        for stream_name, content in (("stdout", result.stdout), ("stderr", result.stderr)):
            if not content:
                continue
            source = f"{result.tool_name}/{stream_name}"
            stream_event_source = f"artifact_scan/{stream_name}"
            remaining = max(0, MAX_ARTIFACT_FINDINGS - len(existing))
            stream_limits: list[AnalysisLimit] = []
            # Scan one finding past anything the budget could still keep. The
            # first ``remaining`` results are exactly what a
            # ``max_findings=remaining`` scan returns (same append order), so
            # retention is unchanged; the rest only show whether a genuinely
            # new artifact was refused; the event is decided after both
            # streams, since a later stream may still keep it.
            scanned = scan_artifacts(
                _artifact_scan_content(result.tool_name, content),
                source=source,
                max_findings=remaining + len(existing) + 1,
                include_possible=self.include_possible_artifacts,
                limits=stream_limits,
            )
            findings = scanned[:remaining]
            for event in stream_limits:
                if event.reason != budget_event.reason:
                    record_analysis_limit(
                        result.analysis_limits,
                        replace(event, source=stream_event_source),
                    )
            refused[stream_event_source] = {
                (item.artifact_type, item.preview, item.decoded_preview)
                for item in scanned[remaining:]
            }
            for finding in findings:
                key = (
                    finding.artifact_type,
                    finding.preview,
                    finding.decoded_preview,
                )
                if key in existing:
                    continue
                result.artifacts_found.append(finding)
                existing.add(key)
                if key in self._announced_artifacts:
                    continue
                self._announced_artifacts.add(key)

                label = _ARTIFACT_LABELS.get(
                    finding.artifact_type, finding.artifact_type
                )
                decoded = (
                    f" | çözülen önizleme: {finding.decoded_preview!r}"
                    if finding.decoded_preview is not None
                    else ""
                )
                self._ui_call(
                    "show_artifact",
                    f"[!] Yeğenim bak burada bir {label} buldum, "
                    "buraları bir eşele; sonraki aşama bu olabilir! "
                    f"[{finding.source}] [possible] → {finding.preview!r}{decoded}",
                )
        for stream_event_source, keys in refused.items():
            if keys - existing:
                record_analysis_limit(
                    result.analysis_limits,
                    replace(budget_event, source=stream_event_source),
                )

    def _build_report(self) -> ScanReport:
        """Construct the aggregate report, including partial cancellation state."""
        all_flags: list[str] = []
        all_artifacts: list[ArtifactFinding] = []
        seen_artifacts: set[tuple[str, str, str | None]] = set()

        for result in self._partial_results:
            for flag in result.flags_found:
                if flag not in all_flags:
                    all_flags.append(flag)
            for extracted_list in result.extracted_flags.values():
                for flag in extracted_list:
                    if flag not in all_flags:
                        all_flags.append(flag)
            for finding in result.artifacts_found:
                key = (
                    finding.artifact_type,
                    finding.preview,
                    finding.decoded_preview,
                )
                if key not in seen_artifacts:
                    seen_artifacts.add(key)
                    all_artifacts.append(finding)

        confidence = collect_flag_confidence(self._partial_results, all_flags)
        if all_flags:
            for flag in all_flags:
                sources: list[str] = []
                for result in self._partial_results:
                    for source in self._flag_sources(result, flag):
                        if source not in sources:
                            sources.append(source)
                if callable(getattr(self.ui, "show_classified_flag", None)):
                    classification = confidence[flag]
                    if classification.normalized_confidence != "confirmed":
                        observation = next(
                            (item for item in classification.evidence if item.kind == "ocr"
                             and item.normalized_confidence == classification.normalized_confidence),
                            None,
                        )
                        if observation is not None:
                            source = ">".join((observation.source, *observation.decoder_chain))
                            if source not in sources:
                                sources.append(source)
                    display_sources = [
                        escape_unsafe_text(source.replace("\n", r"\n").replace("\t", r"\t"))
                        for source in sources
                    ]
                    self._ui_call(
                        "show_classified_flag", flag, ", ".join(display_sources) or None,
                        classification.normalized_confidence,
                    )
                else:
                    self._ui_call("show_flag", flag, ", ".join(sources) or None)
        else:
            self._ui_call("show_no_flags")

        scan_status, plugins_not_run = self._execution_summary()
        provenance = self._provenance
        provenance_observations = (
            provenance.snapshot(input_unchanged=(
                self._target_integrity is not None and self._target_integrity.status == "metadata_unchanged"
            ))
            if provenance is not None else ProvenanceObservations()
        )
        return ScanReport(
            target_file=self._report_target or str(self.target.resolve()),
            flag_pattern=self.pattern_display,
            wordlist=str(self.wordlist) if self.wordlist else None,
            started_at=self._started_at or datetime.now(timezone.utc).isoformat(),
            finished_at=datetime.now(timezone.utc).isoformat(),
            all_flags=all_flags,
            tool_results=self._partial_results,
            all_artifacts=all_artifacts,
            retained_workspace=(
                str(self._retained_workspace)
                if self._retained_workspace is not None
                else None
            ),
            flag_pattern_source=self.pattern_source,
            scan_status=scan_status,
            plugins_not_run=plugins_not_run,
            target_integrity=self._target_integrity,
            tool_versions=self._tool_versions,
            full_scan=self._active_full_scan if scan_status is not None else None,
            artifact_provenance=provenance_observations if scan_status is not None else None,
            provenance_limits=provenance.limits() if provenance is not None else (),
            flag_confidence=confidence if scan_status is not None else None,
        )
