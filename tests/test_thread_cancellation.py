"""Cancellation of thread work in the binwalk, QR and OCR plugins (T2.7).

asyncio cannot stop a running thread. These tests check that a cancelled
plugin waits for its worker thread to stop before the cancellation
propagates, that the worker stops within a bound, and that it no longer
touches the workspace afterwards. Slow work is simulated with controlled
per-item delays, so the uncancelled work would run for several seconds.

Bound: a cancelled worker must stop within CANCEL_BOUND_SECONDS (1 s) of the
cancellation; with checkpoints per item it normally stops within one item.
"""
from __future__ import annotations

import asyncio
import re
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from dayi import image_analysis, scanner
from dayi.image_analysis import ImageSource
from dayi.persona import TerminalUI
from dayi.reporter import ScanReport, ToolResult
from dayi.runner import DayiRunner
from dayi.tools import binwalk as binwalk_plugin
from dayi.tools import ocr_scanner, qr_scanner
from dayi.tools._plugin import PluginContext, PluginPhase, PluginRegistry, ToolPlugin

FLAG = "FLAG{t27}"
PATTERN = re.compile(r"FLAG\{[^}]+\}")
CANCEL_BOUND_SECONDS = 1.0
# Outer bound for every await in these tests.
OUTER_TIMEOUT_SECONDS = 15.0
# Time to watch a stopped worker for further activity.
QUIET_PERIOD_SECONDS = 0.2


class _SlowItems:
    """Count calls and sleep per call; records whether each path still existed."""

    def __init__(self, delay: float, result: object) -> None:
        self.delay = delay
        self.result = result
        self.calls = 0
        self.started = threading.Event()
        self.missing_paths: list[Path] = []
        self._lock = threading.Lock()

    def __call__(self, path, *_args, **_kwargs):
        with self._lock:
            self.calls += 1
        if not Path(path).exists():
            self.missing_paths.append(Path(path))
        self.started.set()
        time.sleep(self.delay)
        return self.result


class _WatchedSlowItems(_SlowItems):
    """_SlowItems that also signals when a path under ``watch`` is reached."""

    def __init__(self, delay: float, result: object, watch: Path) -> None:
        super().__init__(delay, result)
        self.watch = watch
        self.watched = threading.Event()
        self.unwatched_calls = 0

    def __call__(self, path, *args, **kwargs):
        if Path(path).is_relative_to(self.watch):
            self.watched.set()
        else:
            self.unwatched_calls += 1
        return super().__call__(path, *args, **kwargs)


class _ExitRecorder:
    """Wrap a worker function and record when it returned or raised."""

    def __init__(self, function) -> None:
        self.function = function
        self.exits: list[float] = []
        # Whether the first argument (the scanned path) still existed on exit,
        # i.e. whether workspace cleanup came after the worker stopped.
        self.path_existed_at_exit: list[bool] = []

    def __call__(self, *args, **kwargs):
        try:
            return self.function(*args, **kwargs)
        finally:
            self.path_existed_at_exit.append(Path(args[0]).exists())
            self.exits.append(time.monotonic())


async def _wait_until(event: threading.Event, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not event.is_set():
        if time.monotonic() >= deadline:
            raise AssertionError("worker did not start")
        await asyncio.sleep(0.005)


class _CancellationCase(unittest.IsolatedAsyncioTestCase):
    async def cancel_after_start(self, coro, started: threading.Event, exits: list[float]):
        """Cancel ``coro`` once its worker started; return (task, latencies)."""
        task = asyncio.ensure_future(coro)
        await _wait_until(started)
        cancelled_at = time.monotonic()
        task.cancel()
        done, _pending = await asyncio.wait({task}, timeout=OUTER_TIMEOUT_SECONDS)
        finished_at = time.monotonic()
        self.assertIn(task, done, "cancelled task did not finish")
        self.assertTrue(task.cancelled(), "cancellation was not propagated")
        # The worker must have returned before the cancellation reached us.
        self.assertTrue(exits, "worker thread was still running after cancellation")
        return {
            "coroutine": finished_at - cancelled_at,
            "worker": exits[0] - cancelled_at,
        }

    def assertQuiet(self, slow: _SlowItems) -> None:
        before = slow.calls
        time.sleep(QUIET_PERIOD_SECONDS)
        self.assertEqual(slow.calls, before, "worker kept running after cancellation")


def _binwalk_command(file_count: int):
    async def command(cmd, tool_name, timeout, cwd=None, **_kwargs):
        extracted = Path(cmd[cmd.index("-C") + 1]) / "_target.bin.extracted"
        extracted.mkdir(parents=True)
        for index in range(file_count):
            (extracted / f"member{index:04d}.txt").write_text("data", encoding="utf-8")
        return 0, "", "", 0.01, False

    return command


class BinwalkCancellationTests(_CancellationCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.target = self.root / "target.bin"
        self.target.write_bytes(b"fixture")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    async def test_cancel_during_slow_directory_scan_stops_the_walk(self) -> None:
        # 200 files x 20 ms = 4 s of uncancelled work.
        slow = _SlowItems(0.02, ([], 0, False))
        recorder = _ExitRecorder(scanner.scan_directory)
        with (
            patch.object(binwalk_plugin, "is_tool_available", return_value=True),
            patch.object(binwalk_plugin, "async_run_command", side_effect=_binwalk_command(200)),
            patch.object(scanner, "_scan_file", slow),
            patch.object(binwalk_plugin, "scan_directory", recorder),
        ):
            latency = await self.cancel_after_start(
                binwalk_plugin.run_binwalk(self.target, PATTERN, workspace=self.root / "bw"),
                slow.started,
                recorder.exits,
            )
            self.assertQuiet(slow)
        self.assertLess(latency["worker"], CANCEL_BOUND_SECONDS)
        self.assertLess(latency["coroutine"], CANCEL_BOUND_SECONDS)
        self.assertLess(slow.calls, 200)
        self.assertEqual(slow.missing_paths, [])

    async def test_cancel_during_target_copy_stops_the_copy(self) -> None:
        self.target.write_bytes(b"x" * (8 * 1024))
        chunks = _SlowItems(0.02, None)
        recorder = _ExitRecorder(binwalk_plugin._copy_target_safely)

        class _SlowSource:
            def __init__(self, handle) -> None:
                self.handle = handle

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return self.handle.__exit__(*args)

            def read(self, size: int) -> bytes:
                chunks(self.handle.name)
                return self.handle.read(16)

        original_open = Path.open

        def slow_open(path, mode="r", *args, **kwargs):
            handle = original_open(path, mode, *args, **kwargs)
            if path == self.target and "r" in mode:
                return _SlowSource(handle)
            return handle

        with (
            patch.object(binwalk_plugin, "is_tool_available", return_value=True),
            patch.object(Path, "open", slow_open),
            patch.object(binwalk_plugin, "_copy_target_safely", recorder),
        ):
            latency = await self.cancel_after_start(
                binwalk_plugin.run_binwalk(self.target, PATTERN, workspace=self.root / "bw"),
                chunks.started,
                recorder.exits,
            )
            self.assertQuiet(chunks)
        self.assertLess(latency["worker"], CANCEL_BOUND_SECONDS)
        # 8 KiB in 16-byte reads would be 512 reads.
        self.assertLess(chunks.calls, 512)

    async def test_uncancelled_scan_still_reports_extracted_flags(self) -> None:
        async def command(cmd, tool_name, timeout, cwd=None, **_kwargs):
            extracted = Path(cmd[cmd.index("-C") + 1]) / "_target.bin.extracted"
            extracted.mkdir(parents=True)
            (extracted / "flag.txt").write_text(FLAG, encoding="utf-8")
            return 0, "", "", 0.01, False

        with (
            patch.object(binwalk_plugin, "is_tool_available", return_value=True),
            patch.object(binwalk_plugin, "async_run_command", side_effect=command),
        ):
            result = await asyncio.wait_for(
                binwalk_plugin.run_binwalk(self.target, PATTERN, workspace=self.root / "bw"),
                OUTER_TIMEOUT_SECONDS,
            )
        self.assertEqual(result.flags_found, [FLAG])
        self.assertEqual(result.extracted_flags, {"flag.txt": [FLAG]})
        self.assertFalse(result.timed_out)

    async def test_cancelling_one_scan_leaves_a_concurrent_scan_untouched(self) -> None:
        victim_workspace = self.root / "bw"
        slow = _WatchedSlowItems(0.01, ([], 0, False), victim_workspace)
        survivor_target = self.root / "other" / "target.bin"
        survivor_target.parent.mkdir()
        survivor_target.write_bytes(b"fixture")
        recorder = _ExitRecorder(scanner.scan_directory)
        with (
            patch.object(binwalk_plugin, "is_tool_available", return_value=True),
            patch.object(binwalk_plugin, "async_run_command", side_effect=_binwalk_command(60)),
            patch.object(scanner, "_scan_file", slow),
            patch.object(binwalk_plugin, "scan_directory", recorder),
        ):
            survivor = asyncio.ensure_future(binwalk_plugin.run_binwalk(
                survivor_target, PATTERN, workspace=self.root / "bw-survivor"
            ))
            # Cancel only once the victim's own scan is running.
            await self.cancel_after_start(
                binwalk_plugin.run_binwalk(self.target, PATTERN, workspace=victim_workspace),
                slow.watched,
                recorder.exits,
            )
            result = await asyncio.wait_for(survivor, OUTER_TIMEOUT_SECONDS)
        self.assertIsInstance(result, ToolResult)
        self.assertFalse(result.timed_out)
        self.assertEqual(len(recorder.exits), 2)
        # The survivor scanned every one of its 60 files.
        self.assertEqual(slow.unwatched_calls, 60)


class _QuietUI(TerminalUI):
    pass


def _not_run(report: ScanReport) -> dict[str, str]:
    assert report.plugins_not_run is not None
    return {item.plugin_id: item.reason for item in report.plugins_not_run}


class RunnerCancellationTests(_CancellationCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.target = self.root / "target.bin"
        self.target.write_bytes(b"fixture")
        self.workspaces = self.root / "workspaces"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _runner(self, plugins) -> DayiRunner:
        return DayiRunner(
            self.target,
            PATTERN,
            wordlist=None,
            registry=PluginRegistry(tuple(plugins)),
            ui=_QuietUI(),
            workspace_parent=self.workspaces,
        )

    @staticmethod
    def _binwalk() -> ToolPlugin:
        return ToolPlugin("binwalk", PluginPhase.CONCURRENT, 40, binwalk_plugin._plugin_run)

    def _patches(self, slow: _SlowItems, recorder: _ExitRecorder, files: int = 200):
        return (
            patch.object(binwalk_plugin, "is_tool_available", return_value=True),
            patch.object(binwalk_plugin, "async_run_command", side_effect=_binwalk_command(files)),
            patch.object(scanner, "_scan_file", slow),
            patch.object(binwalk_plugin, "scan_directory", recorder),
        )

    async def test_early_stop_waits_for_the_worker_before_workspace_cleanup(self) -> None:
        slow = _SlowItems(0.02, ([], 0, False))
        recorder = _ExitRecorder(scanner.scan_directory)

        async def winner(context: PluginContext) -> ToolResult:
            await _wait_until(slow.started)
            return ToolResult(
                tool_name="winner", command=["winner"], return_code=0,
                stdout="", stderr="", flags_found=[FLAG], elapsed_seconds=0.0,
            )

        runner = self._runner([
            ToolPlugin("winner", PluginPhase.CONCURRENT, 1, winner),
            self._binwalk(),
        ])
        p1, p2, p3, p4 = self._patches(slow, recorder)
        with p1, p2, p3, p4:
            started = time.monotonic()
            report = await asyncio.wait_for(runner.run_all(), OUTER_TIMEOUT_SECONDS)
            elapsed = time.monotonic() - started
            self.assertQuiet(slow)
        self.assertEqual(report.scan_status, "early_stopped")
        self.assertEqual(_not_run(report), {"binwalk": "cancelled_early_stop"})
        self.assertEqual(report.all_flags, [FLAG])
        self.assertEqual(recorder.path_existed_at_exit, [True])
        self.assertEqual(slow.missing_paths, [])
        self.assertLess(elapsed, 4.0)
        self.assertEqual(list(self.workspaces.iterdir()), [])

    async def test_user_cancel_waits_for_the_worker_and_reports_cancelled(self) -> None:
        slow = _SlowItems(0.02, ([], 0, False))
        recorder = _ExitRecorder(scanner.scan_directory)
        runner = self._runner([self._binwalk()])
        p1, p2, p3, p4 = self._patches(slow, recorder)
        with p1, p2, p3, p4:
            latency = await self.cancel_after_start(runner.run_all(), slow.started, recorder.exits)
            self.assertQuiet(slow)
        report = runner._last_report
        assert report is not None
        self.assertEqual(report.scan_status, "cancelled")
        self.assertEqual(_not_run(report), {"binwalk": "cancelled_user_cancel"})
        self.assertEqual(report.tool_results, [])
        self.assertLess(latency["worker"], CANCEL_BOUND_SECONDS)
        self.assertEqual(recorder.path_existed_at_exit, [True])
        self.assertEqual(slow.missing_paths, [])
        self.assertEqual(list(self.workspaces.iterdir()), [])

    async def test_scan_after_a_cancelled_scan_completes_normally(self) -> None:
        slow = _SlowItems(0.02, ([], 0, False))
        recorder = _ExitRecorder(scanner.scan_directory)
        runner = self._runner([self._binwalk()])
        p1, p2, p3, p4 = self._patches(slow, recorder)
        with p1, p2, p3, p4:
            await self.cancel_after_start(runner.run_all(), slow.started, recorder.exits)

        async def command(cmd, tool_name, timeout, cwd=None, **_kwargs):
            extracted = Path(cmd[cmd.index("-C") + 1]) / "_target.bin.extracted"
            extracted.mkdir(parents=True)
            (extracted / "flag.txt").write_text(FLAG, encoding="utf-8")
            return 0, "", "", 0.01, False

        with (
            patch.object(binwalk_plugin, "is_tool_available", return_value=True),
            patch.object(binwalk_plugin, "async_run_command", side_effect=command),
        ):
            report = await asyncio.wait_for(runner.run_all(), OUTER_TIMEOUT_SECONDS)
        self.assertEqual(report.scan_status, "completed")
        self.assertEqual(report.all_flags, [FLAG])
        self.assertEqual(_not_run(report), {})


class _QRAndOCRCase(_CancellationCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.target = self.root / "target.bin"
        self.target.write_bytes(b"\x89PNG\r\n\x1a\nfixture")
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def fill_workspace(self, count: int) -> None:
        for index in range(count):
            (self.workspace / f"file{index:04d}.bin").write_bytes(b"not an image")

    def source(self) -> ImageSource:
        return ImageSource(self.target, "target:target.bin", "PNG", self.target.stat().st_size, "a" * 64)


class QRCancellationTests(_QRAndOCRCase):
    async def test_cancel_during_image_discovery_stops_the_walk(self) -> None:
        self.fill_workspace(200)
        slow = _SlowItems(0.02, None)
        recorder = _ExitRecorder(image_analysis.discover_images)
        with (
            patch.object(image_analysis, "detect_image_magic", slow),
            patch.object(qr_scanner, "discover_images", recorder),
        ):
            latency = await self.cancel_after_start(
                qr_scanner.run_qr_scanner(
                    self.target, self.workspace, PATTERN,
                    backend=qr_scanner.QRBackend("zbarimg", "zbarimg"),
                ),
                slow.started,
                recorder.exits,
            )
            self.assertQuiet(slow)
        self.assertLess(latency["worker"], CANCEL_BOUND_SECONDS)
        self.assertLess(slow.calls, 200)

    async def test_cancel_during_dimension_inspection_waits_for_the_inspection(self) -> None:
        release = threading.Event()
        started = threading.Event()
        exits: list[float] = []

        def inspect(path, *_args, **_kwargs):
            started.set()
            try:
                release.wait(OUTER_TIMEOUT_SECONDS)
                return 1, 1, 1
            finally:
                exits.append(time.monotonic())

        events: list[threading.Event] = []
        helper = qr_scanner.run_cancellable_thread

        async def spy(work):
            def recorded(event: threading.Event):
                events.append(event)
                return work(event)

            return await helper(recorded)

        with (
            patch.object(qr_scanner, "discover_images", return_value=(self.source(),)),
            patch.object(qr_scanner, "inspect_image_dimensions", inspect),
            patch.object(qr_scanner, "run_cancellable_thread", spy),
        ):
            task = asyncio.ensure_future(qr_scanner.run_qr_scanner(
                self.target, self.workspace, PATTERN,
                backend=qr_scanner.QRBackend("zbarimg", "zbarimg"),
            ))
            await _wait_until(started)
            task.cancel()
            # The helper received the cancellation (inspection's event set) ...
            await _wait_until(events[-1])
            # ... but a single inspection is not interruptible; the plugin waits for it.
            self.assertFalse(task.done())
            self.assertEqual(exits, [])
            release.set()
            done, _pending = await asyncio.wait({task}, timeout=OUTER_TIMEOUT_SECONDS)
        self.assertIn(task, done)
        self.assertTrue(task.cancelled())
        self.assertEqual(len(exits), 1)


class _SlowEngine:
    class Output:
        DICT = "dict"

    def __init__(self, delay: float) -> None:
        self.delay = delay
        self.calls = 0
        self.started = threading.Event()

    def image_to_data(self, _image, **_kwargs):
        self.calls += 1
        self.started.set()
        time.sleep(self.delay)
        return {"text": [], "conf": [], "left": [], "top": [], "width": [], "height": []}

    def image_to_string(self, _image, **_kwargs):
        return ""


class _Image:
    size = (80, 40)
    n_frames = 1

    def __enter__(self):
        return self

    def __exit__(self, *_args) -> None:
        return None

    def load(self) -> None:
        return None


class _Images:
    @staticmethod
    def open(_path) -> _Image:
        return _Image()


class OCRCancellationTests(_QRAndOCRCase):
    def ocr_patches(self, engine):
        return (
            patch.object(
                ocr_scanner, "_load_ocr_dependencies",
                return_value=ocr_scanner.OCRDependencies(_Images, engine),
            ),
            patch.object(ocr_scanner.shutil, "which", return_value="/controlled/tesseract"),
            patch.object(ocr_scanner, "_probe_ocr_languages", return_value=("eng",)),
        )

    async def test_cancel_during_image_discovery_stops_the_walk(self) -> None:
        self.fill_workspace(200)
        slow = _SlowItems(0.02, None)
        recorder = _ExitRecorder(image_analysis.discover_images)
        with (
            patch.object(image_analysis, "detect_image_magic", slow),
            patch.object(ocr_scanner, "discover_images", recorder),
        ):
            latency = await self.cancel_after_start(
                ocr_scanner.run_ocr_scanner(self.target, self.workspace, PATTERN),
                slow.started,
                recorder.exits,
            )
            self.assertQuiet(slow)
        self.assertLess(latency["worker"], CANCEL_BOUND_SECONDS)
        self.assertLess(slow.calls, 200)

    async def test_cancel_during_in_thread_ocr_stops_further_invocations(self) -> None:
        # This fake path makes 3 engine calls; 3 x 400 ms = 1.2 s uncancelled.
        # Cancellation lands during the first call, which is not interruptible.
        engine = _SlowEngine(0.4)
        recorder = _ExitRecorder(ocr_scanner._process_image_sync)
        p1, p2, p3 = self.ocr_patches(engine)
        with (
            p1, p2, p3,
            patch.object(ocr_scanner, "discover_images", return_value=(self.source(),)),
            patch.object(ocr_scanner, "_process_image_sync", recorder),
        ):
            latency = await self.cancel_after_start(
                ocr_scanner.run_ocr_scanner(
                    self.target, self.workspace, PATTERN, exhaustive=True,
                ),
                engine.started,
                recorder.exits,
            )
            before = engine.calls
            time.sleep(QUIET_PERIOD_SECONDS)
            self.assertEqual(engine.calls, before)
        self.assertLess(latency["worker"], CANCEL_BOUND_SECONDS)
        self.assertLess(engine.calls, 3)

    async def test_in_thread_ocr_time_budget_stops_the_worker(self) -> None:
        engine = _SlowEngine(0.4)
        p1, p2, p3 = self.ocr_patches(engine)
        with (
            p1, p2, p3,
            patch.object(ocr_scanner, "discover_images", return_value=(self.source(),)),
        ):
            started = time.monotonic()
            result = await asyncio.wait_for(
                ocr_scanner.run_ocr_scanner(
                    self.target, self.workspace, PATTERN, timeout=1.0, exhaustive=True,
                ),
                OUTER_TIMEOUT_SECONDS,
            )
            elapsed = time.monotonic() - started
            before = engine.calls
            time.sleep(QUIET_PERIOD_SECONDS)
            self.assertEqual(engine.calls, before)
        self.assertTrue(result.timed_out)
        self.assertIn("OCR total budget exhausted", result.stderr)
        # Budget (1 s) + at most one 0.4 s engine call past the deadline + slack.
        self.assertLess(elapsed, 1.0 + 0.4 + 1.0)

    async def test_uncancelled_in_thread_ocr_is_unchanged(self) -> None:
        engine = _SlowEngine(0.0)
        p1, p2, p3 = self.ocr_patches(engine)
        with (
            p1, p2, p3,
            patch.object(ocr_scanner, "discover_images", return_value=(self.source(),)),
        ):
            result = await asyncio.wait_for(
                ocr_scanner.run_ocr_scanner(self.target, self.workspace, PATTERN),
                OUTER_TIMEOUT_SECONDS,
            )
        self.assertEqual(result.return_code, 0)
        self.assertFalse(result.timed_out)
        self.assertGreater(engine.calls, 0)


if __name__ == "__main__":
    unittest.main()
