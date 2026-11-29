"""Cooperative cancellation helper and worker checkpoints (T2.7)."""
from __future__ import annotations

import asyncio
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from dayi import image_analysis, scanner
from dayi.cancellation import WorkCancelled, check_cancelled, run_cancellable_thread
from dayi.tools import binwalk as binwalk_plugin
from dayi.tools import ocr_scanner

OUTER_TIMEOUT_SECONDS = 15.0
CANCEL_BOUND_SECONDS = 1.0


def _cooperative_loop(started: threading.Event, finished: list[float], *, steps: int = 500):
    """Work that checks its event every 10 ms; 5 s if never cancelled."""

    def work(cancel_event: threading.Event) -> str:
        started.set()
        try:
            for _ in range(steps):
                check_cancelled(cancel_event)
                time.sleep(0.01)
            return "done"
        finally:
            finished.append(time.monotonic())

    return work


async def _wait_until(event: threading.Event, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not event.is_set():
        if time.monotonic() >= deadline:
            raise AssertionError("worker did not start")
        await asyncio.sleep(0.005)


class CheckCancelledTests(unittest.TestCase):
    def test_none_and_unset_events_do_not_raise(self) -> None:
        check_cancelled(None)
        check_cancelled(threading.Event())

    def test_set_event_raises(self) -> None:
        event = threading.Event()
        event.set()
        with self.assertRaises(WorkCancelled):
            check_cancelled(event)

    def test_work_cancelled_is_not_an_asyncio_cancellation(self) -> None:
        self.assertFalse(issubclass(WorkCancelled, asyncio.CancelledError))
        self.assertTrue(issubclass(WorkCancelled, Exception))


class RunCancellableThreadTests(unittest.IsolatedAsyncioTestCase):
    async def test_normal_completion_returns_the_result_with_a_fresh_event(self) -> None:
        events: list[threading.Event] = []

        def work(cancel_event: threading.Event) -> int:
            events.append(cancel_event)
            return 42

        self.assertEqual(await run_cancellable_thread(work), 42)
        self.assertEqual(await run_cancellable_thread(work), 42)
        self.assertEqual(len(events), 2)
        self.assertIsNot(events[0], events[1])
        self.assertFalse(any(event.is_set() for event in events))

    async def test_worker_exceptions_propagate_unchanged(self) -> None:
        def work(_cancel_event: threading.Event) -> None:
            raise ValueError("boom")

        with self.assertRaisesRegex(ValueError, "boom"):
            await run_cancellable_thread(work)

    async def test_work_runs_outside_the_event_loop_thread(self) -> None:
        loop_thread = threading.get_ident()
        worker_thread = await run_cancellable_thread(lambda _event: threading.get_ident())
        self.assertNotEqual(worker_thread, loop_thread)

    async def test_cancel_before_start_never_runs_the_work(self) -> None:
        calls: list[int] = []
        task = asyncio.ensure_future(run_cancellable_thread(lambda _event: calls.append(1)))
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.05)
        self.assertEqual(calls, [])

    async def test_cancel_during_work_sets_the_event_and_waits_for_the_worker(self) -> None:
        started = threading.Event()
        finished: list[float] = []
        task = asyncio.ensure_future(run_cancellable_thread(_cooperative_loop(started, finished)))
        await _wait_until(started)
        cancelled_at = time.monotonic()
        task.cancel()
        done, _pending = await asyncio.wait({task}, timeout=OUTER_TIMEOUT_SECONDS)
        self.assertIn(task, done)
        self.assertTrue(task.cancelled())
        # The worker returned before the cancellation reached the caller.
        self.assertEqual(len(finished), 1)
        self.assertLess(finished[0] - cancelled_at, CANCEL_BOUND_SECONDS)

    async def test_a_late_result_after_cancellation_is_discarded(self) -> None:
        started = threading.Event()
        release = threading.Event()

        def work(_cancel_event: threading.Event) -> str:
            started.set()
            release.wait(OUTER_TIMEOUT_SECONDS)
            return "late"

        task = asyncio.ensure_future(run_cancellable_thread(work))
        await _wait_until(started)
        task.cancel()
        await asyncio.sleep(0.05)
        self.assertFalse(task.done())
        release.set()
        with self.assertRaises(asyncio.CancelledError):
            await asyncio.wait_for(task, OUTER_TIMEOUT_SECONDS)

    async def test_an_error_after_cancellation_does_not_replace_the_cancellation(self) -> None:
        started = threading.Event()

        def work(cancel_event: threading.Event) -> None:
            started.set()
            cancel_event.wait(OUTER_TIMEOUT_SECONDS)
            raise OSError("raised while stopping")

        task = asyncio.ensure_future(run_cancellable_thread(work))
        await _wait_until(started)
        task.cancel()
        done, _pending = await asyncio.wait({task}, timeout=OUTER_TIMEOUT_SECONDS)
        self.assertIn(task, done)
        self.assertTrue(task.cancelled())

    async def test_repeated_cancellation_still_waits_for_the_worker(self) -> None:
        started = threading.Event()
        saw_cancel = threading.Event()
        release = threading.Event()
        finished: list[float] = []

        def work(cancel_event: threading.Event) -> None:
            started.set()
            try:
                cancel_event.wait(OUTER_TIMEOUT_SECONDS)
                saw_cancel.set()
                release.wait(OUTER_TIMEOUT_SECONDS)
            finally:
                finished.append(time.monotonic())

        task = asyncio.ensure_future(run_cancellable_thread(work))
        await _wait_until(started)
        task.cancel()
        # The helper has received the first cancellation and is waiting.
        await _wait_until(saw_cancel)
        self.assertTrue(task.cancel())
        for _ in range(5):
            await asyncio.sleep(0)
        self.assertFalse(task.done())
        self.assertEqual(finished, [])
        release.set()
        done, _pending = await asyncio.wait({task}, timeout=OUTER_TIMEOUT_SECONDS)
        self.assertIn(task, done)
        self.assertTrue(task.cancelled())
        self.assertEqual(len(finished), 1)

    async def test_cancel_all_tasks_sweep_still_waits_for_the_worker(self) -> None:
        # asyncio.run() cancels every task at shutdown (Ctrl+C); the worker
        # itself must not be one of them.
        started = threading.Event()
        finished: list[float] = []
        task = asyncio.ensure_future(run_cancellable_thread(_cooperative_loop(started, finished)))
        await _wait_until(started)
        current = asyncio.current_task()
        for other in asyncio.all_tasks():
            if other is not current:
                other.cancel()
        done, _pending = await asyncio.wait({task}, timeout=OUTER_TIMEOUT_SECONDS)
        self.assertIn(task, done)
        self.assertTrue(task.cancelled())
        self.assertEqual(len(finished), 1)

    async def test_timeout_is_still_reported_as_timeout(self) -> None:
        started = threading.Event()
        finished: list[float] = []
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(
                run_cancellable_thread(_cooperative_loop(started, finished)), 0.1
            )
        self.assertEqual(len(finished), 1)

    async def test_cancelling_one_operation_does_not_signal_another(self) -> None:
        started = [threading.Event(), threading.Event()]
        finished: list[list[float]] = [[], []]
        victim = asyncio.ensure_future(
            run_cancellable_thread(_cooperative_loop(started[0], finished[0]))
        )
        survivor = asyncio.ensure_future(
            run_cancellable_thread(_cooperative_loop(started[1], finished[1], steps=20))
        )
        await _wait_until(started[0])
        await _wait_until(started[1])
        victim.cancel()
        self.assertEqual(await asyncio.wait_for(survivor, OUTER_TIMEOUT_SECONDS), "done")
        done, _pending = await asyncio.wait({victim}, timeout=OUTER_TIMEOUT_SECONDS)
        self.assertIn(victim, done)
        self.assertTrue(victim.cancelled())


def _set_event() -> threading.Event:
    event = threading.Event()
    event.set()
    return event


class WorkerCheckpointTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.tree = self.root / "tree"
        (self.tree / "sub").mkdir(parents=True)
        for index in range(5):
            (self.tree / "sub" / f"f{index}.txt").write_text("data", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_scan_directory_checks_before_each_file(self) -> None:
        calls: list[Path] = []

        def fake(filepath, *_args, **_kwargs):
            calls.append(filepath)
            return [], 0, False

        with patch.object(scanner, "_scan_file", fake):
            with self.assertRaises(WorkCancelled):
                scanner.scan_directory(
                    self.tree, scanner.get_builtin_flag_pattern(), cancel_event=_set_event()
                )
            self.assertEqual(calls, [])
            # Without an event (or with an unset one) every file is scanned.
            scanner.scan_directory(self.tree, scanner.get_builtin_flag_pattern())
            self.assertEqual(len(calls), 5)
            scanner.scan_directory(
                self.tree, scanner.get_builtin_flag_pattern(), cancel_event=threading.Event()
            )
            self.assertEqual(len(calls), 10)

    def test_streamed_file_checks_between_chunks(self) -> None:
        large = self.root / "large"
        large.mkdir()
        (large / "big.bin").write_bytes(b"a" * 4096)
        event = threading.Event()
        fed: list[int] = []
        original_feed = scanner._BuiltinFlagStream.feed

        def feed(stream, piece):
            fed.append(len(piece))
            event.set()
            return original_feed(stream, piece)

        limits: list[scanner.AnalysisLimit] = []
        with (
            patch.object(scanner, "MAX_SCAN_FILE_BYTES", 64),
            patch.object(scanner, "_STREAM_CHUNK_BYTES", 256),
            patch.object(scanner._BuiltinFlagStream, "feed", feed),
        ):
            with self.assertRaises(WorkCancelled):
                scanner.scan_directory(
                    large, scanner.get_builtin_flag_pattern(),
                    limits=limits, cancel_event=event,
                )
        # The first piece is the already-read head (MAX_SCAN_FILE_BYTES + 1).
        self.assertEqual(fed, [65])
        self.assertEqual(limits, [])

    def test_scan_file_keeps_its_signature(self) -> None:
        hits = scanner.scan_file(self.tree / "sub" / "f0.txt", scanner.get_builtin_flag_pattern())
        self.assertEqual(hits, [])

    def test_binwalk_helpers_check_the_event(self) -> None:
        target = self.root / "target.bin"
        target.write_bytes(b"x" * 10)
        with self.assertRaises(WorkCancelled):
            binwalk_plugin._copy_target_safely(target, self.root / "copy", cancel_event=_set_event())
        with self.assertRaises(WorkCancelled):
            binwalk_plugin._find_extraction_directory(self.tree, "missing", cancel_event=_set_event())
        with self.assertRaises(WorkCancelled):
            binwalk_plugin._validate_extraction_budget(self.tree, cancel_event=_set_event())
        # Unchanged without an event.
        binwalk_plugin._copy_target_safely(target, self.root / "copy2")
        self.assertEqual((self.root / "copy2").read_bytes(), b"x" * 10)
        self.assertEqual(binwalk_plugin._find_extraction_directory(self.tree, "missing"), self.tree / "sub")
        binwalk_plugin._validate_extraction_budget(self.tree)

    def _wide_tree(self) -> Path:
        wide = self.root / "wide"
        for index in range(40):
            (wide / f"d{index:02d}").mkdir(parents=True)
        return wide

    def _cancel_on_first_child_call(self, method: str, wide: Path, event: threading.Event):
        """Patch ``Path.<method>`` to set ``event`` on its first call for a child of ``wide``."""
        calls: list[Path] = []
        original = getattr(Path, method)

        def wrapper(path, *args, **kwargs):
            if path.parent == wide:
                calls.append(path)
                event.set()
            return original(path, *args, **kwargs)

        return calls, patch.object(Path, method, wrapper)

    def test_directory_pruning_checks_the_event_per_name(self) -> None:
        # Subdirectory names come from untrusted extracted content; a wide
        # directory must not make the worker check every remaining name.
        wide = self._wide_tree()
        target = self.root / "target.png"
        target.write_bytes(b"\x89PNG\r\n\x1a\nfixture")
        walks = {
            "scan_directory": lambda event: scanner.scan_directory(
                wide, scanner.get_builtin_flag_pattern(), cancel_event=event
            ),
            "discover_images": lambda event: image_analysis.discover_images(
                target, wide, cancel_event=event
            ),
            "_find_extraction_directory": lambda event: binwalk_plugin._find_extraction_directory(
                wide, "missing", cancel_event=event
            ),
            "_validate_extraction_budget": lambda event: binwalk_plugin._validate_extraction_budget(
                wide, cancel_event=event
            ),
        }
        for name, walk in walks.items():
            with self.subTest(walk=name):
                event = threading.Event()
                calls, patcher = self._cancel_on_first_child_call("is_symlink", wide, event)
                with patcher, self.assertRaises(WorkCancelled):
                    walk(event)
                self.assertEqual(len(calls), 1)

    def test_extraction_candidates_check_the_event_per_name(self) -> None:
        wide = self._wide_tree()
        event = threading.Event()
        calls, patcher = self._cancel_on_first_child_call("resolve", wide, event)
        with patcher, self.assertRaises(WorkCancelled):
            binwalk_plugin._find_extraction_directory(wide, "missing", cancel_event=event)
        self.assertEqual(len(calls), 1)

    def test_discover_images_checks_the_event(self) -> None:
        target = self.root / "target.png"
        target.write_bytes(b"\x89PNG\r\n\x1a\nfixture")
        with self.assertRaises(WorkCancelled):
            image_analysis.discover_images(target, self.tree, cancel_event=_set_event())
        self.assertEqual(len(image_analysis.discover_images(target, self.tree)), 1)

    def test_bounded_digest_checks_between_chunks(self) -> None:
        path = self.root / "image.bin"
        path.write_bytes(b"x" * 10)
        with self.assertRaises(WorkCancelled):
            image_analysis._bounded_digest(path, cancel_event=_set_event())
        self.assertIsNotNone(image_analysis._bounded_digest(path))

    def test_in_thread_ocr_checks_the_event(self) -> None:
        class _Engine:
            calls = 0

            def image_to_string(self, _image, **_kwargs):
                self.calls += 1
                return ""

        class _Image:
            size = (80, 40)
            n_frames = 1

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def load(self):
                return None

        class _Images:
            @staticmethod
            def open(_path):
                return _Image()

        engine = _Engine()
        dependencies = ocr_scanner.OCRDependencies(_Images, engine)
        args = (
            self.root / "image.png", "target:image.png", dependencies, "eng", True,
            time.monotonic() + 30, scanner.get_builtin_flag_pattern(), 30, 1 << 20,
        )
        with self.assertRaises(WorkCancelled):
            ocr_scanner._process_image_sync(*args, cancel_event=_set_event())
        self.assertEqual(engine.calls, 0)
        ocr_scanner._process_image_sync(*args)
        self.assertGreater(engine.calls, 0)


if __name__ == "__main__":
    unittest.main()
