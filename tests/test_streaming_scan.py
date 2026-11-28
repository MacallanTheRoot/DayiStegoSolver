"""Bounded streaming flag scan for large extracted files (T2.4).

Only the trusted built-in pattern is streamed: its matches have a fixed
maximum width, so a streamed scan must give exactly the whole-text result.
Custom patterns keep the existing skip above the whole-file limit.
"""
import asyncio
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import textwrap
import types
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import AsyncMock, patch

import dayi.scanner as scanner
from dayi.reporter import ToolResult
from dayi.runner import DayiRunner
from dayi.scanner import (
    AnalysisLimit,
    BoundedFlagPattern,
    build_flag_pattern_config,
    get_builtin_flag_pattern,
    scan_directory,
    scan_file,
)
from dayi.tools._plugin import PluginContext, PluginPhase, PluginRegistry, ToolPlugin

BUILTIN = get_builtin_flag_pattern()
REPO_ROOT = Path(__file__).resolve().parents[1]
MIB = 1024 * 1024


def reference(data: bytes) -> list[str]:
    """What a whole-text scan of the same bytes returns."""
    return scanner._collect_matches(BUILTIN, data.decode("utf-8", errors="replace"))


@contextmanager
def small_limits(whole: int = 0, chunk: int = 7, cap: int = 1 << 20):
    """Force streaming of tiny files with tiny chunks (logic, not size)."""
    with patch.object(scanner, "MAX_SCAN_FILE_BYTES", whole), patch.object(
        scanner, "_STREAM_CHUNK_BYTES", chunk
    ), patch.object(scanner, "MAX_STREAM_FILE_BYTES", cap):
        yield


def _write(root: Path, name: str, data: bytes) -> Path:
    path = root / name
    path.write_bytes(data)
    return path


def _run_isolated(body: str, timeout: float = 120.0) -> dict:
    completed = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(body)],
        capture_output=True, text=True, timeout=timeout, cwd=REPO_ROOT,
    )
    if completed.returncode != 0:
        raise AssertionError(f"isolated case failed:\n{completed.stderr}")
    return json.loads(completed.stdout.strip().splitlines()[-1])


class StreamingEquivalenceTests(unittest.TestCase):
    """Streamed results equal the whole-text reference for the same bytes."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _stream(self, data: bytes, **limits) -> tuple[list[str], list[AnalysisLimit]]:
        events: list[AnalysisLimit] = []
        path = _write(self.root, "f.bin", data)
        with small_limits(**limits):
            hits = scan_file(path, BUILTIN, limits=events, stream=True)
        return hits, events

    def test_flag_crossing_every_chunk_boundary(self) -> None:
        flag = "CTF{boundary_" + "x" * 40 + "}"
        for offset in range(0, 23):
            data = b"." * offset + b" " + flag.encode() + b" tail"
            for chunk in (1, 2, 3, 5, 8):
                with self.subTest(offset=offset, chunk=chunk):
                    hits, events = self._stream(data, chunk=chunk)
                    self.assertEqual(hits, [flag])
                    self.assertEqual(events, [])

    def test_flags_at_start_and_end_of_file(self) -> None:
        data = b"FLAG{first}" + b"-" * 100 + b"HTB{last}"
        hits, _ = self._stream(data, chunk=4)
        self.assertEqual(hits, ["FLAG{first}", "HTB{last}"])

    def test_multiple_distinct_flags_keep_first_occurrence_order(self) -> None:
        data = b" ".join(
            f"{p}{{v{i}}}".encode() for i, p in enumerate(["CTF", "THM", "picoCTF"] * 5)
        )
        hits, _ = self._stream(data, chunk=3)
        self.assertEqual(hits, reference(data))
        self.assertEqual(len(hits), 15)

    def test_duplicates_in_overlap_regions_are_reported_once(self) -> None:
        data = b" CTF{same} " * 50
        for chunk in (1, 4, 11):
            with self.subTest(chunk=chunk):
                hits, _ = self._stream(data, chunk=chunk)
                self.assertEqual(hits, ["CTF{same}"])

    def test_unicode_sequences_split_across_chunks(self) -> None:
        flag = "CTF{ğüşİçö_日本_\U0001f600}"
        data = b"\xc3\xa9 " + flag.encode() + b" \xe2\x82\xac"
        for chunk in (1, 2, 3, 5):
            with self.subTest(chunk=chunk):
                hits, _ = self._stream(data, chunk=chunk)
                self.assertEqual(hits, [flag])
                self.assertEqual(hits, reference(data))

    def test_invalid_and_mixed_binary_data_match_reference(self) -> None:
        rng = random.Random(20261128)
        tokens = [
            b"CTF{", b"FLAG{", b"HTB{", b"picoCTF{", b"THM{", b"}", b"{", b"a",
            b"Z9_", b" ", b"\n", b"\x00", b"\xff", b"\xc4", b"\x9f", b"\xc4\x9f",
            b"\xe6\x97\xa5", b"\xf0\x9f", b"\x98\x80", b"x" * 40, b"\x7f", b"\r",
        ]
        for case in range(300):
            data = b"".join(rng.choice(tokens) for _ in range(rng.randint(0, 120)))
            chunk = rng.choice((1, 2, 3, 5, 7, 16, 64))
            with self.subTest(case=case, chunk=chunk):
                hits, events = self._stream(data, chunk=chunk)
                self.assertEqual(hits, reference(data))
                self.assertEqual(events, [])

    def test_look_behind_context_survives_chunk_boundaries(self) -> None:
        # A word character right before the prefix blocks the match; the
        # boundary must not make the prefix look like a start of text.
        for chunk in (1, 2, 3, 6, 9):
            with self.subTest(chunk=chunk):
                blocked, _ = self._stream(b"xxxxxxxxCTF{no}", chunk=chunk)
                self.assertEqual(blocked, [])
                allowed, _ = self._stream(b"xxxxxxx CTF{yes}", chunk=chunk)
                self.assertEqual(allowed, ["CTF{yes}"])

    def test_maximum_width_flag_across_boundaries(self) -> None:
        content = "a" * scanner.MAX_BUILTIN_FLAG_CONTENT_CHARS
        flag = f"picoCTF{{{content}}}"
        too_long = "CTF{" + "b" * (scanner.MAX_BUILTIN_FLAG_CONTENT_CHARS + 1) + "}"
        data = b"-" * 300 + flag.encode() + b" " + too_long.encode() + b" CTF{ok}"
        for chunk in (1, 7, 64, 263, 264, 265, 266):
            with self.subTest(chunk=chunk):
                hits, _ = self._stream(data, chunk=chunk)
                self.assertEqual(hits, reference(data))
                self.assertEqual(hits, [flag, "CTF{ok}"])

    def test_carry_state_stays_bounded(self) -> None:
        stream = scanner._BuiltinFlagStream()
        for _ in range(2000):
            stream.feed(b"y" * 97 + b"CTF{")
        self.assertLessEqual(stream.carried_characters, scanner._BUILTIN_FLAG_MAX_WIDTH)

    def test_max_width_constant_matches_the_pattern(self) -> None:
        try:
            import re._parser as parser  # Python 3.11+
        except ImportError:  # pragma: no cover - Python 3.10
            import sre_parse as parser  # type: ignore[no-redef]
        parsed = parser.parse(BUILTIN.pattern)
        low, high = parsed.getwidth()
        self.assertGreater(low, 0)
        self.assertEqual(high, scanner._BUILTIN_FLAG_MAX_WIDTH)
        # The resume rule also needs: no look-ahead, and exactly one
        # look-behind of one character (getwidth() ignores look-arounds).
        assertions: list[tuple[int, tuple[int, int]]] = []

        def walk(items) -> None:
            for op, av in items:
                name = str(op)
                if name in ("ASSERT", "ASSERT_NOT"):
                    direction, sub = av
                    assertions.append((direction, sub.getwidth()))
                    walk(sub)
                elif name in ("SUBPATTERN",):
                    walk(av[-1])
                elif name in ("BRANCH",):
                    for alternative in av[1]:
                        walk(alternative)
                elif name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
                    walk(av[2])

        walk(parsed)
        self.assertEqual(assertions, [(-1, (1, 1))])


class StreamingBoundaryTests(unittest.TestCase):
    """Real production threshold and every limit edge."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _scan(self, data: bytes, **kwargs) -> tuple[list[str], list[AnalysisLimit]]:
        events: list[AnalysisLimit] = []
        path = _write(self.root, "f.bin", data)
        return scan_file(path, BUILTIN, limits=events, **kwargs), events

    def test_empty_file(self) -> None:
        self.assertEqual(self._scan(b"", stream=True), ([], []))

    def test_files_up_to_the_threshold_use_the_whole_file_path(self) -> None:
        limit = scanner.MAX_SCAN_FILE_BYTES
        for size in (limit - 20, limit):
            data = b"." * (size - 9) + b"CTF{end}\n"
            with self.subTest(size=size):
                with patch.object(scanner, "_BuiltinFlagStream") as stream:
                    hits, events = self._scan(data, stream=True)
                stream.assert_not_called()
                self.assertEqual(hits, ["CTF{end}"])
                self.assertEqual(events, [])

    def test_one_byte_above_the_threshold_is_streamed(self) -> None:
        limit = scanner.MAX_SCAN_FILE_BYTES
        data = b"CTF{head} " + b"." * (limit - 18) + b"CTF{tail}"
        self.assertEqual(len(data), limit + 1)
        hits, events = self._scan(data, stream=True)
        self.assertEqual(hits, ["CTF{head}", "CTF{tail}"])
        self.assertEqual(events, [])

    def test_without_stream_the_existing_skip_is_unchanged(self) -> None:
        limit = scanner.MAX_SCAN_FILE_BYTES
        data = b"CTF{head} " + b"." * limit
        hits, events = self._scan(data)
        self.assertEqual(hits, [])
        self.assertEqual(
            events,
            [AnalysisLimit("scan_file", "extracted_file_size_limit", "skipped",
                           limit, "bytes", len(data))],
        )

    def test_large_file_flags_across_real_chunks(self) -> None:
        chunk = scanner._STREAM_CHUNK_BYTES
        flag = "FLAG{across_the_real_chunk_boundary}"
        pieces = [b"\x00" * (scanner.MAX_SCAN_FILE_BYTES + 3 * chunk - 10),
                  flag.encode(), b"\xff" * 100, b" THM{late}"]
        data = b"".join(pieces)
        hits, events = self._scan(data, stream=True)
        self.assertEqual(hits, [flag, "THM{late}"])
        self.assertEqual(events, [])

    def test_exact_stream_cap_scans_everything(self) -> None:
        data = b"." * 90 + b"CTF{last}"
        with small_limits(whole=10, chunk=8, cap=len(data)):
            hits, events = self._scan(data, stream=True)
        self.assertEqual(hits, ["CTF{last}"])
        self.assertEqual(events, [])

    def test_stream_cap_is_reported_and_earlier_flags_kept(self) -> None:
        data = b"CTF{kept} " + b"." * 80 + b"CTF{beyond}"
        with small_limits(whole=10, chunk=8, cap=60):
            hits, events = self._scan(data, stream=True)
        self.assertEqual(hits, ["CTF{kept}"])
        self.assertEqual(
            events,
            [AnalysisLimit("scan_file", "stream_file_byte_limit", "partial",
                           60, "bytes", len(data))],
        )

    def test_match_count_limit_is_reported(self) -> None:
        data = b" ".join(f"CTF{{m{i}}}".encode() for i in range(5))
        with small_limits(chunk=5), patch.object(scanner, "MAX_FLAG_MATCHES", 3):
            hits, events = self._scan(data, stream=True)
            expected = reference(data)
        self.assertEqual(hits, expected)
        self.assertEqual(hits, ["CTF{m0}", "CTF{m1}", "CTF{m2}"])
        self.assertEqual(
            events,
            [AnalysisLimit("scan_file", "stream_match_limit", "partial", 3, "matches")],
        )

    def test_exactly_the_match_limit_is_not_reported(self) -> None:
        data = b" ".join(f"CTF{{m{i}}}".encode() for i in range(3)) + b" CTF{m0}"
        with small_limits(chunk=5), patch.object(scanner, "MAX_FLAG_MATCHES", 3):
            hits, events = self._scan(data, stream=True)
        self.assertEqual(len(hits), 3)
        self.assertEqual(events, [])

    def test_custom_pattern_is_not_streamed_and_keeps_the_skip(self) -> None:
        limit = scanner.MAX_SCAN_FILE_BYTES
        data = b"CUSTOM{x} " + b"." * limit
        path = _write(self.root, "c.bin", data)
        config = build_flag_pattern_config(r"CUSTOM\{\w+\}")
        assert config is not None and isinstance(config.compiled, BoundedFlagPattern)
        bounded = config.compiled
        try:
            for pattern in (bounded, re.compile(r"CUSTOM\{\w+\}")):
                with self.subTest(pattern=type(pattern).__name__):
                    events: list[AnalysisLimit] = []
                    hits = scan_file(path, pattern, limits=events, stream=True)
                    self.assertEqual(hits, [])
                    self.assertEqual(
                        events,
                        [AnalysisLimit("scan_file", "extracted_file_size_limit",
                                       "skipped", limit, "bytes", len(data))],
                    )
            # No custom-pattern work happened: no worker, no budget spent.
            self.assertEqual(bounded.worker_starts, 0)
            self.assertEqual(bounded.limit_events, [])
        finally:
            bounded.close()


class StreamingFailureTests(unittest.TestCase):
    """Read errors, files changing underneath, non-regular files."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _with_reader(self, path: Path, on_read):
        real_open = Path.open

        def fake_open(self_path, *args, **kwargs):
            handle = real_open(self_path, *args, **kwargs)
            if self_path != path:
                return handle
            real_read = handle.read
            calls = {"n": 0}

            def read(size=-1):
                calls["n"] += 1
                on_read(calls["n"], handle)
                return real_read(size)

            handle.read = read  # type: ignore[method-assign]
            return handle

        return patch.object(Path, "open", fake_open)

    def test_read_error_keeps_earlier_matches_and_is_reported(self) -> None:
        path = _write(self.root, "f.bin", b"CTF{early} " + b"." * 100 + b"CTF{late}")

        def fail(n, _handle):
            if n == 4:
                raise OSError("synthetic read failure")

        events: list[AnalysisLimit] = []
        with small_limits(whole=10, chunk=8), self._with_reader(path, fail):
            hits = scan_file(path, BUILTIN, limits=events, stream=True)
        self.assertEqual(hits, ["CTF{early}"])
        self.assertEqual(
            events,
            [AnalysisLimit("scan_file", "stream_read_error", "partial", 0, "none")],
        )

    def test_file_growing_or_shrinking_while_streaming_is_reported(self) -> None:
        for change in ("grow", "shrink"):
            with self.subTest(change=change):
                path = _write(self.root, f"{change}.bin", b"CTF{a} " + b"." * 100)

                def mutate(n, _handle, change=change, path=path):
                    if n == 3:
                        with open(path, "r+b") as other:
                            if change == "grow":
                                other.seek(0, os.SEEK_END)
                                other.write(b" CTF{appended}")
                            else:
                                other.truncate(40)

                events: list[AnalysisLimit] = []
                with small_limits(whole=10, chunk=8), self._with_reader(path, mutate):
                    hits = scan_file(path, BUILTIN, limits=events, stream=True)
                self.assertEqual(hits[0], "CTF{a}")
                self.assertEqual(
                    events,
                    [AnalysisLimit("scan_file", "stream_file_changed", "partial",
                                   0, "none")],
                )

    def test_opened_non_regular_file_is_not_streamed(self) -> None:
        # A path checked as a regular file but opened as a device (the
        # check/open race) keeps the existing skip instead of streaming.
        device = Path("/dev/zero")
        events: list[AnalysisLimit] = []
        with small_limits(whole=10, chunk=8, cap=1 << 20), patch.object(
            Path, "is_symlink", return_value=False
        ), patch.object(Path, "is_file", return_value=True):
            hits = scan_file(device, BUILTIN, limits=events, stream=True)
        self.assertEqual(hits, [])
        self.assertEqual(
            events,
            [AnalysisLimit("scan_file", "extracted_file_size_limit", "skipped",
                           10, "bytes", None)],
        )

    def test_bytes_read_differing_from_the_opened_size_is_reported(self) -> None:
        path = _write(self.root, "f.bin", b"CTF{a} " + b"." * 100)
        real_fstat = os.fstat

        def stable_but_wrong(fd):
            st = real_fstat(fd)
            return types.SimpleNamespace(
                st_size=st.st_size - 30, st_mtime_ns=st.st_mtime_ns,
                st_mode=st.st_mode,
            )

        events: list[AnalysisLimit] = []
        with small_limits(whole=10, chunk=8), patch.object(
            scanner.os, "fstat", stable_but_wrong
        ):
            hits = scan_file(path, BUILTIN, limits=events, stream=True)
        self.assertEqual(hits, ["CTF{a}"])
        self.assertEqual(
            events,
            [AnalysisLimit("scan_file", "stream_file_changed", "partial", 0, "none")],
        )

    def test_same_size_rewrite_during_the_first_read_is_reported(self) -> None:
        data = b"CTF{old} " + b"." * 100
        path = _write(self.root, "f.bin", data)
        original = os.stat(path).st_mtime_ns

        def rewrite(n, _handle):
            if n == 1:  # while the whole-file prefix is being read
                path.write_bytes(b"CTF{new} " + b"," * 100)
                os.utime(path, ns=(original + 10**9, original + 10**9))

        events: list[AnalysisLimit] = []
        with small_limits(whole=10, chunk=8), self._with_reader(path, rewrite):
            scan_file(path, BUILTIN, limits=events, stream=True)
        self.assertIn(
            AnalysisLimit("scan_file", "stream_file_changed", "partial", 0, "none"),
            events,
        )

    def test_symlinks_and_non_regular_files_are_not_read(self) -> None:
        target = _write(self.root, "real.bin", b"CTF{x} " + b"." * 100)
        link = self.root / "link.bin"
        link.symlink_to(target)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        with small_limits(whole=10, chunk=8):
            for path in (link, fifo, self.root):
                with self.subTest(path=path.name):
                    events: list[AnalysisLimit] = []
                    self.assertEqual(scan_file(path, BUILTIN, limits=events, stream=True), [])
                    self.assertEqual(events, [])

    def test_repeated_scans_have_no_stale_state(self) -> None:
        path = _write(self.root, "f.bin", b"CTF{one} " + b"." * 50 + b" FLAG{two}")
        with small_limits(whole=10, chunk=6):
            first = scan_file(path, BUILTIN, stream=True)
            second = scan_file(path, BUILTIN, stream=True)
        self.assertEqual(first, second)
        self.assertEqual(first, ["CTF{one}", "FLAG{two}"])


class StreamingDirectoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_directory_streams_large_files_with_the_builtin_pattern(self) -> None:
        _write(self.root, "small.txt", b"CTF{small}")
        _write(self.root, "big.bin", b"." * 200 + b"FLAG{big}")
        with small_limits(whole=50, chunk=16):
            results = scan_directory(self.root, BUILTIN)
        self.assertEqual(results, {"small.txt": ["CTF{small}"], "big.bin": ["FLAG{big}"]})

    def test_directory_budgets_are_unchanged_and_still_charged_by_size(self) -> None:
        _write(self.root, "a.bin", b"." * 150 + b"CTF{a}")
        events: list[AnalysisLimit] = []
        with small_limits(whole=50, chunk=16), patch.object(
            scanner, "MAX_SCAN_DIRECTORY_BYTES", 100
        ):
            results = scan_directory(self.root, BUILTIN, limits=events)
        self.assertEqual(results, {})
        self.assertEqual(
            events,
            [AnalysisLimit("scan_directory", "directory_byte_budget", "stopped",
                           100, "bytes")],
        )

    def test_files_growing_after_stat_cannot_exceed_the_directory_budget(self) -> None:
        # stat() reports 10 bytes, but each opened file is 200 bytes: the
        # streamed reads must stay within the remaining directory budget.
        for name in ("a.bin", "b.bin"):
            _write(self.root, name, b"." * 180 + f" CTF{{{name}}}".encode())
        real_stat = Path.stat

        def small_stat(self_path, *args, **kwargs):
            st = real_stat(self_path, *args, **kwargs)
            if self_path.suffix != ".bin":
                return st
            return types.SimpleNamespace(
                st_size=10, st_mode=st.st_mode, st_mtime_ns=st.st_mtime_ns,
            )

        events: list[AnalysisLimit] = []
        with small_limits(whole=50, chunk=16), patch.object(
            scanner, "MAX_SCAN_DIRECTORY_BYTES", 300
        ), patch.object(Path, "stat", small_stat):
            results = scan_directory(self.root, BUILTIN, limits=events)
        # The first file fits (200 <= 300); the second may read only the
        # remaining 100 bytes, so its flag is not reached and the walk stops.
        self.assertEqual(len(results), 1)
        self.assertEqual(
            events,
            [AnalysisLimit("scan_directory", "directory_byte_budget", "stopped",
                           300, "bytes")],
        )

    def test_stable_file_exactly_filling_the_budget_still_streams(self) -> None:
        _write(self.root, "a.bin", b"." * 191 + b" CTF{fits}")
        events: list[AnalysisLimit] = []
        with small_limits(whole=50, chunk=16), patch.object(
            scanner, "MAX_SCAN_DIRECTORY_BYTES", 201
        ):
            results = scan_directory(self.root, BUILTIN, limits=events)
        self.assertEqual(results, {"a.bin": ["CTF{fits}"]})
        self.assertEqual(events, [])

    def test_custom_pattern_directory_keeps_skipping_large_files(self) -> None:
        _write(self.root, "big.bin", b"CUSTOM{x}" + b"." * 200)
        events: list[AnalysisLimit] = []
        with small_limits(whole=50, chunk=16):
            results = scan_directory(self.root, re.compile(r"CUSTOM\{\w+\}"), limits=events)
        self.assertEqual(results, {})
        self.assertEqual([e.reason for e in events], ["extracted_file_size_limit"])

    def test_report_order_is_deterministic(self) -> None:
        for name in ("b.bin", "a.bin", "c.bin"):
            _write(self.root, name, b"." * 120 + f" CTF{{{name}}}".encode())
        with small_limits(whole=50, chunk=16):
            first = scan_directory(self.root, BUILTIN)
            second = scan_directory(self.root, BUILTIN)
        self.assertEqual(list(first.items()), list(second.items()))


class StreamingCallerTests(unittest.IsolatedAsyncioTestCase):
    """Extracted-file callers opt in; brute-force attempts do not."""

    async def test_single_extractions_stream_and_brute_force_does_not(self) -> None:
        from dayi.tools import steghide, stegseek

        payload = b"." * 100 + b" CTF{extracted}"

        async def command(args, *_unused, **_kw):
            if "-xf" in args:  # steghide extract
                Path(args[args.index("-xf") + 1]).write_bytes(payload)
            for arg in args:  # stegseek writes to its output argument
                if str(arg).endswith("stegseek_extracted"):
                    Path(arg).write_bytes(payload)
            return 0, "", "", 0.001, False

        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "carrier.jpg"
            target.write_bytes(b"\xff\xd8\xff" + b"\x00" * 64)
            mocked = AsyncMock(side_effect=command)
            with small_limits(whole=50, chunk=16), patch(
                "dayi.tools.steghide.is_tool_available", return_value=True
            ), patch("dayi.tools.steghide.async_run_command", mocked), patch(
                "dayi.tools.stegseek.is_tool_available", return_value=True
            ), patch("dayi.tools.stegseek.async_run_command", mocked):
                single = await steghide.run_steghide(target, BUILTIN)
                seek = await stegseek.run_stegseek(target, BUILTIN, None)
                brute = await steghide.run_steghide_bruteforce(
                    target, BUILTIN, wordlist_data=["pw"], max_concurrent=1
                )
        self.assertIn("CTF{extracted}", single.flags_found)
        self.assertIn("CTF{extracted}", seek.flags_found)
        # Brute-force attempts keep the existing whole-file limit and its skip.
        self.assertEqual(brute.flags_found, [])
        self.assertIn(
            "extracted_file_size_limit", [e.reason for e in brute.analysis_limits]
        )

    async def _run(self, pattern, registry, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target.bin"
            target.write_bytes(b"x")
            runner = DayiRunner(target, pattern, registry=registry,
                                workspace_parent=root, **kwargs)
            return await asyncio.wait_for(runner.run_all(), timeout=60)

    def _registry(self, seen: list[str]) -> PluginRegistry:
        async def extracting(context: PluginContext) -> ToolResult:
            seen.append("extracting")
            folder = Path(tempfile.mkdtemp(dir=context.workspace))
            _write(folder, "huge.bin", b"." * 300 + b" CTF{streamed}")
            limits: list[AnalysisLimit] = []
            found = await asyncio.to_thread(
                scan_directory, folder, context.flag_pattern, limits=limits
            )
            return ToolResult(
                tool_name="extracting", command=["x"], return_code=0, stdout="",
                stderr="", flags_found=[f for v in found.values() for f in v],
                elapsed_seconds=0.0, analysis_limits=limits,
            )

        async def later(context: PluginContext) -> ToolResult:
            seen.append("later")
            return ToolResult(
                tool_name="later", command=["y"], return_code=0, stdout="",
                stderr="", flags_found=[], elapsed_seconds=0.0,
            )

        return PluginRegistry((
            ToolPlugin("extracting", PluginPhase.CONCURRENT, 1, extracting),
            ToolPlugin("later", PluginPhase.MAIN_FINAL, 1, later),
        ))

    async def test_early_stop_and_full_scan_with_streamed_flags(self) -> None:
        with small_limits(whole=100, chunk=32):
            seen: list[str] = []
            report = await self._run(BUILTIN, self._registry(seen))
            self.assertEqual(report.all_flags, ["CTF{streamed}"])
            self.assertEqual(report.scan_status, "early_stopped")
            self.assertEqual(seen, ["extracting"])
            seen = []
            report = await self._run(BUILTIN, self._registry(seen), full_scan=True)
            self.assertEqual(report.all_flags, ["CTF{streamed}"])
            self.assertEqual(report.scan_status, "completed")
            self.assertEqual(seen, ["extracting", "later"])


class StreamingIsolatedTests(unittest.TestCase):
    """Real sizes in separate, time-limited interpreters."""

    def test_memory_does_not_grow_with_file_size(self) -> None:
        out = _run_isolated(
            """
            import json, tempfile, tracemalloc
            from pathlib import Path
            import dayi.scanner as s
            pattern = s.get_builtin_flag_pattern()
            filler = b"lorem ipsum 0123456789 {} " * 40 + b"\\n"
            results = {}
            with tempfile.TemporaryDirectory() as tmp:
                for mib in (16, 64):
                    path = Path(tmp) / f"{mib}.bin"
                    with open(path, "wb") as out:
                        written = 0
                        while written < mib * 1024 * 1024:
                            out.write(filler)
                            written += len(filler)
                        out.write(b" CTF{at_the_end}")
                    tracemalloc.start()
                    hits = s.scan_file(path, pattern, limits=[], stream=True)
                    peak = tracemalloc.get_traced_memory()[1]
                    tracemalloc.stop()
                    path.unlink()
                    results[str(mib)] = {"hits": hits, "peak_mib": peak / 2**20}
            print(json.dumps(results))
            """
        )
        for mib in ("16", "64"):
            with self.subTest(mib=mib):
                self.assertEqual(out[mib]["hits"], ["CTF{at_the_end}"])
                self.assertLess(out[mib]["peak_mib"], 24)
        self.assertLess(out["64"]["peak_mib"], out["16"]["peak_mib"] + 4)

    def test_cancelling_the_awaiting_task_does_not_wait_for_the_stream(self) -> None:
        out = _run_isolated(
            """
            import asyncio, json, tempfile, time
            from concurrent.futures import ThreadPoolExecutor
            from pathlib import Path
            import dayi.scanner as s
            pattern = s.get_builtin_flag_pattern()
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "big.bin"
                with open(path, "wb") as out:
                    for _ in range(48):
                        out.write(b"." * (1024 * 1024))
                    out.write(b" CTF{done}")
                pool = ThreadPoolExecutor(max_workers=1)
                future = pool.submit(s.scan_file, path, pattern, stream=True)
                async def main():
                    task = asyncio.ensure_future(asyncio.wrap_future(future))
                    await asyncio.sleep(0.05)
                    started = time.monotonic()
                    task.cancel()
                    try:
                        await task
                    except asyncio.CancelledError:
                        pass
                    return time.monotonic() - started
                cancel_latency = asyncio.run(main())
                started = time.monotonic()
                pool.shutdown(wait=True)
                finish = time.monotonic() - started
                hits = None if future.cancelled() else future.result()
            print(json.dumps({"cancel": cancel_latency, "finish": finish,
                              "hits": hits}))
            """
        )
        self.assertLess(out["cancel"], 1.0)
        # The thread is not interruptible: it ends at the end of the file.
        self.assertLess(out["finish"], 30.0)
        self.assertIn(out["hits"], (None, ["CTF{done}"]))


if __name__ == "__main__":
    unittest.main()
