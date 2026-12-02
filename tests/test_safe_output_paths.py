"""T3.12 / TM-C02: application output never follows planted links or special files.

Every scenario runs inside a private temporary directory and uses harmless
sentinel files; nothing outside the test directory is touched.
"""

import asyncio
import json
import logging
import os
import socket
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, Mock, patch

from dayi import cli, safe_output
from dayi.ctfshit_resolver import CtfshitResolution
from dayi.forensics import TargetIntegrity
from dayi.persona import setup_logger
from dayi.reporter import ScanReport, export_markdown_writeup, write_report
from dayi.safe_output import (
    UnsafeOutputPathError,
    open_append_text,
    write_output_bytes,
    write_output_text,
)

SENTINEL = b"SENTINEL: must stay byte-identical\n"
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


def _report(**overrides: Any) -> ScanReport:
    values: dict[str, Any] = dict(
        target_file="sample.bin",
        flag_pattern=r"CTF\{.*?\}",
        wordlist=None,
        started_at="start",
        finished_at="finish",
        all_flags=["CTF{t312}"],
        tool_results=[],
    )
    values.update(overrides)
    return ScanReport(**values)


_UNAVAILABLE = CtfshitResolution(
    available=False,
    source_kind="unavailable",
    status_code="not-found",
    exporter=None,
    safe_detail="t3.12 test",
)


def _bounded(call, timeout: float = 10.0):
    """Run ``call`` in a daemon thread so a blocking open fails the test instead of hanging."""
    outcome: dict[str, Any] = {}

    def run() -> None:
        try:
            outcome["value"] = call()
        except BaseException as exc:
            outcome["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise AssertionError("output operation blocked")
    if "error" in outcome:
        raise outcome["error"]
    return outcome.get("value")


class _SandboxTest(unittest.TestCase):
    """Private directory layout: <root>/work (cwd), <root>/victim.txt, <root>/elsewhere/."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="dayi-t312-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.work = self.root / "work"
        self.work.mkdir()
        self.elsewhere = self.root / "elsewhere"
        self.elsewhere.mkdir()
        self.victim = self.root / "victim.txt"
        self.victim.write_bytes(SENTINEL)
        previous = os.getcwd()
        os.chdir(self.work)
        self.addCleanup(os.chdir, previous)

    def assertSentinelIntact(self) -> None:
        self.assertEqual(self.victim.read_bytes(), SENTINEL)
        self.assertEqual(sorted(p.name for p in self.elsewhere.iterdir()), [])

    def assertNoTemporaryFiles(self, directory: Path | None = None) -> None:
        directory = directory or self.work
        leftovers = [p.name for p in directory.iterdir() if p.name.startswith(".dayi-")]
        self.assertEqual(leftovers, [])


class ReplaceOutputTests(_SandboxTest):
    def test_creates_new_relative_and_absolute_outputs(self) -> None:
        write_output_text(Path("report.txt"), "relative\n")
        absolute = self.work / "absolute.txt"
        write_output_text(absolute, "absolute\n")

        self.assertEqual((self.work / "report.txt").read_text(encoding="utf-8"), "relative\n")
        self.assertEqual(absolute.read_text(encoding="utf-8"), "absolute\n")
        self.assertNoTemporaryFiles()

    def test_new_file_mode_matches_plain_creation(self) -> None:
        reference = self.work / "reference.txt"
        reference.write_text("x", encoding="utf-8")
        write_output_text(Path("created.txt"), "x")

        self.assertEqual(
            stat.S_IMODE((self.work / "created.txt").stat().st_mode),
            stat.S_IMODE(reference.stat().st_mode),
        )

    def test_overwrites_existing_regular_file_and_preserves_permission_bits(self) -> None:
        existing = self.work / "report.txt"
        existing.write_text("old content that is longer than the new one\n", encoding="utf-8")
        existing.chmod(0o600)

        write_output_text(Path("report.txt"), "new\n")

        self.assertEqual(existing.read_text(encoding="utf-8"), "new\n")
        self.assertEqual(stat.S_IMODE(existing.stat().st_mode), 0o600)
        self.assertNoTemporaryFiles()

    def test_non_ascii_names_and_parent_dot_dot_are_supported(self) -> None:
        (self.work / "sub").mkdir()
        write_output_text(Path("sub/../çıktı raporu.txt"), "ok")

        self.assertEqual((self.work / "çıktı raporu.txt").read_text(encoding="utf-8"), "ok")

    def test_existing_symlink_is_rejected_and_left_in_place(self) -> None:
        link = self.work / "report.txt"
        link.symlink_to(self.victim)

        with self.assertRaises(UnsafeOutputPathError) as raised:
            write_output_text(Path("report.txt"), "attack")

        self.assertEqual(raised.exception.reason, "symlink")
        self.assertTrue(link.is_symlink())
        self.assertEqual(os.readlink(link), str(self.victim))
        self.assertSentinelIntact()
        self.assertNoTemporaryFiles()

    def test_dangling_symlink_is_rejected_without_creating_its_target(self) -> None:
        target = self.elsewhere / "created-through-link.txt"
        (self.work / "report.txt").symlink_to(target)

        with self.assertRaises(UnsafeOutputPathError):
            write_output_text(Path("report.txt"), "attack")

        self.assertFalse(target.exists())
        self.assertSentinelIntact()

    def test_symlinked_parent_components_are_rejected(self) -> None:
        (self.work / "out").symlink_to(self.elsewhere)
        nested = self.work / "real"
        nested.mkdir()
        (nested / "deeper").symlink_to(self.elsewhere)

        for path in (
            Path("out/report.txt"),
            self.work / "out" / "report.txt",
            Path("real/deeper/report.txt"),
        ):
            with self.subTest(path=str(path)):
                with self.assertRaises(UnsafeOutputPathError) as raised:
                    write_output_text(path, "attack")
                self.assertEqual(raised.exception.reason, "symlink-parent")
        self.assertSentinelIntact()

    def test_non_regular_destinations_are_rejected_promptly(self) -> None:
        os.mkfifo(self.work / "fifo.txt")
        (self.work / "dir.txt").mkdir()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(server.close)
        server.bind(str(self.work / "sock.txt"))

        for name in ("fifo.txt", "dir.txt", "sock.txt"):
            with self.subTest(name=name):
                with self.assertRaises(UnsafeOutputPathError) as raised:
                    _bounded(lambda name=name: write_output_text(Path(name), "x"))
                self.assertEqual(raised.exception.reason, "not-regular")
        self.assertTrue(stat.S_ISFIFO(os.lstat(self.work / "fifo.txt").st_mode))
        self.assertTrue(stat.S_ISSOCK(os.lstat(self.work / "sock.txt").st_mode))
        self.assertNoTemporaryFiles()

    def test_hard_linked_destination_is_replaced_without_changing_the_other_path(self) -> None:
        os.link(self.victim, self.work / "report.txt")

        write_output_text(Path("report.txt"), "report\n")

        self.assertEqual((self.work / "report.txt").read_text(encoding="utf-8"), "report\n")
        self.assertSentinelIntact()
        self.assertEqual(self.victim.stat().st_nlink, 1)

    def test_invalid_final_components_are_rejected(self) -> None:
        for path in (Path("."), Path(".."), Path("sub/..")):
            with self.subTest(path=str(path)), self.assertRaises(UnsafeOutputPathError):
                write_output_text(path, "x")

    def test_missing_parent_is_an_error_unless_creation_is_requested(self) -> None:
        with self.assertRaises(FileNotFoundError):
            write_output_text(Path("missing/report.txt"), "x")
        self.assertFalse((self.work / "missing").exists())

        write_output_text(Path("a/b/report.md"), "x", create_parents=True)
        self.assertEqual((self.work / "a" / "b" / "report.md").read_text(encoding="utf-8"), "x")

    def test_parent_creation_never_descends_through_a_symlink(self) -> None:
        (self.work / "a").symlink_to(self.elsewhere)

        with self.assertRaises(UnsafeOutputPathError):
            write_output_text(Path("a/b/report.md"), "x", create_parents=True)
        self.assertSentinelIntact()

    def test_file_used_as_parent_directory_is_rejected(self) -> None:
        (self.work / "plain").write_text("data", encoding="utf-8")

        with self.assertRaises(UnsafeOutputPathError) as raised:
            write_output_text(Path("plain/report.txt"), "x", create_parents=True)
        self.assertEqual(raised.exception.reason, "not-directory")
        self.assertEqual((self.work / "plain").read_text(encoding="utf-8"), "data")

    @unittest.skipIf(IS_ROOT, "root bypasses directory permissions")
    def test_permission_error_leaves_existing_output_and_no_temporary_file(self) -> None:
        locked = self.work / "locked"
        locked.mkdir()
        existing = locked / "report.txt"
        existing.write_text("previous", encoding="utf-8")
        locked.chmod(0o555)
        self.addCleanup(locked.chmod, 0o755)

        with self.assertRaises(PermissionError):
            write_output_text(Path("locked/report.txt"), "new")

        self.assertEqual(existing.read_text(encoding="utf-8"), "previous")
        self.assertNoTemporaryFiles(locked)

    def test_planted_link_at_the_temporary_name_is_never_followed(self) -> None:
        (self.work / ".dayi-fixed.tmp").symlink_to(self.victim)

        with patch.object(safe_output.secrets, "token_hex", return_value="fixed"):
            with self.assertRaises(FileExistsError):
                write_output_text(Path("report.txt"), "attack")

        self.assertTrue((self.work / ".dayi-fixed.tmp").is_symlink())
        self.assertFalse((self.work / "report.txt").exists())
        self.assertSentinelIntact()

    @unittest.skipIf(IS_ROOT, "root bypasses file permissions")
    def test_read_only_existing_output_is_still_refused(self) -> None:
        existing = self.work / "report.txt"
        existing.write_text("previous", encoding="utf-8")
        existing.chmod(0o444)

        with self.assertRaises(PermissionError):
            write_output_text(Path("report.txt"), "new")
        self.assertEqual(existing.read_text(encoding="utf-8"), "previous")
        self.assertNoTemporaryFiles()

    def test_errors_name_the_requested_path(self) -> None:
        with self.assertRaises(FileNotFoundError) as missing:
            write_output_text(Path("nope/report.txt"), "x")
        self.assertEqual(missing.exception.filename, "nope/report.txt")
        with self.assertRaises(FileNotFoundError) as missing_log:
            open_append_text(Path("nope/dayi.log"))
        self.assertEqual(missing_log.exception.filename, "nope/dayi.log")

    @unittest.skipIf(IS_ROOT, "root bypasses directory permissions")
    def test_working_directory_needs_only_search_permission(self) -> None:
        write_output_text(self.work / "probe.txt", "x")
        os.chmod(self.work, 0o300)
        self.addCleanup(os.chmod, self.work, 0o755)

        write_output_text(Path("report.txt"), "ok")
        with open_append_text(Path("dayi.log")) as handle:
            handle.write("ok")

        os.chmod(self.work, 0o755)
        self.assertEqual((self.work / "report.txt").read_text(encoding="utf-8"), "ok")

    def test_writer_failure_and_interrupt_clean_up_and_keep_previous_output(self) -> None:
        existing = self.work / "report.txt"
        existing.write_text("previous", encoding="utf-8")

        for error in (RuntimeError("render failed"), KeyboardInterrupt()):
            def writer(handle, error=error):
                handle.write(b"partial")
                raise error

            with self.subTest(error=type(error).__name__):
                with self.assertRaises(type(error)):
                    write_output_bytes(Path("report.txt"), writer)
                self.assertEqual(existing.read_text(encoding="utf-8"), "previous")
                self.assertNoTemporaryFiles()

    def test_cleanup_never_removes_a_file_that_replaced_the_temporary_name(self) -> None:
        planted: list[Path] = []

        def writer(handle):
            (temporary,) = [p for p in self.work.iterdir() if p.name.startswith(".dayi-")]
            temporary.rename(self.work / "moved-away")
            temporary.write_bytes(SENTINEL)
            planted.append(temporary)
            raise RuntimeError("stop")

        with self.assertRaises(RuntimeError):
            write_output_bytes(Path("report.txt"), writer)

        self.assertEqual(planted[0].read_bytes(), SENTINEL)
        self.assertFalse((self.work / "report.txt").exists())

    def test_destination_swapped_to_symlink_before_final_check_is_rejected(self) -> None:
        original = safe_output._publish_checks

        def swap_then_check(parent_fd, name):
            (self.work / "report.txt").symlink_to(self.victim)
            return original(parent_fd, name)

        with patch.object(safe_output, "_publish_checks", side_effect=swap_then_check):
            with self.assertRaises(UnsafeOutputPathError):
                write_output_text(Path("report.txt"), "attack")

        self.assertSentinelIntact()
        self.assertNoTemporaryFiles()

    def test_destination_swapped_after_final_check_is_replaced_not_followed(self) -> None:
        real_replace = os.replace

        def swap_then_replace(*args, **kwargs):
            (self.work / "report.txt").symlink_to(self.victim)
            return real_replace(*args, **kwargs)

        with patch.object(safe_output.os, "replace", side_effect=swap_then_replace):
            write_output_text(Path("report.txt"), "report")

        self.assertFalse((self.work / "report.txt").is_symlink())
        self.assertEqual((self.work / "report.txt").read_text(encoding="utf-8"), "report")
        self.assertSentinelIntact()

    def test_parent_replaced_by_symlink_after_open_keeps_writing_into_opened_directory(self) -> None:
        (self.work / "out").mkdir()
        original = safe_output._open_parent

        def open_then_swap(path, *, create):
            handle = original(path, create=create)
            (self.work / "out").rename(self.work / "moved")
            (self.work / "out").symlink_to(self.elsewhere)
            return handle

        with patch.object(safe_output, "_open_parent", side_effect=open_then_swap):
            write_output_text(Path("out/report.txt"), "report")

        self.assertEqual((self.work / "moved" / "report.txt").read_text(encoding="utf-8"), "report")
        self.assertSentinelIntact()

    def test_concurrent_writers_publish_one_complete_payload(self) -> None:
        payloads = [f"writer-{index}\n".encode() * 2048 for index in range(6)]
        barrier = threading.Barrier(len(payloads), timeout=10)
        errors: list[BaseException] = []

        def run(payload: bytes) -> None:
            try:
                def writer(handle):
                    barrier.wait()
                    handle.write(payload)
                write_output_bytes(Path("shared.txt"), writer)
            except BaseException as exc:  # pragma: no cover - reported below
                errors.append(exc)

        threads = [threading.Thread(target=run, args=(p,)) for p in payloads]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
            self.assertFalse(thread.is_alive())

        self.assertEqual(errors, [])
        self.assertIn((self.work / "shared.txt").read_bytes(), payloads)
        self.assertNoTemporaryFiles()

    def test_missing_platform_primitive_fails_closed(self) -> None:
        with patch.object(safe_output.os, "supports_dir_fd", frozenset()):
            with self.assertRaises(UnsafeOutputPathError) as raised:
                write_output_text(Path("report.txt"), "x")
        self.assertEqual(raised.exception.reason, "unsupported-platform")
        self.assertFalse((self.work / "report.txt").exists())

        with patch.object(safe_output.os, "O_NOFOLLOW", 0, create=True), patch.object(
            safe_output, "_O_NOFOLLOW", 0
        ):
            with self.assertRaises(UnsafeOutputPathError):
                open_append_text(Path("log.txt"))
        self.assertFalse((self.work / "log.txt").exists())


class AppendOutputTests(_SandboxTest):
    def test_creates_and_appends_regular_file(self) -> None:
        for line in ("one\n", "two\n"):
            with open_append_text(Path("dayi.log")) as handle:
                handle.write(line)

        self.assertEqual((self.work / "dayi.log").read_text(encoding="utf-8"), "one\ntwo\n")

    def test_rejects_symlink_dangling_hardlink_and_special_files(self) -> None:
        (self.work / "link.log").symlink_to(self.victim)
        (self.work / "dangling.log").symlink_to(self.elsewhere / "new.log")
        os.link(self.victim, self.work / "hard.log")
        os.mkfifo(self.work / "fifo.log")
        (self.work / "dir.log").mkdir()
        (self.work / "out").symlink_to(self.elsewhere)

        expected = {
            "link.log": "symlink",
            "dangling.log": "symlink",
            "hard.log": "hard-link",
            "fifo.log": "not-regular",
            "dir.log": "not-regular",
            "out/x.log": "symlink-parent",
        }
        for name, reason in expected.items():
            with self.subTest(name=name):
                with self.assertRaises(UnsafeOutputPathError) as raised:
                    _bounded(lambda name=name: open_append_text(Path(name)))
                self.assertEqual(raised.exception.reason, reason)
        self.assertSentinelIntact()

    def test_fifo_swapped_in_after_check_does_not_block(self) -> None:
        original = safe_output._final_lstat

        def plant_fifo(parent_fd, name):
            result = original(parent_fd, name)
            os.mkfifo(self.work / "late.log")
            return result

        with patch.object(safe_output, "_final_lstat", side_effect=plant_fifo):
            with self.assertRaises(UnsafeOutputPathError):
                _bounded(lambda: open_append_text(Path("late.log")))

    def test_symlink_swapped_in_after_check_is_not_followed(self) -> None:
        original = safe_output._final_lstat

        def plant_link(parent_fd, name):
            result = original(parent_fd, name)
            (self.work / "late.log").symlink_to(self.victim)
            return result

        with patch.object(safe_output, "_final_lstat", side_effect=plant_link):
            with self.assertRaises(UnsafeOutputPathError) as raised:
                open_append_text(Path("late.log"))
        self.assertEqual(raised.exception.reason, "symlink")
        self.assertSentinelIntact()

    def test_fifo_with_reader_swapped_in_after_check_is_rejected(self) -> None:
        original = safe_output._final_lstat
        fifo = self.work / "late.log"

        def plant_fifo_with_reader(parent_fd, name):
            result = original(parent_fd, name)
            os.mkfifo(fifo)
            reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
            self.addCleanup(os.close, reader)
            return result

        with patch.object(safe_output, "_final_lstat", side_effect=plant_fifo_with_reader):
            with self.assertRaises(UnsafeOutputPathError) as raised:
                _bounded(lambda: open_append_text(fifo.name))
        self.assertEqual(raised.exception.reason, "not-regular")


class ReportWriterTests(_SandboxTest):
    def test_txt_json_and_writeup_refuse_planted_symlinks(self) -> None:
        (self.work / "dayi_rapor.txt").symlink_to(self.victim)
        (self.work / "dayi_rapor.json").symlink_to(self.elsewhere / "dangling.json")
        (self.work / "writeup.md").symlink_to(self.victim)

        with self.assertRaises(UnsafeOutputPathError):
            write_report(_report(), Path("dayi_rapor"), fmt="txt")
        with self.assertRaises(UnsafeOutputPathError):
            write_report(_report(), Path("dayi_rapor"), fmt="json")
        with patch("dayi.reporter.resolve_writeup_exporter", return_value=_UNAVAILABLE):
            with self.assertRaises(UnsafeOutputPathError):
                export_markdown_writeup(_report(), Path("writeup.md"))

        self.assertSentinelIntact()

    def test_reports_keep_content_and_forensic_metadata(self) -> None:
        integrity = TargetIntegrity(
            status="metadata_unchanged",
            scope="pre_scan_path_observation",
            sha256="ab" * 32,
            size_bytes=12,
        )
        report = _report(target_integrity=integrity)

        write_report(report, Path("dayi_rapor"), fmt="json")
        write_report(report, Path("dayi_rapor"), fmt="txt")

        payload = json.loads((self.work / "dayi_rapor.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["meta"]["target_integrity"]["sha256"], "ab" * 32)
        self.assertEqual(payload["all_flags_found"], ["CTF{t312}"])
        text = (self.work / "dayi_rapor.txt").read_text(encoding="utf-8")
        self.assertIn("SHA-256     : " + "ab" * 32, text)
        self.assertNoTemporaryFiles()

    def test_rich_exporter_writes_privately_and_result_is_published_safely(self) -> None:
        observed = {}

        def exporter(*, workspace_root: Path, output_file: Path):
            observed["output_file"] = output_file
            output_file.parent.mkdir(parents=True, exist_ok=True)
            output_file.write_text("rich exporter output", encoding="utf-8")
            return True, 1, {}

        resolution = CtfshitResolution(
            available=True,
            source_kind="installed",
            status_code="ok",
            exporter=exporter,
            safe_detail="t3.12",
        )
        with patch("dayi.reporter.resolve_writeup_exporter", return_value=resolution):
            export_markdown_writeup(_report(), Path("nested/writeup.md"))

        published = self.work / "nested" / "writeup.md"
        self.assertEqual(published.read_text(encoding="utf-8"), "rich exporter output")
        self.assertEqual(observed["output_file"].name, "writeup.md")
        self.assertNotEqual(observed["output_file"].parent, published.parent)
        self.assertFalse(observed["output_file"].exists())

        (self.work / "linked.md").symlink_to(self.victim)
        with patch("dayi.reporter.resolve_writeup_exporter", return_value=resolution):
            with self.assertRaises(UnsafeOutputPathError):
                export_markdown_writeup(_report(), Path("linked.md"))
        self.assertSentinelIntact()

    def test_exporter_output_that_is_not_a_regular_file_falls_back(self) -> None:
        def exporter(*, workspace_root: Path, output_file: Path):
            output_file.parent.mkdir(parents=True, exist_ok=True)
            output_file.symlink_to(self.victim)
            return True, 1, {}

        resolution = CtfshitResolution(
            available=True,
            source_kind="installed",
            status_code="ok",
            exporter=exporter,
            safe_detail="t3.12",
        )
        with patch("dayi.reporter.resolve_writeup_exporter", return_value=resolution):
            export_markdown_writeup(_report(), Path("writeup.md"))

        rendered = (self.work / "writeup.md").read_text(encoding="utf-8")
        self.assertIn("# CTF Writeups", rendered)
        self.assertNotIn("SENTINEL", rendered)
        self.assertSentinelIntact()


class LogFileTests(_SandboxTest):
    def _logger_name(self) -> str:
        name = f"dayi-t312-{id(self)}"
        self.addCleanup(self._drop_handlers, name)
        return name

    @staticmethod
    def _drop_handlers(name: str) -> None:
        logger = logging.getLogger(name)
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            handler.close()

    def test_log_file_symlink_is_rejected(self) -> None:
        (self.work / "dayi.log").symlink_to(self.victim)
        name = self._logger_name()

        with self.assertRaises(UnsafeOutputPathError):
            setup_logger(name=name, log_file="dayi.log")

        self.assertFalse(
            any(isinstance(h, logging.FileHandler) for h in logging.getLogger(name).handlers)
        )
        self.assertSentinelIntact()

    def test_log_file_appends_and_stays_a_file_handler_for_terminal_ui(self) -> None:
        (self.work / "dayi.log").write_text("earlier\n", encoding="utf-8")
        name = self._logger_name()

        logger = setup_logger(name=name, log_file="dayi.log")
        logger.info("t312 line")
        file_handlers = [h for h in logger.handlers if isinstance(h, logging.FileHandler)]
        self.assertEqual(len(file_handlers), 1)
        file_handlers[0].flush()

        content = (self.work / "dayi.log").read_text(encoding="utf-8")
        self.assertTrue(content.startswith("earlier\n"))
        self.assertIn("t312 line", content)

    def test_reopened_handler_uses_the_safe_open(self) -> None:
        name = self._logger_name()
        logger = setup_logger(name=name, log_file="dayi.log")
        (handler,) = [h for h in logger.handlers if isinstance(h, logging.FileHandler)]
        handler.close()
        os.unlink(self.work / "dayi.log")
        (self.work / "dayi.log").symlink_to(self.victim)

        with patch.object(logging.Handler, "handleError") as handle_error:
            logger.info("after reopen")
        handle_error.assert_called_once()
        self.assertSentinelIntact()


class CliOutputTests(_SandboxTest):
    def _args(self, *extra: str):
        return cli.parse_cli_args(["scan", "sample.bin", *extra])

    def _run(self, args, report: ScanReport | None = None, code: int = 0) -> int:
        report = report or _report()
        with patch("dayi.cli._run_analysis", new=AsyncMock(return_value=(report, code))), patch(
            "dayi.reporter.resolve_writeup_exporter", return_value=_UNAVAILABLE
        ):
            return asyncio.run(cli.async_main(args))

    def _quiet(self):
        logger = logging.getLogger("dayi")
        saved = list(logger.handlers)
        self.addCleanup(self._restore, saved)

    @staticmethod
    def _restore(saved) -> None:
        logger = logging.getLogger("dayi")
        for handler in list(logger.handlers):
            if handler not in saved:
                logger.removeHandler(handler)
                handler.close()
        for handler in saved:
            if handler not in logger.handlers:
                logger.addHandler(handler)

    def test_default_and_full_scan_reports_are_written(self) -> None:
        self._quiet()
        for extra, fmt in (((), "txt"), (("--full-scan", "--format", "json"), "json")):
            with self.subTest(extra=extra):
                code = self._run(self._args(*extra, "--writeup", "w.md"))
                self.assertEqual(code, 0)
                self.assertTrue((self.work / f"dayi_rapor.{fmt}").is_file())
                self.assertTrue((self.work / "w.md").is_file())

    def test_unsafe_report_destination_exits_nonzero_without_touching_target(self) -> None:
        self._quiet()
        (self.work / "dayi_rapor.txt").symlink_to(self.victim)

        with self.assertLogs("dayi", level="ERROR") as logs:
            code = self._run(self._args("--writeup", "w.md"))

        self.assertEqual(code, 1)
        self.assertSentinelIntact()
        self.assertFalse((self.work / "w.md").exists())
        self.assertIn("dayi_rapor.txt", "\n".join(logs.output))

    def test_unsafe_writeup_destination_exits_nonzero_after_report(self) -> None:
        self._quiet()
        (self.work / "w.md").symlink_to(self.victim)

        with self.assertLogs("dayi", level="ERROR"):
            code = self._run(self._args("--writeup", "w.md"))

        self.assertEqual(code, 1)
        self.assertTrue((self.work / "dayi_rapor.txt").is_file())
        self.assertSentinelIntact()

    def test_interrupted_scan_keeps_its_exit_code_when_output_fails(self) -> None:
        self._quiet()
        (self.work / "dayi_rapor.txt").symlink_to(self.victim)

        with self.assertLogs("dayi", level="ERROR"):
            code = self._run(self._args(), code=130)

        self.assertEqual(code, 130)
        self.assertSentinelIntact()

    def test_unsafe_log_file_stops_before_scanning(self) -> None:
        self._quiet()
        (self.work / "dayi.log").symlink_to(self.victim)
        analysis = AsyncMock(return_value=(_report(), 0))

        with patch("dayi.cli._run_analysis", new=analysis), patch(
            "sys.stderr", new_callable=lambda: Mock(write=Mock(), flush=Mock())
        ) as stderr:
            code = asyncio.run(cli.async_main(self._args("--log-file", "dayi.log")))

        self.assertEqual(code, 1)
        analysis.assert_not_awaited()
        written = "".join(call.args[0] for call in stderr.write.call_args_list)
        self.assertIn("dayi.log", written)
        self.assertFalse((self.work / "dayi_rapor.txt").exists())
        self.assertSentinelIntact()


if __name__ == "__main__":
    unittest.main()
