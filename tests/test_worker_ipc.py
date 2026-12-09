"""Isolated worker start-up environment and result transport (T3.7, TM-C08, TM-C16)."""
import asyncio
import multiprocessing
import os
import pickle
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from collections import OrderedDict
from pathlib import Path
from unittest.mock import patch

from dayi import scanner
from dayi.document.model import (
    DocumentAnalysis,
    DocumentFinding,
    ExtractedDocumentArtifact,
)
from dayi.image_analysis import OCRFinding, OCRVariant
from dayi.integrations import (
    IntegrationManager,
    _HttpResponse,
    select_notification_configuration,
)
from dayi.text_stego import DecodeCandidate, TextInput, TextStegoAnalysis
from dayi.tools import _base
from dayi.tools.ole_scanner import OLEExtraction
from dayi.tools.pcap_scanner import PCAPExtraction
from dayi.tools.pdf_scanner import EncryptedPDFError, PDFExtraction
from dayi.tools.qr_scanner import _DecodedSymbol

# Synthetic values only; no real credential is used in these tests.
_SECRETS = {
    "DAYI_CTFD_TOKEN": "dayi-sentinel-worker-token-31c7",
    "DAYI_DISCORD_WEBHOOK_URL": (
        "https://discord.invalid/api/webhooks/2/dayi-sentinel-worker-hook-8e02"
    ),
}
_ORDINARY = ("DAYI_TEST_WORKER_SETTING", "ordinary-worker-setting")


# --- worker-side helpers (imported by the spawned child by reference) -------

def _startup_environment() -> tuple[list[str], bool, str | None]:
    """Report what the worker's initial environment block contains."""
    with open("/proc/self/environ", "rb") as handle:
        block = handle.read()
    entries = dict(
        item.split(b"=", 1) for item in block.split(b"\0") if b"=" in item
    )
    present = sorted(n for n in _SECRETS if n.encode() in entries)
    values = any(v.encode() in block for v in _SECRETS.values())
    ordinary = entries.get(_ORDINARY[0].encode())
    return present, values, None if ordinary is None else ordinary.decode()


class _Canary:
    """Pickles as a call that creates ``path`` when unpickled."""

    def __init__(self, path: str) -> None:
        self.path = path

    def __reduce__(self):
        return (os.mkdir, (self.path,))


class ThirdPartyParserError(ValueError):
    """Stands in for an exception class of a third-party parser."""


class _CanaryError(Exception):
    def __init__(self, path: str) -> None:
        super().__init__("canary error")
        self.path = path

    def __reduce__(self):
        return (os.mkdir, (self.path,))


class _HaltParser(BaseException):
    """A non-Exception error class from a third-party parser."""


class _UnprintableError(Exception):
    def __str__(self) -> str:
        raise RuntimeError("no text")


def _return_object(kind: str, path: str = ""):
    if kind == "canary":
        return _Canary(path)
    if kind == "ordered-dict":
        return OrderedDict(a=1)
    if kind == "builtin-function":
        return len
    if kind == "credential":
        return os.environ.get("DAYI_CTFD_TOKEN")
    raise AssertionError(kind)


def _raise(kind: str, path: str = ""):
    if kind == "value":
        raise ValueError("bad value")
    if kind == "encrypted":
        raise EncryptedPDFError("encrypted with a password")
    if kind == "third-party":
        raise ThirdPartyParserError("parser said no")
    if kind == "canary":
        raise _CanaryError(path)
    if kind == "url-timeout":
        raise urllib.error.URLError(TimeoutError("timed out"))
    if kind == "url-refused":
        raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
    if kind == "missing-file":
        raise OSError(2, "No such file or directory")
    if kind == "system-exit":
        raise SystemExit(3)
    if kind == "keyboard":
        raise KeyboardInterrupt
    if kind == "unprintable":
        raise _UnprintableError()
    if kind == "base-exception":
        raise _HaltParser("stop")
    if kind == "cancelled":
        raise asyncio.CancelledError()
    raise AssertionError(kind)


def _build_on_class_payload() -> bytes:
    """GLOBAL OCRVariant, then BUILD (None, {"injected": True}) on the class."""
    def text(value: str) -> bytes:
        data = value.encode()
        return b"X" + len(data).to_bytes(4, "little") + data

    return (
        b"\x80\x02" + b"cdayi.image_analysis\nOCRVariant\n"
        + b"N}" + text("injected") + b"\x88s" + b"\x86" + b"b" + b"."
    )


def _error_record(names, args=None, text="m", reason=None):
    return pickle.dumps((False, (tuple(names), args, text, reason)))


def _raw_entry(connection, worker, args, *_rest) -> None:
    """Replaces the worker entry to send raw, possibly malformed responses."""
    kind = args[0]
    try:
        if kind == "garbage":
            connection.send_bytes(b"\x80\x05not a pickle")
        elif kind == "truncated":
            connection.send_bytes(pickle.dumps((True, "x" * 100))[:20])
        elif kind == "wrong-shape":
            connection.send_bytes(pickle.dumps(("ok", 1, 2)))
        elif kind == "bad-error-record":
            connection.send_bytes(pickle.dumps((False, ("not", "a", "record"))))
        elif kind == "global":
            connection.send_bytes(pickle.dumps((True, os.system)))
        elif kind == "silent-exit":
            os._exit(3)
        elif kind == "build-on-class":
            connection.send_bytes(_build_on_class_payload())
        elif kind == "crafted-name":
            connection.send_bytes(_error_record(
                ["evil\nmodule:Bad\x1b[31mName", "builtins:ValueError"],
            ))
        elif kind == "unsupported-names":
            connection.send_bytes(_error_record(
                ["os:system", "pickle:Unpickler", "builtins:EnvironmentError"],
            ))
        elif kind == "huge-name":
            connection.send_bytes(_error_record(
                ["m:" + "A" * 100_000, "builtins:ValueError"],
            ))
        elif kind == "non-plain-args":
            connection.send_bytes(_error_record(
                ["builtins:ValueError"], args=([1, 2],),
            ))
    finally:
        connection.close()


# --- tests --------------------------------------------------------------------

class _ParentEnvironmentCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        environment = patch.dict(os.environ, {**_SECRETS, _ORDINARY[0]: _ORDINARY[1]})
        environment.start()
        self.addCleanup(environment.stop)
        self.parent_before = dict(os.environ)
        self.children_before = {c.pid for c in multiprocessing.active_children()}

    def assert_parent_unchanged(self) -> None:
        current = dict(os.environ)
        changed = sorted(
            name for name in set(current) | set(self.parent_before)
            if current.get(name) != self.parent_before.get(name)
        )
        self.assertEqual(changed, [])
        configuration = select_notification_configuration()
        self.assertTrue(configuration.ctfd_token == _SECRETS["DAYI_CTFD_TOKEN"])
        self.assertTrue(
            configuration.webhook_url == _SECRETS["DAYI_DISCORD_WEBHOOK_URL"]
        )

    def assert_no_leftover_workers(self) -> None:
        after = {c.pid for c in multiprocessing.active_children()}
        self.assertEqual(after - self.children_before, set())


@unittest.skipUnless(
    os.path.exists("/proc/self/environ"), "needs /proc/<pid>/environ"
)
class WorkerStartupEnvironmentTests(_ParentEnvironmentCase):
    def assert_clean(self, report) -> None:
        present, values, ordinary = report
        # Names only in failure messages; values are never printed.
        self.assertEqual(present, [])
        self.assertFalse(values, "a credential value reached the worker")
        self.assertTrue(ordinary == _ORDINARY[1])

    async def test_parser_worker_starts_without_credentials(self) -> None:
        self.assert_clean(
            await _base.async_run_isolated(_startup_environment, timeout=60.0)
        )
        self.assert_parent_unchanged()
        self.assert_no_leftover_workers()

    async def test_concurrent_workers_start_without_credentials(self) -> None:
        reports = await asyncio.gather(*(
            _base.async_run_isolated(_startup_environment, timeout=60.0)
            for _ in range(6)
        ))
        for report in reports:
            self.assert_clean(report)
        self.assert_parent_unchanged()
        self.assert_no_leftover_workers()

    async def test_worker_cannot_return_credentials(self) -> None:
        self.assertIsNone(await _base.async_run_isolated(
            _return_object, "credential", timeout=60.0
        ))

    def test_flag_regex_worker_starts_without_credentials(self) -> None:
        engine = scanner._FlagRegexEngine(r"flag\{[^}]*\}", 0, 5.0)
        try:
            engine._start_worker()
            process = engine._process
            assert process is not None and process.pid is not None
            pid = process.pid
            with open(f"/proc/{pid}/environ", "rb") as handle:
                block = handle.read()
        finally:
            engine.close()
        names = {item.split(b"=", 1)[0] for item in block.split(b"\0") if b"=" in item}
        for name, value in _SECRETS.items():
            self.assertFalse(name.encode() in names, f"{name} reached the regex worker")
            self.assertFalse(value.encode() in block, f"{name} value reached the regex worker")
        self.assertTrue(_ORDINARY[0].encode() in names)
        self.assert_parent_unchanged()

    def test_resource_tracker_starts_without_credentials(self) -> None:
        # A fresh interpreter, so the tracker is started by Dayı's first worker.
        script = (
            "import asyncio, operator\n"
            "from multiprocessing import resource_tracker\n"
            "from dayi.tools._base import async_run_isolated\n"
            "asyncio.run(async_run_isolated(operator.add, 1, 2, timeout=60))\n"
            "pid = resource_tracker._resource_tracker._pid\n"
            "block = open(f'/proc/{pid}/environ', 'rb').read()\n"
            "print(sorted(n for n in ('DAYI_CTFD_TOKEN', 'DAYI_DISCORD_WEBHOOK_URL')"
            " if n.encode() + b'=' in block))\n"
        )
        root = str(Path(__file__).resolve().parents[1])
        environment = {**os.environ, "PYTHONPATH": root}
        completed = subprocess.run(
            [sys.executable, "-c", script], env=environment, cwd=root,
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr[-2000:])
        self.assertEqual(completed.stdout.strip(), "[]")
        self.assert_parent_unchanged()

    async def test_timeout_and_cancellation_keep_parent_environment(self) -> None:
        with self.assertRaises(asyncio.TimeoutError):
            await _base.async_run_isolated(
                _slow_worker, 30.0, timeout=0.3
            )
        task = asyncio.create_task(
            _base.async_run_isolated(_slow_worker, 30.0, timeout=30.0)
        )
        await asyncio.sleep(0.3)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assert_parent_unchanged()
        self.assert_no_leftover_workers()


def _slow_worker(seconds: float) -> None:
    import time

    time.sleep(seconds)


class WorkerResultTransportTests(_ParentEnvironmentCase):
    async def test_disallowed_results_are_rejected_without_side_effects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            canary = Path(tmp) / "canary"
            for kind in ("canary", "ordered-dict", "builtin-function"):
                with self.subTest(kind=kind):
                    with self.assertRaises(RuntimeError) as raised:
                        await _base.async_run_isolated(
                            _return_object, kind, str(canary), timeout=60.0
                        )
                    self.assertIn("disallowed", str(raised.exception))
            self.assertFalse(canary.exists())
        self.assert_no_leftover_workers()

    async def test_malformed_or_interrupted_responses_are_rejected(self) -> None:
        with patch.object(_base, "_isolated_worker_entry", _raw_entry):
            for kind in (
                "garbage", "truncated", "wrong-shape", "bad-error-record",
                "global", "silent-exit",
            ):
                with self.subTest(kind=kind), self.assertRaises(RuntimeError):
                    await _base.async_run_isolated(lambda_free_identity, kind, timeout=60.0)
        self.assert_parent_unchanged()
        self.assert_no_leftover_workers()

    async def test_exceptions_keep_type_message_and_categories(self) -> None:
        cases = {
            "value": (ValueError, "bad value"),
            "encrypted": (EncryptedPDFError, "encrypted with a password"),
            "missing-file": (FileNotFoundError, "[Errno 2] No such file or directory"),
            "system-exit": (SystemExit, "3"),
            "keyboard": (KeyboardInterrupt, ""),
        }
        for kind, (expected, message) in cases.items():
            with self.subTest(kind=kind):
                with self.assertRaises(BaseException) as raised:
                    await _base.async_run_isolated(_raise, kind, timeout=60.0)
                self.assertIs(type(raised.exception), expected)
                self.assertEqual(str(raised.exception), message)
        with self.assertRaises(SystemExit) as raised:
            await _base.async_run_isolated(_raise, "system-exit", timeout=60.0)
        self.assertEqual(raised.exception.code, 3)

    async def test_unknown_exception_raises_supported_base_with_name_as_data(self) -> None:
        with self.assertRaises(ValueError) as raised:
            await _base.async_run_isolated(_raise, "third-party", timeout=60.0)
        self.assertIs(type(raised.exception), ValueError)
        self.assertEqual(str(raised.exception), "ThirdPartyParserError: parser said no")
        self.assertEqual(
            raised.exception.worker_exception_type,  # type: ignore[attr-defined]
            "tests.test_worker_ipc:ThirdPartyParserError",
        )

    async def test_only_interrupts_from_a_worker_can_end_a_scan(self) -> None:
        # A non-Exception error that is not explicitly supported must not
        # escape ``except Exception`` handlers or cancel the caller.
        for kind, name in (("base-exception", "_HaltParser"), ("cancelled", "CancelledError")):
            with self.subTest(kind=kind):
                with self.assertRaises(RuntimeError) as raised:
                    await _base.async_run_isolated(_raise, kind, timeout=60.0)
                self.assertIn(name, str(raised.exception))
        self.assertFalse(
            {"builtins:BaseException", "builtins:GeneratorExit"}
            & _base._ISOLATED_EXCEPTION_CLASSES
        )

    async def test_worker_supplied_names_are_treated_as_data(self) -> None:
        classes_before = len(ValueError.__subclasses__())
        with patch.object(_base, "_isolated_worker_entry", _raw_entry):
            with self.assertRaises(ValueError) as raised:
                await _base.async_run_isolated(lambda_free_identity, "crafted-name", timeout=60.0)
            self.assertIs(type(raised.exception), ValueError)
            self.assertEqual(str(raised.exception), "unknown: m")
            with self.assertRaises(RuntimeError) as raised:
                await _base.async_run_isolated(
                    lambda_free_identity, "unsupported-names", timeout=60.0
                )
            self.assertEqual(str(raised.exception), "isolated worker failed: system: m")
            for kind in ("huge-name", "non-plain-args", "build-on-class"):
                with self.subTest(kind=kind), self.assertRaises(RuntimeError):
                    await _base.async_run_isolated(lambda_free_identity, kind, timeout=60.0)
        self.assertEqual(len(ValueError.__subclasses__()), classes_before)
        self.assertFalse(hasattr(OCRVariant, "injected"))
        self.assert_no_leftover_workers()

    async def test_exception_reduce_is_never_called_in_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            canary = Path(tmp) / "canary"
            with self.assertRaises(Exception) as raised:
                await _base.async_run_isolated(
                    _raise, "canary", str(canary), timeout=60.0
                )
            self.assertIs(type(raised.exception), Exception)
            self.assertEqual(str(raised.exception), "_CanaryError: canary error")
            self.assertFalse(canary.exists())

    async def test_unprintable_exception_is_reported_safely(self) -> None:
        with self.assertRaises(Exception) as raised:
            await _base.async_run_isolated(_raise, "unprintable", timeout=60.0)
        self.assertIs(type(raised.exception), Exception)
        self.assertEqual(str(raised.exception), "_UnprintableError: ")

    async def test_url_errors_keep_integration_error_categories(self) -> None:
        for kind, category in (("url-timeout", "timeout"), ("url-refused", "network")):
            with self.subTest(kind=kind):
                async def deliver(*_args, **_kwargs):
                    return await _base.async_run_isolated(_raise, kind, timeout=60.0)

                manager = IntegrationManager(
                    webhook_url="https://127.0.0.1:9/api/webhooks/1/x",
                )
                with patch.object(manager, "_send_discord_urllib", deliver), \
                        patch.object(manager, "_transport", "urllib"):
                    result = await manager._deliver("discord", "flag{x}")
                self.assertEqual(result.error_category, category)


def lambda_free_identity(value):
    return value


class ResultAllowlistTests(unittest.TestCase):
    def test_every_production_result_type_round_trips(self) -> None:
        identity = (1, 2, 3, 4, 5)
        values = [
            PDFExtraction("out", ("e",), True, False),
            OLEExtraction("out", "macro", (), "OLE", True, 1),
            PCAPExtraction(
                "text", (), 1, 2, 3, 1, "/tmp/x", False, False,
                carved_files=((Path("/tmp/x/a"), identity),),
            ),
            [("QR", _DecodedSymbol(b"payload", ((1.0, 2.0),)))],
            _HttpResponse(200, b"{}", False),
            DocumentAnalysis(
                "docx",
                (DocumentFinding("c", "m", "s", "v", "high"),),
                (ExtractedDocumentArtifact(
                    "s", Path("/tmp/a"), "k", 1, "0" * 64, 1,
                    parent_path=Path("/tmp"), parent_identity=identity,
                    method="m", identity=identity,
                ),),
                (), (), 1, 2, Path("/tmp/d"),
            ),
            TextStegoAnalysis(
                TextInput(b"x", "x", "utf-8", "probable-text", 1.0, 0.0, False),
                (DecodeCandidate(
                    "base64", "v", "x", "high", 1, 1, (), "s", "x", (), (),
                ),),
                1, 1, (),
            ),
            ([OCRFinding("t", "t", "high", None, "s", OCRVariant("v"))], 1, 1, False),
        ]
        for value in values:
            with self.subTest(type=type(value).__name__):
                payload = pickle.dumps((True, value), protocol=pickle.HIGHEST_PROTOCOL)
                self.assertEqual(_base._decode_isolated_response(payload), value)

    def test_build_cannot_modify_an_allowed_class(self) -> None:
        try:
            with self.assertRaises(RuntimeError):
                _base._decode_isolated_response(_build_on_class_payload())
            self.assertFalse(hasattr(OCRVariant, "injected"))
        finally:
            if "injected" in vars(OCRVariant):
                delattr(OCRVariant, "injected")

    def test_extension_opcodes_cannot_reach_cached_objects(self) -> None:
        import copyreg

        # 240 is in the private-use range of the extension registry.
        copyreg.add_extension("os", "getcwd", 240)
        try:
            pickle.loads(b"\x80\x02\x82\xf0.")  # caches os.getcwd for code 240
            # (True, <EXT1 240>()) would call os.getcwd during load.
            payload = b"\x80\x02\x88\x82\xf0)R\x86."
            with self.assertRaises(RuntimeError) as raised:
                _base._decode_isolated_response(payload)
            self.assertIn("disallowed", str(raised.exception))
        finally:
            copyreg.remove_extension("os", "getcwd", 240)

    def test_windows_paths_are_allowed_results(self) -> None:
        # Worker results carry native paths; on Windows those are WindowsPath.
        self.assertIn(("pathlib", "WindowsPath"), _base._ISOLATED_RESULT_CLASSES)
        self.assertIn(("pathlib._local", "WindowsPath"), _base._ISOLATED_RESULT_CLASSES)

    def test_rejection_message_does_not_echo_payload(self) -> None:
        payload = pickle.dumps(
            (True, OrderedDict(secret=_SECRETS["DAYI_CTFD_TOKEN"]))
        )
        with self.assertRaises(RuntimeError) as raised:
            _base._decode_isolated_response(payload)
        self.assertFalse(_SECRETS["DAYI_CTFD_TOKEN"] in str(raised.exception))
        self.assertIsNone(raised.exception.__cause__)
        self.assertTrue(raised.exception.__suppress_context__)


if __name__ == "__main__":
    unittest.main()
