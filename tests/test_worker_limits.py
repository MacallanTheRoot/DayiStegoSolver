"""Workers stop before handling input when a required resource limit fails (T3.15, TM-C13)."""
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from dayi import scanner
from dayi._worker_limits import WorkerLimitError, apply_worker_limits
from dayi.tools import _base

_PARSER_LIMITS = ("RLIMIT_AS", "RLIMIT_CPU", "RLIMIT_FSIZE", "RLIMIT_NOFILE")
_INFINITY = -1


class _FakeResource(types.ModuleType):
    """A ``resource`` double: limits live in a dict; failures are scripted."""

    RLIM_INFINITY = _INFINITY

    def __init__(self, fail: str | None = None, mode: str = "oserror",
                 current: dict[str, tuple[int, int]] | None = None) -> None:
        super().__init__("resource")
        self.fail, self.mode, self.calls = fail, mode, []
        self.limits = {name: (_INFINITY, _INFINITY) for name in _PARSER_LIMITS}
        self.limits.update(current or {})
        for name in _PARSER_LIMITS:
            setattr(self, name, name)

    def getrlimit(self, kind: str) -> tuple[int, int]:
        return self.limits[kind]

    def setrlimit(self, kind: str, value: tuple[int, int]) -> None:
        self.calls.append((kind, value))
        if kind == self.fail and self.mode == "oserror":
            raise OSError(1, "Operation not permitted")
        if kind == self.fail and self.mode == "valueerror":
            raise ValueError("not allowed to raise maximum limit")
        if kind == self.fail and self.mode == "ignored":
            return  # the call "succeeds" but the limit is not in effect
        if kind == self.fail and self.mode == "infinite":
            self.limits[kind] = (_INFINITY, _INFINITY)
            return
        self.limits[kind] = value


# --- worker-side helpers (imported by the spawned child by reference) -------

def _failing_parser_entry(connection, worker, args, *rest) -> None:
    """Run the real worker entry in the child with ``RLIMIT_NOFILE`` failing."""
    sys.modules["resource"] = _FakeResource(fail="RLIMIT_NOFILE")
    _base._isolated_worker_entry(connection, worker, args, *rest)


def _failing_regex_worker(connection, *args) -> None:
    """Run the real regex worker in the child with ``RLIMIT_CPU`` failing."""
    sys.modules["resource"] = _FakeResource(fail="RLIMIT_CPU")
    scanner._flag_regex_worker(connection, *args)


def _parse_marker(marker: str) -> str:
    """Stand-in parser: its marker file proves that parsing started."""
    Path(marker).write_text("parsed", encoding="utf-8")
    return "parsed"


def _limits_in_child() -> dict[str, tuple[int, int]]:
    import resource

    return {name: resource.getrlimit(getattr(resource, name)) for name in _PARSER_LIMITS}


class ApplyWorkerLimitsTests(unittest.TestCase):
    def _apply(self, fake: types.ModuleType | None, requested=None) -> None:
        requested = requested or [(name, 10, 20) for name in _PARSER_LIMITS]
        with patch.object(os, "name", "posix"), patch.dict(sys.modules, {"resource": fake}):
            apply_worker_limits(requested)

    def test_every_limit_is_applied_and_lower_inherited_limits_are_kept(self) -> None:
        fake = _FakeResource(current={"RLIMIT_CPU": (5, 8), "RLIMIT_FSIZE": (_INFINITY, 15)})
        self._apply(fake)
        self.assertEqual(fake.limits, {
            "RLIMIT_AS": (10, 20), "RLIMIT_CPU": (5, 8),
            "RLIMIT_FSIZE": (10, 15), "RLIMIT_NOFILE": (10, 20),
        })

    def test_each_limit_failure_stops_before_later_limits(self) -> None:
        for index, name in enumerate(_PARSER_LIMITS):
            for mode in ("oserror", "valueerror", "ignored", "infinite"):
                with self.subTest(limit=name, mode=mode):
                    fake = _FakeResource(fail=name, mode=mode)
                    with self.assertRaises(WorkerLimitError) as caught:
                        self._apply(fake)
                    self.assertIn(name, str(caught.exception))
                    self.assertEqual(
                        [kind for kind, _ in fake.calls], list(_PARSER_LIMITS[:index + 1]),
                    )

    def test_unknown_limit_and_missing_module_fail_closed(self) -> None:
        with self.assertRaises(WorkerLimitError):
            self._apply(_FakeResource(), [("RLIMIT_UNKNOWN", 1, 1)])
        with self.assertRaises(WorkerLimitError):
            self._apply(None)  # ``import resource`` raises ImportError

    def test_non_posix_platforms_apply_no_worker_limits(self) -> None:
        with patch.object(os, "name", "nt"), patch.dict(sys.modules, {"resource": None}):
            apply_worker_limits([("RLIMIT_AS", 1, 1)])


@unittest.skipUnless(os.name == "posix", "worker limits are applied on POSIX only")
class ParserWorkerLimitTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.marker = Path(self._tmp.name, "parsed")

    async def test_limit_failure_is_reported_and_parsing_never_starts(self) -> None:
        with patch.object(_base, "_isolated_worker_entry", _failing_parser_entry):
            with self.assertRaises(RuntimeError) as caught:
                await _base.async_run_isolated(_parse_marker, str(self.marker), timeout=30)
        self.assertFalse(self.marker.exists())
        self.assertEqual(
            caught.exception.worker_exception_type,  # type: ignore[attr-defined]
            "dayi._worker_limits:WorkerLimitError",
        )
        self.assertIn("RLIMIT_NOFILE", str(caught.exception))

    async def test_normal_worker_completes_under_the_limits(self) -> None:
        result = await _base.async_run_isolated(_parse_marker, str(self.marker), timeout=30)
        self.assertEqual(result, "parsed")
        self.assertTrue(self.marker.exists())
        limits = await _base.async_run_isolated(
            _limits_in_child, timeout=30, memory_bytes=512 * 1024 * 1024,
        )
        requested = {
            "RLIMIT_AS": 512 * 1024 * 1024, "RLIMIT_CPU": 32,
            "RLIMIT_FSIZE": 256 * 1024 * 1024, "RLIMIT_NOFILE": 64,
        }
        import resource

        for name, (soft, hard) in limits.items():
            with self.subTest(limit=name):
                self.assertNotEqual(soft, resource.RLIM_INFINITY)
                self.assertNotEqual(hard, resource.RLIM_INFINITY)
                self.assertLessEqual(soft, requested[name])


@unittest.skipUnless(os.name == "posix", "worker limits are applied on POSIX only")
class RegexWorkerLimitTests(unittest.TestCase):
    def test_limit_failure_stops_matching_and_is_recorded(self) -> None:
        events: list = []
        with patch.object(scanner, "_flag_regex_worker", _failing_regex_worker):
            engine = scanner._FlagRegexEngine(r"FLAG\{\w+\}", 0, 30.0)
            try:
                hits = engine.collect("FLAG{x}", events)
            finally:
                engine.close()
        self.assertEqual(hits, [])
        self.assertEqual(engine.worker_starts, 0)
        self.assertEqual(
            [(e.source, e.reason, e.action) for e in events],
            [("flag_regex", "flag_regex_worker_failure", "skipped")],
        )

    def test_normal_regex_worker_still_matches(self) -> None:
        engine = scanner._FlagRegexEngine(r"FLAG\{\w+\}", 0, 30.0)
        try:
            self.assertEqual(engine.collect("a FLAG{x} b", []), ["FLAG{x}"])
        finally:
            engine.close()
        self.assertEqual(engine.worker_starts, 1)


if __name__ == "__main__":
    unittest.main()
