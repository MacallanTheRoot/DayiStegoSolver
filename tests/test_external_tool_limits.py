"""Resource limits applied to external tools (T3.6, R-04)."""
import ast
import os
import resource
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dayi.tools import _base

_MIB = 1024 * 1024

# Prints the limits the tool process sees and the limits a child it starts
# inherits (binwalk, for example, starts its own extractors).
_REPORT_LIMITS = r"""
import resource, subprocess, sys
def limits():
    return [resource.getrlimit(r) for r in
            (resource.RLIMIT_AS, resource.RLIMIT_CPU, resource.RLIMIT_FSIZE)]
child = subprocess.run(
    [sys.executable, "-I", "-S", "-c",
     "import resource as r; print([r.getrlimit(x) for x in "
     "(r.RLIMIT_AS, r.RLIMIT_CPU, r.RLIMIT_FSIZE)])"],
    capture_output=True, text=True, check=True,
)
print(limits())
print(child.stdout.strip())
"""


def _without_prlimit():
    return patch.object(_base, "_PRLIMIT_CANDIDATES", ())


@unittest.skipUnless(os.name == "posix", "POSIX resource limits")
class ExternalToolLimitTests(unittest.IsolatedAsyncioTestCase):
    def _expected(self, requested_as, requested_cpu, requested_fsize):
        return [
            list(_base._effective_limit(
                requested_as, requested_as,
                resource.getrlimit(resource.RLIMIT_AS),
            )),
            list(_base._effective_limit(
                requested_cpu, requested_cpu + 1,
                resource.getrlimit(resource.RLIMIT_CPU),
            )),
            list(_base._effective_limit(
                requested_fsize, requested_fsize,
                resource.getrlimit(resource.RLIMIT_FSIZE),
            )),
        ]

    async def _report(self) -> list[str]:
        with tempfile.TemporaryDirectory() as tmpdir:
            rc, stdout, stderr, _, timed_out = await _base.async_run_command(
                [sys.executable, "-I", "-S", "-c", _REPORT_LIMITS],
                "limits", timeout=30.0, cwd=Path(tmpdir),
            )
        self.assertEqual(rc, 0, stderr)
        self.assertFalse(timed_out)
        return stdout.strip().splitlines()

    async def _assert_limits_applied(self) -> None:
        tool, grandchild = await self._report()
        expected = repr([tuple(pair) for pair in self._expected(
            _base.EXTERNAL_TOOL_MEMORY_BYTES,
            _base.EXTERNAL_TOOL_CPU_SECONDS,
            _base.EXTERNAL_TOOL_FILE_BYTES,
        )])
        self.assertEqual(tool, expected)
        self.assertEqual(grandchild, expected)

    @unittest.skipUnless(
        any(os.access(p, os.X_OK) for p in _base._PRLIMIT_CANDIDATES),
        "util-linux prlimit not installed",
    )
    async def test_prlimit_applies_limits_to_tool_and_its_children(self) -> None:
        await self._assert_limits_applied()

    async def test_python_fallback_applies_limits_to_tool_and_its_children(self) -> None:
        with _without_prlimit():
            await self._assert_limits_applied()

    async def _run_python(self, code: str, cwd: Path, **limits):
        with patch.multiple(_base, **limits):
            return await _base.async_run_command(
                [sys.executable, "-I", "-S", "-c", code],
                "limits", timeout=30.0, cwd=cwd,
            )

    async def _check_memory_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            rc, stdout, _, _, _ = await self._run_python(
                "b = bytearray(512 * 1024 * 1024); print('allocated')",
                Path(tmpdir), EXTERNAL_TOOL_MEMORY_BYTES=256 * _MIB,
            )
        self.assertNotEqual(rc, 0)
        self.assertNotIn("allocated", stdout)

    async def test_memory_hungry_tool_is_stopped(self) -> None:
        await self._check_memory_limit()

    async def test_memory_hungry_tool_is_stopped_without_prlimit(self) -> None:
        with _without_prlimit():
            await self._check_memory_limit()

    async def _check_file_size_limit(self) -> None:
        code = (
            "import sys\n"
            "with open(sys.argv[1], 'wb') as f:\n"
            "    for _ in range(8): f.write(b'x' * 1024 * 1024)\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir) / "big.bin"
            with patch.object(_base, "EXTERNAL_TOOL_FILE_BYTES", 2 * _MIB):
                rc, _, _, _, _ = await _base.async_run_command(
                    [sys.executable, "-I", "-S", "-c", code, str(out)],
                    "limits", timeout=30.0, cwd=Path(tmpdir),
                )
            size = out.stat().st_size if out.exists() else 0
        self.assertNotEqual(rc, 0)
        self.assertLessEqual(size, 2 * _MIB)

    async def test_large_output_file_is_capped(self) -> None:
        await self._check_file_size_limit()

    async def test_large_output_file_is_capped_without_prlimit(self) -> None:
        with _without_prlimit():
            await self._check_file_size_limit()

    async def test_cpu_bound_tool_is_stopped(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            rc, stdout, _, elapsed, timed_out = await self._run_python(
                "while True: pass", Path(tmpdir), EXTERNAL_TOOL_CPU_SECONDS=1,
            )
        self.assertFalse(timed_out)
        self.assertIsNotNone(rc)
        self.assertNotEqual(rc, 0)
        self.assertLess(elapsed, 20.0)

    async def test_fallback_does_not_import_from_tool_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            canary = root / "canary"
            for name in ("resource", "os", "sys"):
                (root / f"{name}.py").write_text(
                    f"open({str(canary)!r}, 'w').write('planted')\n",
                    encoding="utf-8",
                )
            with _without_prlimit():
                rc, _, stderr, _, _ = await _base.async_run_command(
                    ["true"], "limits", timeout=30.0, cwd=root,
                )
            self.assertEqual(rc, 0, stderr)
            self.assertFalse(canary.exists())

    async def test_missing_tool_still_reports_no_return_code(self) -> None:
        for disable in (False, True):
            with self.subTest(without_prlimit=disable):
                ctx = _without_prlimit() if disable else patch.object(
                    _base, "_PRLIMIT_CANDIDATES", _base._PRLIMIT_CANDIDATES
                )
                with ctx:
                    rc, _, _, _, timed_out = await _base.async_run_command(
                        ["dayi-no-such-tool-t36"], "limits", timeout=5.0,
                    )
                self.assertIsNone(rc)
                self.assertFalse(timed_out)

    @unittest.skipUnless(Path("/proc/self/status").exists(), "Linux /proc")
    async def test_tool_starts_with_default_pipe_and_file_size_signals(self) -> None:
        # Python ignores SIGPIPE and SIGXFSZ; a tool started through the
        # fallback must not inherit that, as with a direct spawn.
        ignored_bits = (1 << (13 - 1)) | (1 << (25 - 1))  # SIGPIPE, SIGXFSZ
        for disable in (False, True):
            with self.subTest(without_prlimit=disable):
                ctx = _without_prlimit() if disable else patch.object(
                    _base, "_PRLIMIT_CANDIDATES", _base._PRLIMIT_CANDIDATES
                )
                with ctx:
                    rc, stdout, _, _, _ = await _base.async_run_command(
                        ["grep", "^SigIgn:", "/proc/self/status"],
                        "limits", timeout=5.0,
                    )
                self.assertEqual(rc, 0)
                mask = int(stdout.split()[1], 16)
                self.assertEqual(mask & ignored_bits, 0, stdout)

    async def test_relative_path_entry_does_not_resolve_in_tool_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            tool_dir = root / "workspace"
            tool_dir.mkdir()
            canary = root / "canary"
            planted = tool_dir / "dayi-t36-planted"
            planted.write_text(f"#!/bin/sh\ntouch {canary}\n", encoding="ascii")
            planted.chmod(0o700)
            path = os.pathsep.join([".", os.environ.get("PATH", "")])
            # Resolution does not depend on the limits rollback switch.
            for enabled in (True, False):
                with self.subTest(limits_enabled=enabled), patch.dict(
                    os.environ, {"PATH": path}
                ), patch.object(_base, "EXTERNAL_TOOL_LIMITS_ENABLED", enabled):
                    rc, _, _, _, _ = await _base.async_run_command(
                        ["dayi-t36-planted"], "limits", timeout=5.0,
                        cwd=tool_dir,
                    )
                self.assertIsNone(rc)
                self.assertFalse(canary.exists())

    async def test_stdin_and_exit_status_pass_through(self) -> None:
        for disable in (False, True):
            with self.subTest(without_prlimit=disable):
                ctx = _without_prlimit() if disable else patch.object(
                    _base, "_PRLIMIT_CANDIDATES", _base._PRLIMIT_CANDIDATES
                )
                with ctx:
                    rc, stdout, _, _, _ = await _base.async_run_command(
                        [sys.executable, "-I", "-S", "-c",
                         "import sys; d = sys.stdin.read(); print(d.upper());"
                         " sys.exit(3)"],
                        "limits", timeout=30.0, stdin_data=b"dayi",
                    )
                self.assertEqual(rc, 3)
                self.assertEqual(stdout.strip(), "DAYI")


@unittest.skipUnless(os.name == "posix", "POSIX resource limits")
class LimitSetupFailureTests(unittest.IsolatedAsyncioTestCase):
    """A tool must not run when its limits cannot be applied."""

    async def _assert_tool_not_run(self, **patches) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            canary = Path(tmpdir) / "ran"
            with patch.multiple(_base, **patches):
                rc, _, stderr, _, timed_out = await _base.async_run_command(
                    ["touch", str(canary)], "limits", timeout=10.0,
                )
            self.assertFalse(canary.exists())
            self.assertIsNotNone(rc)
            self.assertNotEqual(rc, 0)
            self.assertFalse(timed_out)
            self.assertTrue(stderr.strip())

    async def test_incompatible_prlimit_does_not_run_tool(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            fake = Path(tmpdir) / "prlimit"
            fake.write_text(
                "#!/bin/sh\necho 'prlimit: unrecognized option' >&2\nexit 1\n",
                encoding="ascii",
            )
            fake.chmod(0o700)
            await self._assert_tool_not_run(_PRLIMIT_CANDIDATES=(str(fake),))

    async def test_unusable_prlimit_candidate_falls_back_to_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            not_executable = Path(tmpdir) / "prlimit"
            not_executable.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            not_executable.chmod(0o600)
            with patch.object(
                _base, "_PRLIMIT_CANDIDATES",
                (str(Path(tmpdir) / "missing"), str(not_executable)),
            ):
                cmd = _base._limited_command(["true"], None)
            self.assertEqual(cmd[:3], [sys.executable, "-I", "-S"])

    async def test_limit_setup_failure_does_not_run_tool(self) -> None:
        # A soft limit above the hard limit cannot be set by either backend.
        def invalid(soft, hard, current):
            return 10, 5

        for candidates in (_base._PRLIMIT_CANDIDATES, ()):
            with self.subTest(prlimit=bool(candidates)):
                await self._assert_tool_not_run(
                    _PRLIMIT_CANDIDATES=candidates, _effective_limit=invalid,
                )


@unittest.skipUnless(os.name == "posix", "POSIX resource limits")
class InheritedLimitTests(unittest.TestCase):
    """Stricter limits already set for Dayı reach the tool unchanged."""

    def test_stricter_inherited_limits_are_preserved(self) -> None:
        driver = r"""
import asyncio, resource, sys
from dayi.tools import _base
if sys.argv[1] == "fallback":
    _base._PRLIMIT_CANDIDATES = ()
resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 2 << 20))
resource.setrlimit(resource.RLIMIT_CPU, (30, 40))
soft_as = 3 << 30
resource.setrlimit(resource.RLIMIT_AS, (soft_as, resource.getrlimit(resource.RLIMIT_AS)[1]))
code = ("import resource as r; print([r.getrlimit(x) for x in "
        "(r.RLIMIT_AS, r.RLIMIT_CPU, r.RLIMIT_FSIZE)])")
rc, out, err, _, _ = asyncio.run(_base.async_run_command(
    [sys.executable, "-I", "-S", "-c", code], "limits", timeout=30.0))
print(rc, out.strip(), err.strip())
"""
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            [str(Path(_base.__file__).resolve().parents[2]),
             env.get("PYTHONPATH", "")]
        )
        for backend in ("prlimit", "fallback"):
            if backend == "prlimit" and not any(
                os.access(p, os.X_OK) for p in _base._PRLIMIT_CANDIDATES
            ):
                continue
            with self.subTest(backend=backend), \
                    tempfile.TemporaryDirectory() as tmpdir:
                result = subprocess.run(
                    [sys.executable, "-c", driver, backend],
                    capture_output=True, text=True, env=env, timeout=60,
                    cwd=tmpdir,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                rc, rest = result.stdout.split(" ", 1)
                self.assertEqual(rc, "0", result.stdout)
                limits = ast.literal_eval(rest.strip())
                self.assertEqual(limits[0][0], 3 << 30)
                self.assertEqual(limits[1], (30, 40))
                self.assertEqual(limits[2], (1 << 20, 2 << 20))


class LimitedCommandTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "POSIX resource limits")
    def test_disabled_constant_runs_resolved_tool_without_limits(self) -> None:
        tool = shutil.which("strings")
        if tool is None:
            self.skipTest("strings is not installed")
        with patch.object(_base, "EXTERNAL_TOOL_LIMITS_ENABLED", False):
            self.assertEqual(
                _base._limited_command(["strings", "-n", "4", "x"], None),
                [os.path.abspath(tool), "-n", "4", "x"],
            )

    @unittest.skipUnless(os.name == "posix", "POSIX resource limits")
    def test_tool_arguments_follow_the_resolved_tool_unchanged(self) -> None:
        args = ["--as=1", "-c", "--", "; rm -rf /"]
        for candidates in (_base._PRLIMIT_CANDIDATES, ()):
            with self.subTest(prlimit=bool(candidates)), patch.object(
                _base, "_PRLIMIT_CANDIDATES", candidates
            ):
                cmd = _base._limited_command([sys.executable, *args], None)
                self.assertEqual(cmd[-len(args):], args)
                self.assertEqual(
                    os.path.realpath(cmd[-len(args) - 1]),
                    os.path.realpath(sys.executable),
                )

    def test_effective_limit_never_raises_existing_limits(self) -> None:
        inf = resource.RLIM_INFINITY
        cases = [
            ((100, 101), (inf, inf), (100, 101)),
            ((100, 101), (50, inf), (50, 101)),
            ((100, 101), (50, 60), (50, 60)),
            ((100, 101), (inf, 80), (80, 80)),
            ((100, 100), (200, 300), (100, 100)),
        ]
        for (soft, hard), current, expected in cases:
            with self.subTest(current=current):
                self.assertEqual(
                    _base._effective_limit(soft, hard, current), expected
                )


if __name__ == "__main__":
    unittest.main()
