"""Integration credentials never reach external tools (TM-C16)."""
import asyncio
import logging
import os
import subprocess
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path
from unittest.mock import patch

from dayi import doctor
from dayi.integrations import select_notification_configuration
from dayi.tools import _base

# Synthetic sentinels; no real credential is used anywhere in these tests.
_SECRETS = {
    "DAYI_CTFD_TOKEN": "dayi-sentinel-ctfd-token-5d1c",
    "DAYI_DISCORD_WEBHOOK_URL": (
        "https://discord.invalid/api/webhooks/1/dayi-sentinel-webhook-9b7e"
    ),
}
# Ordinary configuration that tools may rely on must still reach them.
_ORDINARY = {
    "DAYI_CTFD_URL": "https://ctfd.invalid",
    "DAYI_TEST_TOOL_SETTING": "ordinary-tool-setting",
}

# Harmless helper: records its environment and the environment of a program
# it starts, then exits with the status given as its first argument.
_HELPER = """#!/bin/sh
env > "$DAYI_TEST_PROBE_DIR/child.env"
sh -c 'env > "$DAYI_TEST_PROBE_DIR/grandchild.env"'
ulimit -v > "$DAYI_TEST_PROBE_DIR/limits"
[ -n "$2" ] && sleep "$2"
exit "${1:-0}"
"""


def _read_environment(path: Path) -> dict[str, str]:
    entries = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        name, sep, value = line.partition("=")
        if sep:
            entries[name] = value
    return entries


@unittest.skipUnless(os.name == "posix", "POSIX launch paths")
class _ProbeCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.helper = self.bin / "envprobe"
        self.helper.write_text(_HELPER, encoding="utf-8")
        self.helper.chmod(0o755)
        self.probe = self.root / "probe"
        self.probe.mkdir()
        environment = patch.dict(os.environ, {
            **_SECRETS, **_ORDINARY,
            "DAYI_TEST_PROBE_DIR": str(self.probe),
            "PATH": f"{self.bin}{os.pathsep}{os.environ.get('PATH', os.defpath)}",
        })
        environment.start()
        self.addCleanup(environment.stop)
        self.parent_before = dict(os.environ)

    def assert_scrubbed(self) -> None:
        for name in ("child.env", "grandchild.env"):
            with self.subTest(process=name):
                recorded = self.probe / name
                self.assertTrue(recorded.exists(), f"{name} was not written")
                text = recorded.read_text(encoding="utf-8")
                environment = _read_environment(recorded)
                for secret, value in _SECRETS.items():
                    # Failure messages name variables only, never values.
                    self.assertFalse(secret in environment, f"{secret} reached {name}")
                    self.assertFalse(value in text, f"{secret} value reached {name}")
                for ordinary, value in _ORDINARY.items():
                    self.assertEqual(environment.get(ordinary), value)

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

    async def run_helper(self, *args: str, timeout: float = 30.0):
        return await _base.async_run_command(
            [str(self.helper), *args], "envprobe", timeout=timeout,
            cwd=self.root,
        )


class ExternalToolEnvironmentTests(_ProbeCase):
    async def _assert_backend(self) -> None:
        rc, _, stderr, _, _ = await self.run_helper()
        self.assertEqual(rc, 0, stderr)
        self.assert_scrubbed()
        self.assert_parent_unchanged()

    @unittest.skipUnless(
        any(os.access(p, os.X_OK) for p in _base._PRLIMIT_CANDIDATES),
        "util-linux prlimit not installed",
    )
    async def test_prlimit_backend_scrubs_tool_and_descendants(self) -> None:
        await self._assert_backend()
        self._assert_memory_limit()

    async def test_python_fallback_scrubs_tool_and_descendants(self) -> None:
        with patch.object(_base, "_PRLIMIT_CANDIDATES", ()):
            await self._assert_backend()
        self._assert_memory_limit()

    async def test_disabled_limits_still_scrub_environment(self) -> None:
        with patch.object(_base, "EXTERNAL_TOOL_LIMITS_ENABLED", False):
            await self._assert_backend()

    def _assert_memory_limit(self) -> None:
        import resource

        soft = _base._effective_limit(
            _base.EXTERNAL_TOOL_MEMORY_BYTES, _base.EXTERNAL_TOOL_MEMORY_BYTES,
            resource.getrlimit(resource.RLIMIT_AS),
        )[0]
        expected = "unlimited" if soft == resource.RLIM_INFINITY else str(soft // 1024)
        self.assertEqual(
            (self.probe / "limits").read_text(encoding="utf-8").strip(), expected
        )

    async def test_tool_output_cannot_carry_credentials_into_reports(self) -> None:
        rc, stdout, stderr, _, _ = await _base.async_run_command(
            ["env"], "env", timeout=30.0, cwd=self.root,
        )
        self.assertEqual(rc, 0, stderr)
        self.assertTrue(_ORDINARY["DAYI_TEST_TOOL_SETTING"] in stdout)
        for secret, value in _SECRETS.items():
            self.assertFalse(value in stdout, f"{secret} value in tool output")

    async def test_launch_logs_do_not_contain_credentials(self) -> None:
        with self.assertLogs("dayi", level=logging.DEBUG) as captured:
            logging.getLogger("dayi").debug("probe start")
            await self.run_helper("0", "5", timeout=0.5)
            await _base.async_run_command(
                [str(self.root / "missing-tool")], "missing", timeout=5.0,
            )
        text = "\n".join(captured.output)
        for secret, value in _SECRETS.items():
            self.assertFalse(value in text, f"{secret} value in log output")


class ParentEnvironmentTests(_ProbeCase):
    async def test_failed_tool(self) -> None:
        rc, _, _, _, _ = await self.run_helper("3")
        self.assertEqual(rc, 3)
        self.assert_scrubbed()
        self.assert_parent_unchanged()

    async def test_missing_tool(self) -> None:
        rc, _, _, _, _ = await _base.async_run_command(
            [str(self.root / "missing-tool")], "missing", timeout=5.0,
        )
        self.assertIsNone(rc)
        self.assert_parent_unchanged()

    async def test_limit_setup_failure(self) -> None:
        def invalid(soft, hard, current):
            return (10, 5)

        for candidates in (_base._PRLIMIT_CANDIDATES, ()):
            with self.subTest(candidates=candidates), patch.multiple(
                _base, _PRLIMIT_CANDIDATES=candidates, _effective_limit=invalid,
            ):
                rc, _, _, _, _ = await self.run_helper()
                self.assertNotEqual(rc, 0)
                self.assert_parent_unchanged()
        self.assertFalse((self.probe / "child.env").exists())

    async def test_timeout_and_cancellation(self) -> None:
        _, _, _, _, timed_out = await self.run_helper("0", "30", timeout=0.5)
        self.assertTrue(timed_out)
        self.assert_parent_unchanged()
        task = asyncio.create_task(self.run_helper("0", "30"))
        await asyncio.sleep(0.5)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assert_scrubbed()
        self.assert_parent_unchanged()

    async def test_concurrent_launches(self) -> None:
        observed: list[bool] = []
        done = asyncio.Event()

        async def watch_parent() -> None:
            while not done.is_set():
                observed.append(
                    all(os.environ.get(k) == v for k, v in _SECRETS.items())
                )
                await asyncio.sleep(0)

        async def launch(index: int):
            return await self.run_helper(str(index % 2))

        watcher = asyncio.create_task(watch_parent())
        results = await asyncio.gather(*(launch(i) for i in range(8)))
        done.set()
        await watcher
        self.assertTrue(observed and all(observed))
        self.assertEqual([r[0] for r in results], [i % 2 for i in range(8)])
        # All launches share one probe directory; the last writer's records
        # must be scrubbed like every other launch.
        self.assert_scrubbed()
        self.assert_parent_unchanged()


def _run_and_return_code(command: list[str]) -> int:
    # Worker results are limited to plain values and listed classes (T3.7).
    return subprocess.run(command).returncode


class IsolatedWorkerEnvironmentTests(_ProbeCase):
    async def test_programs_started_by_a_worker_do_not_receive_credentials(self) -> None:
        returncode = await _base.async_run_isolated(
            _run_and_return_code, [str(self.helper)], timeout=60.0,
        )
        self.assertEqual(returncode, 0)
        self.assert_scrubbed()
        self.assert_parent_unchanged()

    async def test_worker_environment_lacks_credentials(self) -> None:
        for name in _SECRETS:
            with self.subTest(name=name):
                self.assertIsNone(
                    await _base.async_run_isolated(os.getenv, name, timeout=60.0)
                )
        self.assertEqual(
            await _base.async_run_isolated(
                os.getenv, "DAYI_TEST_TOOL_SETTING", timeout=60.0
            ),
            _ORDINARY["DAYI_TEST_TOOL_SETTING"],
        )
        self.assert_parent_unchanged()


class DoctorProbeEnvironmentTests(_ProbeCase):
    async def test_version_probe_does_not_receive_credentials(self) -> None:
        definition = doctor.ExternalToolDefinition(
            "envprobe", "envprobe", (), "test", "environment probe",
        )
        result = doctor.diagnose_external_tool(definition)
        self.assertTrue(result.found)
        self.assert_scrubbed()
        self.assert_parent_unchanged()

    async def test_tesseract_language_probe_does_not_receive_credentials(self) -> None:
        (self.bin / "tesseract").symlink_to(self.helper)
        with patch.object(
            doctor.importlib.util, "find_spec", return_value=object()
        ):
            doctor.diagnose_ocr_capability()
        self.assert_scrubbed()
        self.assert_parent_unchanged()


class _VanishingEnvironment(Mapping):
    """Mimics ``os.environ`` when another thread removes a variable (as
    ``start_spawn_process`` does with PYTHONSAFEPATH) after its keys were
    listed but before its value is read."""

    def __init__(self, data: dict[str, str], vanished: str) -> None:
        self._data, self._vanished = data, vanished

    def __iter__(self):
        return iter(list(self._data))

    def __len__(self) -> int:
        return len(self._data)

    def __getitem__(self, name: str) -> str:
        if name == self._vanished:
            raise KeyError(name)
        return self._data[name]


class ToolEnvironmentTests(unittest.TestCase):
    def test_variable_removed_by_another_thread_does_not_fail_launch(self) -> None:
        environment = _VanishingEnvironment(
            {"PATH": "/usr/bin", "PYTHONSAFEPATH": "1", **_SECRETS},
            vanished="PYTHONSAFEPATH",
        )
        with patch.object(_base.os, "environ", environment):
            self.assertEqual(
                _base.external_tool_environment(), {"PATH": "/usr/bin"}
            )

    def test_only_integration_credentials_are_removed(self) -> None:
        with patch.dict(os.environ, {**_SECRETS, **_ORDINARY}):
            environment = _base.external_tool_environment()
            expected = {
                k: v for k, v in os.environ.items() if k not in _SECRETS
            }
        self.assertTrue(environment == expected)
        self.assertEqual(
            set(_base.INTEGRATION_CREDENTIAL_VARIABLES), set(_SECRETS)
        )


if __name__ == "__main__":
    unittest.main()
