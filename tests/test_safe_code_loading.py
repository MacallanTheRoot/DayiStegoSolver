"""T3.13: optional integration code is loaded only from trusted locations.

Every check uses harmless canary modules in private temporary directories. A
canary file appears only if the planted module's top-level code ran. Checks
that depend on the interpreter's import state run in fresh subprocesses so the
test runner's ``sys.modules`` and ``sys.path`` are never involved.
"""
from __future__ import annotations

import asyncio
import json
import operator
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import textwrap
import types
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

import dayi
from dayi.doctor import diagnose_ctfshit_capability
from dayi.tools._base import async_run_isolated


PACKAGE_DIR = Path(dayi.__file__).resolve().parent
PACKAGE_PARENT = PACKAGE_DIR.parent
_SUBPROCESS_TIMEOUT = 240


def _canary_source(canary: Path, *, then: str = "") -> str:
    return (
        "import pathlib\n"
        f"with pathlib.Path({str(canary)!r}).open('a') as _f:\n"
        "    _f.write('executed\\n')\n"
        f"{then}"
    )


def _write_exporter_checkout(root: Path, canary: Path) -> Path:
    (root / "src").mkdir(parents=True)
    (root / "pyproject.toml").write_text(
        '[project]\nname = "csl-ctfshitcli"\nversion = "1.0"\n', encoding="utf-8"
    )
    (root / "src" / "__init__.py").write_text("", encoding="utf-8")
    (root / "src" / "writeup_exporter.py").write_text(
        _canary_source(
            canary,
            then=(
                "def export_writeups(*, workspace_root, output_file):\n"
                "    output_file.write_text('# exporter output\\n')\n"
                "    return True, 1, {}\n"
            ),
        ),
        encoding="utf-8",
    )
    return root


def _write_installed_distribution(
    site: Path, canary: Path, *, exporter_body: str | None = None
) -> Path:
    """A real ``csl-ctfshitcli`` installation layout that importlib.metadata reads."""
    package = site / "src"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    body = exporter_body if exporter_body is not None else (
        "def export_writeups(*, workspace_root, output_file):\n"
        "    output_file.write_text('# installed exporter output\\n')\n"
        "    return True, 1, {}\n"
    )
    (package / "writeup_exporter.py").write_text(
        _canary_source(canary, then=body), encoding="utf-8"
    )
    info = site / "csl_ctfshitcli-1.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: csl-ctfshitcli\nVersion: 1.0\n",
        encoding="utf-8",
    )
    (info / "top_level.txt").write_text("src\n", encoding="utf-8")
    (info / "RECORD").write_text(
        "src/__init__.py,,\n"
        "src/writeup_exporter.py,,\n"
        "csl_ctfshitcli-1.0.dist-info/METADATA,,\n"
        "csl_ctfshitcli-1.0.dist-info/top_level.txt,,\n"
        "csl_ctfshitcli-1.0.dist-info/RECORD,,\n",
        encoding="utf-8",
    )
    return site


def _plant_package(directory: Path, name: str, canary: Path) -> None:
    package = directory / name
    package.mkdir(parents=True)
    (package / "__init__.py").write_text(
        _canary_source(canary, then="raise ImportError('t313 canary module')\n"),
        encoding="utf-8",
    )


def _tiny_png() -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    raw = b"".join(b"\x00" + b"\x00\x00\x00" * 4 for _ in range(4))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 4, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


def _environment(pythonpath: list[Path]) -> dict[str, str]:
    environment = {
        key: value
        for key, value in os.environ.items()
        if key not in {"PYTHONSAFEPATH", "PYTHONPATH", "PYTHONSTARTUP"}
    }
    environment["PYTHONPATH"] = os.pathsep.join(str(path) for path in pythonpath)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    return environment


def _run(
    argv: list[str], *, cwd: Path, pythonpath: list[Path]
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *argv],
        cwd=cwd,
        env=_environment(pythonpath),
        capture_output=True,
        text=True,
        timeout=_SUBPROCESS_TIMEOUT,
        check=False,
    )


def _run_snippet(
    code: str, *, cwd: Path, pythonpath: list[Path]
) -> subprocess.CompletedProcess[str]:
    return _run(["-c", textwrap.dedent(code)], cwd=cwd, pythonpath=pythonpath)


def _last_json_line(completed: subprocess.CompletedProcess[str]):
    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    if completed.returncode != 0 or not lines:
        raise AssertionError(
            f"subprocess failed ({completed.returncode}):\n"
            f"{completed.stdout}\n{completed.stderr}"
        )
    return json.loads(lines[-1])


class _Sandbox(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="dayi_t313_")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.work = self.base / "work"
        self.work.mkdir()

    def canary(self, name: str) -> Path:
        return self.base / f"canary-{name}"

    def assertNotExecuted(self, *names: str) -> None:
        executed = [name for name in names if self.canary(name).exists()]
        self.assertEqual(executed, [], "planted module code was executed")


class NearbyCheckoutTests(_Sandbox):
    """A ctfshit checkout next to (or inside) a Dayı source checkout is never loaded."""

    _NO_INSTALLED = (
        "import importlib.metadata\n"
        "from unittest.mock import patch\n"
        "_absent = patch('dayi.ctfshit_resolver.importlib_metadata.distribution',"
        " side_effect=importlib.metadata.PackageNotFoundError)\n"
        "_absent.start()\n"
    )

    def setUp(self) -> None:
        super().setUp()
        projects = self.base / "projects"
        self.dayi_root = projects / "DayiStegoSolver"
        shutil.copytree(
            PACKAGE_DIR,
            self.dayi_root / "dayi",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        (self.dayi_root / "pyproject.toml").write_text(
            '[project]\nname = "dayi-stego-solver"\nversion = "4.5.2"\n',
            encoding="utf-8",
        )
        _write_exporter_checkout(projects / "ctfshitcli", self.canary("sibling"))
        _write_exporter_checkout(projects / "ctfshit", self.canary("legacy"))
        _write_exporter_checkout(self.dayi_root / "ctfshitcli", self.canary("child"))

    def _snippet(self, body: str):
        return _last_json_line(
            _run_snippet(
                self._NO_INSTALLED + textwrap.dedent(body),
                cwd=self.work,
                pythonpath=[self.dayi_root],
            )
        )

    def test_resolver_does_not_discover_nearby_checkouts(self) -> None:
        for _ in range(2):  # repeated discovery behaves the same
            result = self._snippet(
                """
                import json
                from dayi.ctfshit_resolver import resolve_writeup_exporter
                r = resolve_writeup_exporter()
                print(json.dumps([r.available, r.source_kind, r.status_code]))
                """
            )
            self.assertEqual(result, [False, "unavailable", "not-found"])
        self.assertNotExecuted("sibling", "legacy", "child")

    def test_doctor_does_not_execute_nearby_checkouts(self) -> None:
        result = self._snippet(
            """
            import json
            from dayi.doctor import diagnose_ctfshit_capability
            d = diagnose_ctfshit_capability()
            print(json.dumps([d.available, d.location_status, d.metadata_status]))
            """
        )
        self.assertEqual(result, [False, "unavailable", "not-found"])
        self.assertNotExecuted("sibling", "legacy", "child")

    def test_writeup_uses_builtin_markdown_without_executing_nearby_checkouts(self) -> None:
        output = self.work / "writeup.md"
        result = self._snippet(
            f"""
            import json
            from pathlib import Path
            from dayi.reporter import ScanReport, export_markdown_writeup
            report = ScanReport(
                target_file="sample.txt", flag_pattern="x", wordlist=None,
                started_at="2026-12-03T00:00:00", finished_at="2026-12-03T00:00:01",
                all_flags=[], tool_results=[],
            )
            export_markdown_writeup(report, Path({str(output)!r}))
            print(json.dumps(Path({str(output)!r}).read_text().splitlines()[0]))
            """
        )
        self.assertEqual(result, "# CTF Writeups")
        self.assertNotExecuted("sibling", "legacy", "child")


class DoctorExplicitPathTests(_Sandbox):
    def test_explicit_checkout_is_validated_without_import(self) -> None:
        checkout = _write_exporter_checkout(self.base / "configured", self.canary("explicit"))

        result = diagnose_ctfshit_capability(checkout, path_source="cli")

        self.assertTrue(result.available)
        self.assertEqual(result.metadata_status, "ok")
        self.assertEqual(result.location_status, "explicit-path")
        self.assertIn("not imported", result.capability)
        self.assertNotIn(str(checkout), result.capability)
        self.assertNotExecuted("explicit")

    def test_invalid_explicit_checkout_is_reported_without_import(self) -> None:
        checkout = _write_exporter_checkout(self.base / "configured", self.canary("explicit"))
        (checkout / "pyproject.toml").write_text(
            '[project]\nname = "unrelated"\n', encoding="utf-8"
        )

        result = diagnose_ctfshit_capability(checkout, path_source="environment")

        self.assertFalse(result.available)
        self.assertEqual(result.metadata_status, "distribution-mismatch")
        self.assertEqual(result.location_status, "environment-configured")
        self.assertNotExecuted("explicit")


class InstalledDistributionTests(_Sandbox):
    """Real distribution metadata; the exporter runs only after its origin is checked."""

    _RESOLVE = """
        import json, sys
        from dayi.ctfshit_resolver import resolve_writeup_exporter
        results = []
        for _ in range({repeat}):
            r = resolve_writeup_exporter()
            results.append([r.available, r.source_kind, r.status_code])
        print(json.dumps([results, "src.writeup_exporter" in sys.modules]))
    """

    def setUp(self) -> None:
        super().setUp()
        self.site = _write_installed_distribution(
            self.base / "site", self.canary("installed")
        )

    def _resolve(self, *, cwd: Path | None = None, site: Path | None = None, repeat: int = 1):
        return _last_json_line(
            _run_snippet(
                self._RESOLVE.format(repeat=repeat),
                cwd=cwd or self.work,
                pythonpath=[site or self.site, PACKAGE_PARENT],
            )
        )

    def executions(self, name: str) -> int:
        path = self.canary(name)
        return path.read_text().count("executed") if path.exists() else 0

    def test_legitimate_installed_exporter_is_loaded_once(self) -> None:
        results, loaded = self._resolve(repeat=2)

        self.assertEqual(results, [[True, "installed", "ok"]] * 2)
        self.assertTrue(loaded)
        self.assertEqual(self.executions("installed"), 1)

    def test_installed_exporter_writes_published_writeup(self) -> None:
        output = self.work / "out" / "writeup.md"
        completed = _run_snippet(
            f"""
            from pathlib import Path
            from dayi.reporter import ScanReport, export_markdown_writeup
            report = ScanReport(
                target_file="sample.txt", flag_pattern="x", wordlist=None,
                started_at="2026-12-03T00:00:00", finished_at="2026-12-03T00:00:01",
                all_flags=[], tool_results=[],
            )
            export_markdown_writeup(report, Path({str(output)!r}))
            """,
            cwd=self.work,
            pythonpath=[self.site, PACKAGE_PARENT],
        )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(output.read_text(), "# installed exporter output\n")
        self.assertEqual(sorted(p.name for p in output.parent.iterdir()), ["writeup.md"])

    def test_symlinked_installation_directory_is_accepted(self) -> None:
        link = self.base / "site-link"
        try:
            link.symlink_to(self.site, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"symlinks unavailable: {exc}")

        results, _ = self._resolve(site=link)

        self.assertEqual(results, [[True, "installed", "ok"]])

    def test_planted_src_package_in_import_path_is_not_executed(self) -> None:
        planted = self.base / "challenge"
        (planted / "src").mkdir(parents=True)
        (planted / "src" / "__init__.py").write_text(
            _canary_source(self.canary("planted-init")), encoding="utf-8"
        )
        (planted / "src" / "writeup_exporter.py").write_text(
            _canary_source(
                self.canary("planted-exporter"),
                then="def export_writeups(**kwargs):\n    return True, 1, {}\n",
            ),
            encoding="utf-8",
        )

        # ``python -c`` puts the current directory first on sys.path, like
        # ``python -m`` did before T3.13: the planted package shadows "src".
        results, loaded = self._resolve(cwd=planted)

        self.assertEqual(results, [[False, "installed", "distribution-mismatch"]])
        self.assertFalse(loaded)
        self.assertNotExecuted("planted-init", "planted-exporter", "installed")

    def test_planted_package_linking_installed_files_is_rejected(self) -> None:
        shutil.rmtree(self.site)
        _write_installed_distribution(
            self.site,
            self.canary("installed"),
            exporter_body=(
                "from src import helper\n"
                "def export_writeups(**kwargs):\n    return True, 1, {}\n"
            ),
        )
        (self.site / "src" / "helper.py").write_text("", encoding="utf-8")
        planted = self.base / "challenge" / "src"
        planted.mkdir(parents=True)
        try:
            for name in ("__init__.py", "writeup_exporter.py"):
                (planted / name).symlink_to(self.site / "src" / name)
        except OSError as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        (planted / "helper.py").write_text(
            _canary_source(self.canary("planted-helper")), encoding="utf-8"
        )

        results, loaded = self._resolve(cwd=planted.parent)

        self.assertEqual(results, [[False, "installed", "distribution-mismatch"]])
        self.assertFalse(loaded)
        self.assertNotExecuted("planted-helper", "installed")

    def test_imported_package_with_extra_search_location_is_rejected(self) -> None:
        shutil.rmtree(self.site)
        _write_installed_distribution(
            self.site,
            self.canary("installed"),
            exporter_body=(
                "from src import helper\n"
                "def export_writeups(**kwargs):\n    return True, 1, {}\n"
            ),
        )
        (self.site / "src" / "helper.py").write_text("", encoding="utf-8")
        extra = self.base / "challenge" / "src"
        extra.mkdir(parents=True)
        (extra / "helper.py").write_text(
            _canary_source(self.canary("planted-helper")), encoding="utf-8"
        )
        completed = _run_snippet(
            f"""
            import json, sys
            import src
            src.__path__.insert(0, {str(extra)!r})
            from dayi.ctfshit_resolver import resolve_writeup_exporter
            r = resolve_writeup_exporter()
            print(json.dumps([[r.available, r.source_kind, r.status_code],
                              "src.writeup_exporter" in sys.modules]))
            """,
            cwd=self.work,
            pythonpath=[self.site, PACKAGE_PARENT],
        )

        result, loaded = _last_json_line(completed)
        self.assertEqual(result, [False, "installed", "distribution-mismatch"])
        self.assertFalse(loaded)
        self.assertNotExecuted("planted-helper", "installed")

    def test_planted_namespace_portion_does_not_replace_installed_exporter(self) -> None:
        planted = self.base / "challenge"
        (planted / "src").mkdir(parents=True)
        (planted / "src" / "writeup_exporter.py").write_text(
            _canary_source(self.canary("planted-exporter")), encoding="utf-8"
        )

        results, _ = self._resolve(cwd=planted)

        self.assertEqual(results, [[True, "installed", "ok"]])
        self.assertNotExecuted("planted-exporter")
        self.assertEqual(self.executions("installed"), 1)

    def test_import_failure_is_contained(self) -> None:
        shutil.rmtree(self.site)
        _write_installed_distribution(
            self.site,
            self.canary("installed"),
            exporter_body="raise RuntimeError('broken exporter')\n",
        )

        results, loaded = self._resolve()

        self.assertEqual(results, [[False, "installed", "import-failed"]])
        self.assertFalse(loaded)

    def test_doctor_reports_installed_exporter_without_import(self) -> None:
        result = _last_json_line(
            _run_snippet(
                """
                import json, sys
                from dayi.doctor import diagnose_ctfshit_capability
                d = diagnose_ctfshit_capability()
                print(json.dumps([d.available, d.location_status, d.metadata_status,
                                  "src" in sys.modules, d.capability]))
                """,
                cwd=self.work,
                pythonpath=[self.site, PACKAGE_PARENT],
            )
        )

        self.assertEqual(result[:4], [True, "installed", "ok", False])
        self.assertIn("not imported", result[4])
        self.assertNotExecuted("installed")


class ModuleEntryPointTests(_Sandbox):
    """``python -m dayi`` must not import optional modules from the current directory."""

    _OPTIONAL = ("PIL", "cv2", "pypdf", "pytesseract", "pyzbar", "oletools", "scapy")

    def setUp(self) -> None:
        super().setUp()
        for name in self._OPTIONAL:
            _plant_package(self.work, name, self.canary(name))

    def test_doctor_does_not_import_planted_optional_modules(self) -> None:
        completed = _run(
            ["-m", "dayi", "doctor", "--json"], cwd=self.work, pythonpath=[PACKAGE_PARENT]
        )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        json.loads(completed.stdout)
        self.assertNotExecuted(*self._OPTIONAL)

    def test_scan_does_not_import_planted_optional_modules(self) -> None:
        sample = self.work / "sample.png"
        sample.write_bytes(_tiny_png())
        completed = _run(
            ["-m", "dayi", "scan", "sample.png", "--full-scan"],
            cwd=self.work,
            pythonpath=[PACKAGE_PARENT],
        )

        self.assertEqual(completed.returncode, 0, completed.stderr[-2000:])
        self.assertNotExecuted(*self._OPTIONAL)


class ModuleBootstrapTests(_Sandbox):
    """The path entry is removed before Dayı imports anything that is not preloaded.

    Modules the interpreter imports itself before ``dayi/__main__.py`` runs
    (``threading`` through ``runpy`` on Python 3.11, for example) are outside
    the application's control and are not planted here.
    """

    _NOT_PRELOADED = ("__future__", "typing", "re", "logging", "argparse", "json")

    def test_planted_standard_library_names_are_not_imported(self) -> None:
        for name in self._NOT_PRELOADED:
            (self.work / f"{name}.py").write_text(
                _canary_source(
                    self.canary(name), then="raise ImportError('t313 canary module')\n"
                ),
                encoding="utf-8",
            )

        completed = _run(
            ["-m", "dayi", "--version"], cwd=self.work, pythonpath=[PACKAGE_PARENT]
        )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, f"dayi {dayi.__version__}\n")
        self.assertNotExecuted(*self._NOT_PRELOADED)


class CurrentDirectoryEntryTests(unittest.TestCase):
    def _drop(self, path, *, package_parent="/site", safe_path=False):
        from dayi._code_loading import drop_current_directory_entry

        entries = list(path)
        drop_current_directory_entry(
            entries, package_parent, cwd="/work", safe_path=safe_path
        )
        return entries

    def test_current_directory_entry_is_removed(self) -> None:
        self.assertEqual(self._drop(["/work", "/lib"]), ["/lib"])
        self.assertEqual(self._drop(["", "/lib"]), ["/lib"])

    def test_other_first_entries_are_kept(self) -> None:
        self.assertEqual(self._drop(["/lib", "/work"]), ["/lib", "/work"])
        self.assertEqual(self._drop([]), [])

    def test_source_checkout_in_current_directory_is_kept(self) -> None:
        self.assertEqual(
            self._drop(["/work", "/lib"], package_parent="/work"), ["/work", "/lib"]
        )

    def test_safe_path_interpreter_is_left_unchanged(self) -> None:
        self.assertEqual(self._drop(["/work"], safe_path=True), ["/work"])


class SpawnedWorkerTests(_Sandbox):
    """A spawn worker starts as ``python -c ...`` in the current directory."""

    _CONSOLE_LIKE = (
        "import sys\n"
        "del sys.path[0]  # a console script's first entry is its own directory\n"
        "import asyncio, json, operator, os, re\n"
    )

    def setUp(self) -> None:
        super().setUp()
        _plant_package(self.work, "multiprocessing", self.canary("multiprocessing"))

    def _run_console_like(self, body: str):
        return _last_json_line(
            _run_snippet(
                self._CONSOLE_LIKE
                + f"os.chdir({str(self.work)!r})\n"
                + textwrap.dedent(body),
                cwd=self.base,
                pythonpath=[PACKAGE_PARENT],
            )
        )

    def test_isolated_worker_does_not_import_from_current_directory(self) -> None:
        result = self._run_console_like(
            """
            from dayi.tools._base import async_run_isolated
            value = asyncio.run(async_run_isolated(operator.add, 2, 3, timeout=60))
            print(json.dumps([value, os.environ.get("PYTHONSAFEPATH")]))
            """
        )

        self.assertEqual(result, [5, None])
        self.assertNotExecuted("multiprocessing")

    def test_flag_regex_worker_does_not_import_from_current_directory(self) -> None:
        result = self._run_console_like(
            """
            from dayi.scanner import BoundedFlagPattern
            pattern = BoundedFlagPattern(re.compile(r"CTF\\{[a-z]+\\}"))
            try:
                found = [m.group(0) for m in pattern.finditer("x CTF{abc} y")]
            finally:
                pattern.close()
            print(json.dumps(found))
            """
        )

        self.assertEqual(result, ["CTF{abc}"])
        self.assertNotExecuted("multiprocessing")

    def test_worker_under_ignore_environment_does_not_import_from_current_directory(
        self,
    ) -> None:
        # ``-E`` is passed on to the worker, which then ignores PYTHONSAFEPATH.
        code = (
            self._CONSOLE_LIKE
            + f"sys.path.insert(0, {str(PACKAGE_PARENT)!r})\n"
            + f"os.chdir({str(self.work)!r})\n"
            + "from dayi.tools._base import async_run_isolated\n"
            + "print(json.dumps(asyncio.run("
            + "async_run_isolated(operator.add, 2, 3, timeout=60))))\n"
        )
        result = _last_json_line(_run(["-E", "-c", code], cwd=self.base, pythonpath=[]))

        self.assertEqual(result, 5)
        self.assertNotExecuted("multiprocessing")


class SpawnEnvironmentTests(unittest.TestCase):
    def test_environment_is_restored_after_worker_start(self) -> None:
        for previous in (None, "", "1"):
            with self.subTest(previous=previous):
                environment = {} if previous is None else {"PYTHONSAFEPATH": previous}
                with patch.dict(os.environ, environment, clear=False):
                    if previous is None:
                        os.environ.pop("PYTHONSAFEPATH", None)
                    value = asyncio.run(
                        async_run_isolated(operator.add, 1, 2, timeout=60)
                    )
                    self.assertEqual(value, 3)
                    self.assertEqual(os.environ.get("PYTHONSAFEPATH"), previous)

    def test_worker_start_sees_safe_path_setting(self) -> None:
        observed: list[str | None] = []

        class _Process:
            def start(self) -> None:
                observed.append(os.environ.get("PYTHONSAFEPATH"))

        from dayi._spawn import start_spawn_process

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PYTHONSAFEPATH", None)
            start_spawn_process(_Process())  # type: ignore[arg-type]

        expected = "1" if sys.version_info >= (3, 11) else None
        if getattr(sys.flags, "safe_path", False) or sys.flags.ignore_environment:
            expected = None
        self.assertEqual(observed, [expected])


class SpawnLauncherTests(unittest.TestCase):
    """Python 3.10 or ``-E``: the worker's ``-c`` program drops ``''`` first."""

    def test_multiprocessing_program_drops_current_directory_first(self) -> None:
        from dayi._spawn import _without_current_directory

        program = "from multiprocessing.spawn import spawn_main; spawn_main(pipe_handle=5)"
        args = ["/py", "-B", "-c", program, "--multiprocessing-fork"]

        rewritten = _without_current_directory(args)

        self.assertEqual(rewritten[:3], ["/py", "-B", "-c"])
        self.assertEqual(rewritten[4:], ["--multiprocessing-fork"])
        self.assertTrue(rewritten[3].endswith(program))
        self.assertEqual(args[3], program)  # the caller's list is not modified
        namespace: dict[str, object] = {}
        prelude = rewritten[3][: -len(program)]
        for path, expected in (
            (["", "/lib"], ["/lib"]),
            (["/lib", ""], ["/lib", ""]),
            ([], []),
        ):
            with self.subTest(path=path):
                fake_sys = types.SimpleNamespace(path=list(path))
                with patch.dict(sys.modules, {"sys": fake_sys}):
                    exec(prelude, namespace)  # noqa: S102 - our own constant prelude
                self.assertEqual(fake_sys.path, expected)

    def test_other_commands_are_left_unchanged(self) -> None:
        from dayi._spawn import _without_current_directory

        for args in (
            ["/py", "-c", "print(1)"],
            ["/usr/bin/tesseract", "in.png", "out"],
            ["/py", "-c"],
        ):
            with self.subTest(args=args):
                self.assertEqual(_without_current_directory(args), args)

    def test_launcher_is_restored_after_worker_start(self) -> None:
        import multiprocessing.util as mp_util

        from dayi._spawn import start_spawn_process

        original = mp_util.spawnv_passfds
        seen: list[object] = []

        class _Process:
            def start(self) -> None:
                seen.append(mp_util.spawnv_passfds)
                raise RuntimeError("start failed")

        with self.assertRaises(RuntimeError):
            start_spawn_process(_Process())  # type: ignore[arg-type]

        self.assertIs(mp_util.spawnv_passfds, original)
        # POSIX starts always pass through the credential-free launcher (T3.7).
        if os.name == "posix" or (not getattr(sys.flags, "safe_path", False) and (
            sys.version_info < (3, 11) or sys.flags.ignore_environment
        )):
            self.assertIsNot(seen[0], original)
        else:
            self.assertIs(seen[0], original)


if __name__ == "__main__":
    unittest.main()
