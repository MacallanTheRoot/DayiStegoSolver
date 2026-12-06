import contextlib
import importlib.metadata
import json
import socket
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path, PurePosixPath
from unittest.mock import Mock, patch

from dayi import ctfshit_resolver
from dayi.ctfshit_resolver import resolve_writeup_exporter


_MISSING = object()


class FakeDistribution:
    def __init__(
        self,
        root: Path,
        *,
        name: str = "csl-ctfshitcli",
        editable: bool = False,
        include_files: bool = True,
    ) -> None:
        self.root = root
        self.metadata = {"Name": name}
        self.files = (
            [
                PurePosixPath("src/__init__.py"),
                PurePosixPath("src/writeup_exporter.py"),
            ]
            if include_files
            else []
        )
        self._editable = editable

    def read_text(self, filename: str) -> str | None:
        if filename == "direct_url.json" and self._editable:
            return json.dumps(
                {"url": self.root.as_uri(), "dir_info": {"editable": True}}
            )
        return None

    def locate_file(self, relative: PurePosixPath) -> Path:
        return self.root / Path(str(relative))


def _write_pyproject(root: Path, name: str) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "pyproject.toml").write_text(
        f'[project]\nname = "{name}"\nversion = "1.0"\n',
        encoding="utf-8",
    )


def _write_ctfshit_checkout(
    root: Path,
    *,
    name: str = "csl-ctfshitcli",
    exporter: str = (
        "def export_writeups(workspace_root, output_file):\n"
        "    return True\n"
    ),
) -> Path:
    _write_pyproject(root, name)
    package = root / "src"
    package.mkdir(parents=True, exist_ok=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "writeup_exporter.py").write_text(exporter, encoding="utf-8")
    return root


def _module_pair(root: Path, *, callable_exporter: bool = True):
    package = types.ModuleType("src")
    package.__file__ = str(root / "src" / "__init__.py")
    package.__path__ = [str(root / "src")]
    exporter_module = types.ModuleType("src.writeup_exporter")
    exporter_module.__file__ = str(root / "src" / "writeup_exporter.py")
    exporter_module.export_writeups = (
        (lambda workspace_root, output_file: True)
        if callable_exporter
        else "not callable"
    )
    return package, exporter_module


@contextlib.contextmanager
def _preserve_src_modules():
    previous_src = sys.modules.get("src", _MISSING)
    previous_exporter = sys.modules.get("src.writeup_exporter", _MISSING)
    try:
        sys.modules.pop("src", None)
        sys.modules.pop("src.writeup_exporter", None)
        yield
    finally:
        if previous_src is _MISSING:
            sys.modules.pop("src", None)
        else:
            sys.modules["src"] = previous_src
        if previous_exporter is _MISSING:
            sys.modules.pop("src.writeup_exporter", None)
        else:
            sys.modules["src.writeup_exporter"] = previous_exporter


def _installed_patches(
    distribution: FakeDistribution,
    package: types.ModuleType,
    exporter_module: types.ModuleType,
    *,
    owners: list[str] | None = None,
):
    def load(name: str):
        if name != "src.writeup_exporter":
            raise AssertionError(f"unexpected import: {name}")
        sys.modules.setdefault("src", package)
        sys.modules[name] = exporter_module
        return exporter_module

    return (
        patch(
            "dayi.ctfshit_resolver.importlib_metadata.distribution",
            return_value=distribution,
        ),
        patch(
            "dayi.ctfshit_resolver.importlib_metadata.packages_distributions",
            return_value={"src": owners or ["csl-ctfshitcli"]},
        ),
        patch(
            "dayi.ctfshit_resolver._installed_origin_matches", return_value=True
        ),
        patch("dayi.ctfshit_resolver.importlib.import_module", side_effect=load),
    )


class ExplicitPathTests(unittest.TestCase):
    def test_valid_explicit_repository_resolves(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = _write_ctfshit_checkout(Path(tmpdir) / "ctfshitcli")

            result = resolve_writeup_exporter(root)

        self.assertTrue(result.available)
        self.assertEqual(result.source_kind, "explicit-path")
        self.assertEqual(result.status_code, "ok")
        self.assertTrue(callable(result.exporter))

    def test_explicit_path_has_highest_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = _write_ctfshit_checkout(Path(tmpdir) / "explicit")
            with patch(
                "dayi.ctfshit_resolver.importlib_metadata.distribution",
                side_effect=AssertionError("installed lookup must not run"),
            ):
                result = resolve_writeup_exporter(root)

        self.assertEqual(result.source_kind, "explicit-path")

    def test_missing_explicit_path_stops_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "missing"
            with patch(
                "dayi.ctfshit_resolver.importlib_metadata.distribution",
                side_effect=AssertionError("installed lookup must not run"),
            ):
                result = resolve_writeup_exporter(missing)

        self.assertFalse(result.available)
        self.assertEqual(result.source_kind, "explicit-path")
        self.assertEqual(result.status_code, "invalid-path")

    def test_explicit_file_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "writeup_exporter.py"
            target.write_text("", encoding="utf-8")

            result = resolve_writeup_exporter(target)

        self.assertEqual(result.status_code, "invalid-path")

    def test_missing_pyproject_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "candidate"
            (root / "src").mkdir(parents=True)
            (root / "src" / "__init__.py").write_text("", encoding="utf-8")
            (root / "src" / "writeup_exporter.py").write_text("", encoding="utf-8")

            result = resolve_writeup_exporter(root)

        self.assertEqual(result.status_code, "invalid-path")

    def test_wrong_project_name_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = _write_ctfshit_checkout(
                Path(tmpdir) / "candidate",
                name="unrelated-project",
            )

            result = resolve_writeup_exporter(root)

        self.assertEqual(result.status_code, "distribution-mismatch")

    def test_missing_package_init_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = _write_ctfshit_checkout(Path(tmpdir) / "candidate")
            (root / "src" / "__init__.py").unlink()

            result = resolve_writeup_exporter(root)

        self.assertEqual(result.status_code, "invalid-path")

    def test_missing_exporter_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = _write_ctfshit_checkout(Path(tmpdir) / "candidate")
            (root / "src" / "writeup_exporter.py").unlink()

            result = resolve_writeup_exporter(root)

        self.assertEqual(result.status_code, "exporter-missing")

    def test_symlinked_exporter_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = _write_ctfshit_checkout(Path(tmpdir) / "candidate")
            exporter = root / "src" / "writeup_exporter.py"
            exporter.unlink()
            target = root / "real_exporter.py"
            target.write_text("def export_writeups(*args): return True\n", encoding="utf-8")
            try:
                exporter.symlink_to(target)
            except OSError as exc:
                self.skipTest(f"symlinks unavailable: {exc}")

            result = resolve_writeup_exporter(root)

        self.assertEqual(result.status_code, "invalid-path")

    def test_exporter_resolving_outside_root_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            root = _write_ctfshit_checkout(base / "candidate")
            exporter = root / "src" / "writeup_exporter.py"
            exporter.unlink()
            outside = base / "outside.py"
            outside.write_text("def export_writeups(*args): return True\n", encoding="utf-8")
            try:
                exporter.symlink_to(outside)
            except OSError as exc:
                self.skipTest(f"symlinks unavailable: {exc}")

            result = resolve_writeup_exporter(root)

        self.assertEqual(result.status_code, "invalid-path")

    def test_non_callable_exporter_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = _write_ctfshit_checkout(
                Path(tmpdir) / "candidate",
                exporter="export_writeups = 'nope'\n",
            )

            result = resolve_writeup_exporter(root)

        self.assertEqual(result.status_code, "exporter-missing")

    def test_import_time_exception_is_contained(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = _write_ctfshit_checkout(
                Path(tmpdir) / "candidate",
                exporter="raise RuntimeError('broken importer')\n",
            )

            result = resolve_writeup_exporter(root)

        self.assertEqual(result.status_code, "import-failed")

    def test_system_exit_from_local_module_is_not_masked(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = _write_ctfshit_checkout(
                Path(tmpdir) / "candidate",
                exporter="raise SystemExit(7)\n",
            )

            with self.assertRaises(SystemExit) as raised:
                resolve_writeup_exporter(root)

        self.assertEqual(raised.exception.code, 7)


class LocalLoadingIsolationTests(unittest.TestCase):
    def test_existing_unrelated_src_module_is_unchanged(self) -> None:
        unrelated = types.ModuleType("src")
        with tempfile.TemporaryDirectory() as tmpdir:
            root = _write_ctfshit_checkout(Path(tmpdir) / "candidate")
            previous = sys.modules.get("src", _MISSING)
            sys.modules["src"] = unrelated
            try:
                result = resolve_writeup_exporter(root)
                self.assertIs(sys.modules["src"], unrelated)
            finally:
                if previous is _MISSING:
                    sys.modules.pop("src", None)
                else:
                    sys.modules["src"] = previous

        self.assertTrue(result.available)

    def test_sys_path_is_unchanged_after_success(self) -> None:
        before = list(sys.path)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = _write_ctfshit_checkout(Path(tmpdir) / "candidate")
            resolve_writeup_exporter(root)
        self.assertEqual(sys.path, before)

    def test_sys_path_is_unchanged_after_failure(self) -> None:
        before = list(sys.path)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = _write_ctfshit_checkout(
                Path(tmpdir) / "candidate",
                exporter="raise ValueError('boom')\n",
            )
            resolve_writeup_exporter(root)
        self.assertEqual(sys.path, before)

    def test_private_module_does_not_leak_after_success(self) -> None:
        before = {
            name for name in sys.modules
            if name.startswith(ctfshit_resolver._PRIVATE_MODULE_PREFIX)
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            root = _write_ctfshit_checkout(Path(tmpdir) / "candidate")
            resolve_writeup_exporter(root)
        after = {
            name for name in sys.modules
            if name.startswith(ctfshit_resolver._PRIVATE_MODULE_PREFIX)
        }
        self.assertEqual(after, before)

    def test_private_module_does_not_leak_after_failure(self) -> None:
        before = set(sys.modules)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = _write_ctfshit_checkout(
                Path(tmpdir) / "candidate",
                exporter="raise LookupError('boom')\n",
            )
            resolve_writeup_exporter(root)
        leaked = {
            name for name in set(sys.modules) - before
            if name.startswith(ctfshit_resolver._PRIVATE_MODULE_PREFIX)
        }
        self.assertEqual(leaked, set())


class InstalledDistributionTests(unittest.TestCase):
    def test_correct_distribution_and_exporter_resolve(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, _preserve_src_modules():
            root = _write_ctfshit_checkout(Path(tmpdir) / "installed")
            distribution = FakeDistribution(root)
            package, exporter = _module_pair(root)
            patches = _installed_patches(
                distribution,
                package,
                exporter,
                owners=["unrelated", "csl-ctfshitcli"],
            )
            with patches[0], patches[1], patches[2], patches[3]:
                result = resolve_writeup_exporter()

        self.assertTrue(result.available)
        self.assertEqual(result.source_kind, "installed")
        self.assertEqual(result.status_code, "ok")

    def test_distribution_absent_is_unavailable(self) -> None:
        with patch(
            "dayi.ctfshit_resolver.importlib_metadata.distribution",
            side_effect=importlib.metadata.PackageNotFoundError,
        ):
            result = resolve_writeup_exporter()

        self.assertFalse(result.available)
        self.assertEqual(result.source_kind, "unavailable")
        self.assertEqual(result.status_code, "not-found")

    def test_unrelated_loaded_src_package_is_rejected_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, _preserve_src_modules():
            root = _write_ctfshit_checkout(Path(tmpdir) / "installed")
            distribution = FakeDistribution(root)
            unrelated = types.ModuleType("src")
            unrelated.__file__ = str(Path(tmpdir) / "other" / "src" / "__init__.py")
            unrelated.__path__ = [str(Path(tmpdir) / "other" / "src")]
            sys.modules["src"] = unrelated
            importer = Mock(side_effect=AssertionError("must not import"))
            with patch(
                "dayi.ctfshit_resolver.importlib_metadata.distribution",
                return_value=distribution,
            ), patch(
                "dayi.ctfshit_resolver.importlib_metadata.packages_distributions",
                return_value={"src": ["csl-ctfshitcli"]},
            ), patch(
                "dayi.ctfshit_resolver.importlib.import_module", importer
            ):
                result = resolve_writeup_exporter()

            self.assertIs(sys.modules["src"], unrelated)
        self.assertEqual(result.status_code, "distribution-mismatch")
        importer.assert_not_called()

    def test_src_claimed_only_by_another_distribution_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, _preserve_src_modules():
            root = _write_ctfshit_checkout(Path(tmpdir) / "installed")
            distribution = FakeDistribution(root)
            with patch(
                "dayi.ctfshit_resolver.importlib_metadata.distribution",
                return_value=distribution,
            ), patch(
                "dayi.ctfshit_resolver.importlib_metadata.packages_distributions",
                return_value={"src": ["other-project"]},
            ):
                result = resolve_writeup_exporter()

        self.assertEqual(result.status_code, "distribution-mismatch")

    def test_installed_non_callable_exporter_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, _preserve_src_modules():
            root = _write_ctfshit_checkout(Path(tmpdir) / "installed")
            distribution = FakeDistribution(root)
            package, exporter = _module_pair(root, callable_exporter=False)
            patches = _installed_patches(distribution, package, exporter)
            with patches[0], patches[1], patches[2], patches[3]:
                result = resolve_writeup_exporter()

        self.assertEqual(result.status_code, "exporter-missing")

    def test_installed_import_exception_is_contained(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, _preserve_src_modules():
            root = _write_ctfshit_checkout(Path(tmpdir) / "installed")
            distribution = FakeDistribution(root)
            with patch(
                "dayi.ctfshit_resolver.importlib_metadata.distribution",
                return_value=distribution,
            ), patch(
                "dayi.ctfshit_resolver.importlib_metadata.packages_distributions",
                return_value={"src": ["csl-ctfshitcli"]},
            ), patch(
                "dayi.ctfshit_resolver._installed_origin_matches", return_value=True
            ), patch(
                "dayi.ctfshit_resolver.importlib.import_module",
                side_effect=RuntimeError("broken import"),
            ):
                result = resolve_writeup_exporter()

            self.assertNotIn("src", sys.modules)

        self.assertEqual(result.status_code, "import-failed")

    def test_editable_install_metadata_shape_resolves(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, _preserve_src_modules():
            root = _write_ctfshit_checkout(Path(tmpdir) / "editable")
            distribution = FakeDistribution(
                root,
                editable=True,
                include_files=False,
            )
            package, exporter = _module_pair(root)
            package.__file__ = None
            package.__path__ = [str(Path(tmpdir) / "site-packages" / "src")]
            patches = _installed_patches(distribution, package, exporter)
            with patches[0], patches[1], patches[2], patches[3]:
                result = resolve_writeup_exporter()

        self.assertTrue(result.available)
        self.assertEqual(result.resolved_root, root.resolve())

    def test_installed_distribution_missing_exporter_file_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, _preserve_src_modules():
            root = _write_ctfshit_checkout(Path(tmpdir) / "installed")
            distribution = FakeDistribution(root, include_files=False)
            with patch(
                "dayi.ctfshit_resolver.importlib_metadata.distribution",
                return_value=distribution,
            ), patch(
                "dayi.ctfshit_resolver.importlib_metadata.packages_distributions",
                return_value={"src": ["csl-ctfshitcli"]},
            ):
                result = resolve_writeup_exporter()

        self.assertEqual(result.status_code, "exporter-missing")

    def test_unverified_module_origin_is_rejected_before_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, _preserve_src_modules():
            root = _write_ctfshit_checkout(Path(tmpdir) / "installed")
            importer = Mock(side_effect=AssertionError("must not import"))
            with patch(
                "dayi.ctfshit_resolver.importlib_metadata.distribution",
                return_value=FakeDistribution(root),
            ), patch(
                "dayi.ctfshit_resolver.importlib_metadata.packages_distributions",
                return_value={"src": ["csl-ctfshitcli"]},
            ), patch(
                "dayi.ctfshit_resolver._installed_origin_matches", return_value=False
            ), patch("dayi.ctfshit_resolver.importlib.import_module", importer):
                result = resolve_writeup_exporter()

        self.assertEqual(result.status_code, "distribution-mismatch")
        self.assertFalse(result.available)
        importer.assert_not_called()


class InspectionTests(unittest.TestCase):
    def test_installed_exporter_is_inspected_without_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir, _preserve_src_modules():
            root = _write_ctfshit_checkout(Path(tmpdir) / "installed")
            importer = Mock(side_effect=AssertionError("must not import"))
            with patch(
                "dayi.ctfshit_resolver.importlib_metadata.distribution",
                return_value=FakeDistribution(root),
            ), patch(
                "dayi.ctfshit_resolver.importlib_metadata.packages_distributions",
                return_value={"src": ["csl-ctfshitcli"]},
            ), patch(
                "dayi.ctfshit_resolver._installed_origin_matches", return_value=True
            ), patch("dayi.ctfshit_resolver.importlib.import_module", importer):
                result = ctfshit_resolver.inspect_writeup_exporter()

            self.assertNotIn("src", sys.modules)
        importer.assert_not_called()
        self.assertTrue(result.available)
        self.assertIsNone(result.exporter)
        self.assertEqual((result.source_kind, result.status_code), ("installed", "ok"))
        self.assertEqual(result.safe_detail, "installed csl-ctfshitcli exporter (not imported)")

    def test_explicit_checkout_is_inspected_without_executing_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            marker = Path(tmpdir) / "executed"
            root = _write_ctfshit_checkout(
                Path(tmpdir) / "candidate",
                exporter=f"from pathlib import Path\nPath({str(marker)!r}).touch()\n",
            )
            result = ctfshit_resolver.inspect_writeup_exporter(root)

            self.assertFalse(marker.exists())
        self.assertTrue(result.available)
        self.assertEqual(result.source_kind, "explicit-path")
        self.assertEqual(
            result.safe_detail, "validated explicit ctfshitcli checkout (not imported)"
        )

    def test_absent_installation_is_not_found(self) -> None:
        with patch(
            "dayi.ctfshit_resolver.importlib_metadata.distribution",
            side_effect=importlib.metadata.PackageNotFoundError,
        ):
            result = ctfshit_resolver.inspect_writeup_exporter()

        self.assertEqual(
            (result.available, result.source_kind, result.status_code),
            (False, "unavailable", "not-found"),
        )


class ResultContractAndBoundaryTests(unittest.TestCase):
    def test_status_and_source_values_are_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "missing"
            explicit = resolve_writeup_exporter(missing)
            with patch(
                "dayi.ctfshit_resolver.importlib_metadata.distribution",
                side_effect=importlib.metadata.PackageNotFoundError,
            ):
                unavailable = resolve_writeup_exporter()

        self.assertEqual(
            (explicit.available, explicit.source_kind, explicit.status_code),
            (False, "explicit-path", "invalid-path"),
        )
        self.assertEqual(
            (unavailable.available, unavailable.source_kind, unavailable.status_code),
            (False, "unavailable", "not-found"),
        )

    def test_safe_detail_does_not_disclose_absolute_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "sensitive" / "missing"
            result = resolve_writeup_exporter(missing)

        self.assertNotIn(str(missing), result.safe_detail)
        self.assertEqual(
            result.safe_detail,
            "explicit path is not a valid csl-ctfshitcli checkout",
        )

    def test_resolution_uses_no_network_subprocess_setup_or_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = _write_ctfshit_checkout(Path(tmpdir) / "candidate")
            setup_marker = root / "setup-ran"
            (root / "setup.py").write_text(
                f"from pathlib import Path\nPath({str(setup_marker)!r}).touch()\n",
                encoding="utf-8",
            )
            with patch.object(
                socket, "create_connection", side_effect=AssertionError("network")
            ), patch.object(
                subprocess, "run", side_effect=AssertionError("subprocess")
            ), patch.object(
                subprocess, "Popen", side_effect=AssertionError("subprocess")
            ):
                result = resolve_writeup_exporter(root)

            self.assertFalse(setup_marker.exists())

        self.assertTrue(result.available)


if __name__ == "__main__":
    unittest.main()
