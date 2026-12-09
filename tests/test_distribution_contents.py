import contextlib
import hashlib
import io
import subprocess
import sys
import tarfile
import unittest
import warnings
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from dayi import __version__
from scripts.validate_distribution import (
    SOURCE_ROOT,
    SDIST_REQUIRED,
    WHEEL_REQUIRED,
    DistributionValidationError,
    main,
    validate_dist_directory,
    validate_sdist,
    validate_wheel,
)


DIST_ROOT = f"dayi_stego_solver-{__version__}"
DIST_INFO = f"{DIST_ROOT}.dist-info"
WHEEL_NAME = f"{DIST_ROOT}-py3-none-any.whl"
SDIST_NAME = f"{DIST_ROOT}.tar.gz"
PACKAGE_INIT = f"__version__ = {__version__!r}\n"
METADATA = f"""\
Metadata-Version: 2.4
Name: dayi-stego-solver
Version: {__version__}
Author: MacallanTheRoot
License-Expression: MIT
Requires-Python: <3.14,>=3.10
Classifier: Development Status :: 4 - Beta
Project-URL: Repository, https://github.com/MacallanTheRoot/DayiStegoSolver
Project-URL: Bug Tracker, https://github.com/MacallanTheRoot/DayiStegoSolver/issues

Dayı test metadata.
"""
ENTRY_POINTS = """\
[console_scripts]
dayi = dayi.cli:main
"""


def _write_wheel(
    path: Path,
    *,
    omitted: str | None = None,
    extra: str | None = None,
    metadata: str = METADATA,
    package_init: str = PACKAGE_INIT,
) -> None:
    with zipfile.ZipFile(path, mode="w") as archive:
        for name in sorted(WHEEL_REQUIRED):
            if name != omitted:
                archive.writestr(name, package_init if name == "dayi/__init__.py" else "# fixture\n")
        archive.writestr(f"{DIST_INFO}/METADATA", metadata)
        archive.writestr(f"{DIST_INFO}/entry_points.txt", ENTRY_POINTS)
        if extra is not None:
            archive.writestr(extra, "fixture\n")


def _add_tar_bytes(archive: tarfile.TarFile, name: str, data: bytes = b"fixture\n") -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    archive.addfile(info, io.BytesIO(data))


def _write_sdist(
    path: Path, *, extra: str | None = None, metadata: str = METADATA, omitted: str | None = None,
) -> None:
    contents = {"PKG-INFO": metadata, "dayi/__init__.py": PACKAGE_INIT}
    with tarfile.open(path, mode="w:gz") as archive:
        for name in sorted(SDIST_REQUIRED):
            if name != omitted:
                _add_tar_bytes(archive, f"{DIST_ROOT}/{name}", contents.get(name, "fixture\n").encode("utf-8"))
        if extra is not None:
            _add_tar_bytes(archive, extra)


class DistributionContentsTests(unittest.TestCase):
    def test_valid_wheel_content_and_metadata(self) -> None:
        with TemporaryDirectory() as temp_dir:
            wheel = Path(temp_dir) / WHEEL_NAME
            _write_wheel(wheel)

            members = validate_wheel(wheel)

        self.assertTrue(WHEEL_REQUIRED.issubset(set(members)))

    def test_missing_required_wheel_file_is_rejected(self) -> None:
        with TemporaryDirectory() as temp_dir:
            wheel = Path(temp_dir) / "missing.whl"
            _write_wheel(wheel, omitted="dayi/doctor.py")

            with self.assertRaisesRegex(
                DistributionValidationError, "dayi/doctor.py"
            ):
                validate_wheel(wheel)

    def test_forbidden_wheel_path_is_rejected(self) -> None:
        with TemporaryDirectory() as temp_dir:
            wheel = Path(temp_dir) / "forbidden.whl"
            _write_wheel(wheel, extra="tests/test_leaked.py")

            with self.assertRaisesRegex(
                DistributionValidationError, "forbidden wheel member"
            ):
                validate_wheel(wheel)

    def test_valid_sdist_content(self) -> None:
        with TemporaryDirectory() as temp_dir:
            sdist = Path(temp_dir) / SDIST_NAME
            _write_sdist(sdist)

            members = validate_sdist(sdist)

        self.assertTrue(SDIST_REQUIRED.issubset(set(members)))

    def test_path_traversal_archive_entry_is_rejected(self) -> None:
        with TemporaryDirectory() as temp_dir:
            sdist = Path(temp_dir) / "traversal.tar.gz"
            _write_sdist(
                sdist,
                extra=f"{DIST_ROOT}/../outside.txt",
            )

            with self.assertRaisesRegex(
                DistributionValidationError, "unsafe archive member"
            ):
                validate_sdist(sdist)

    def test_sdist_requires_contributor_guidance(self) -> None:
        with TemporaryDirectory() as temp_dir:
            sdist = Path(temp_dir) / SDIST_NAME
            _write_sdist(sdist, omitted="CONTRIBUTING.md")
            with self.assertRaisesRegex(DistributionValidationError, "CONTRIBUTING.md"):
                validate_sdist(sdist)

    def test_sdist_requires_reporting_guide(self) -> None:
        with TemporaryDirectory() as temp_dir:
            sdist = Path(temp_dir) / SDIST_NAME
            _write_sdist(sdist, omitted="docs/REPORTING.md")
            with self.assertRaisesRegex(DistributionValidationError, "docs/REPORTING.md"):
                validate_sdist(sdist)

    def test_duplicate_wheel_member_is_rejected(self) -> None:
        with TemporaryDirectory() as temp_dir:
            wheel = Path(temp_dir) / "duplicate.whl"
            _write_wheel(wheel)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                with zipfile.ZipFile(wheel, mode="a") as archive:
                    archive.writestr("dayi/cli.py", "# duplicate\n")

            with self.assertRaisesRegex(
                DistributionValidationError, "duplicate member names"
            ):
                validate_wheel(wheel)

    def test_malformed_metadata_is_rejected(self) -> None:
        with TemporaryDirectory() as temp_dir:
            wheel = Path(temp_dir) / "metadata.whl"
            _write_wheel(wheel, metadata=METADATA.replace(f"Version: {__version__}\n", ""))

            with self.assertRaisesRegex(
                DistributionValidationError, "metadata 'Version'"
            ):
                validate_wheel(wheel)

    def test_wheel_runtime_version_mismatch_is_rejected(self) -> None:
        with TemporaryDirectory() as temp_dir:
            wheel = Path(temp_dir) / WHEEL_NAME
            _write_wheel(wheel, package_init="__version__ = '0.0.0'\n")
            with self.assertRaisesRegex(DistributionValidationError, "dayi.__version__"):
                validate_wheel(wheel)

    def test_sdist_metadata_version_mismatch_is_rejected(self) -> None:
        with TemporaryDirectory() as temp_dir:
            sdist = Path(temp_dir) / SDIST_NAME
            _write_sdist(sdist, metadata=METADATA.replace(f"Version: {__version__}\n", "Version: 0.0.0\n"))
            with self.assertRaisesRegex(DistributionValidationError, "metadata 'Version'"):
                validate_sdist(sdist)

    def test_unrelated_stale_distribution_is_rejected(self) -> None:
        with TemporaryDirectory() as temp_dir:
            dist_dir = Path(temp_dir)
            wheel = dist_dir / WHEEL_NAME
            sdist = dist_dir / SDIST_NAME
            _write_wheel(wheel)
            _write_sdist(sdist)
            _write_wheel(dist_dir / "stale-2.0.0-py3-none-any.whl")

            with self.assertRaisesRegex(
                DistributionValidationError, "exactly one"
            ):
                validate_dist_directory(dist_dir)

    def test_checksum_cli_verifies_the_actual_pair_and_rejects_modified_files(self) -> None:
        with TemporaryDirectory() as temp_dir:
            dist = Path(temp_dir)
            wheel, sdist = dist / WHEEL_NAME, dist / SDIST_NAME
            _write_wheel(wheel)
            _write_sdist(sdist)
            manifest = dist / "SHA256SUMS"

            def invoke(option: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, str(SOURCE_ROOT / "scripts/validate_distribution.py"),
                     "--dist-dir", str(dist), option],
                    cwd=dist, capture_output=True, text=True, timeout=10,
                )

            result = invoke("--write-checksums")
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = "".join(
                f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
                for path in (wheel, sdist)
            ).encode("ascii")
            self.assertEqual(manifest.read_bytes(), expected)
            result = invoke("--verify-checksums")
            self.assertEqual(result.returncode, 0, result.stderr)

            for path in (wheel, sdist):
                with self.subTest(artifact=path.name):
                    original = path.read_bytes()
                    path.write_bytes(original + b"modified copy")
                    result = invoke("--verify-checksums")
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("does not match", result.stderr)
                    path.write_bytes(original)

            result = invoke("--write-checksums")
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(manifest.read_bytes(), expected)
            manifest.write_bytes(expected.splitlines(keepends=True)[0])
            result = invoke("--verify-checksums")
            self.assertEqual(result.returncode, 1, result.stderr)

    def test_interrupted_checksum_write_leaves_no_manifest_and_can_be_retried(self) -> None:
        with TemporaryDirectory() as temp_dir:
            dist = Path(temp_dir)
            _write_wheel(dist / WHEEL_NAME)
            _write_sdist(dist / SDIST_NAME)
            args = ["--dist-dir", str(dist), "--write-checksums"]

            real_open = Path.open

            def interrupted_open(path: Path, mode: str = "r", *args, **kwargs):
                if path.name == "SHA256SUMS" and mode in {"wb", "xb"}:
                    with real_open(path, mode) as partial:
                        partial.write(b"partial")
                    raise OSError("synthetic write failure")
                return real_open(path, mode, *args, **kwargs)

            with (
                patch.object(Path, "open", interrupted_open),
                contextlib.redirect_stderr(io.StringIO()),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(main(args), 1)
            self.assertEqual(set(path.name for path in dist.iterdir()), {WHEEL_NAME, SDIST_NAME})
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(args), 0)
                self.assertEqual(main(["--dist-dir", str(dist), "--verify-checksums"]), 0)


if __name__ == "__main__":
    unittest.main()
