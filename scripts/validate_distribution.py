#!/usr/bin/env python3
"""Validate Dayı distribution archives and manage their SHA-256 checksums."""
from __future__ import annotations

import argparse
import ast
import hashlib
import os
import re
import stat
import sys
import tarfile
import tempfile
import zipfile
from email.parser import Parser
from pathlib import Path, PurePosixPath
from typing import Iterable, Sequence

def _literal_package_version(source: str | bytes) -> str:
    """Read the package's version without importing a checkout or archive."""
    for statement in ast.parse(source).body:
        if isinstance(statement, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "__version__"
            for target in statement.targets
        ):
            if isinstance(statement.value, ast.Constant) and isinstance(statement.value.value, str):
                return statement.value.value
            break
    raise ValueError("dayi.__version__ must be a string literal")


SOURCE_ROOT = Path(__file__).resolve().parents[1]
EXPECTED_NAME = "dayi-stego-solver"
EXPECTED_VERSION = _literal_package_version((SOURCE_ROOT / "dayi/__init__.py").read_bytes())
EXPECTED_AUTHOR = "MacallanTheRoot"
EXPECTED_REQUIRES_PYTHON = "<3.14,>=3.10"
EXPECTED_ENTRY_POINT = "dayi = dayi.cli:main"
CHECKSUM_FILENAME = "SHA256SUMS"
EXPECTED_URLS = {
    "Repository": "https://github.com/MacallanTheRoot/DayiStegoSolver",
    "Bug Tracker": "https://github.com/MacallanTheRoot/DayiStegoSolver/issues",
}

WHEEL_REQUIRED = {
    "dayi/__init__.py",
    "dayi/__main__.py",
    "dayi/cli.py",
    "dayi/doctor.py",
    "dayi/plugin_inspector.py",
    "dayi/reporter.py",
    "dayi/runner.py",
    "dayi/schemas/report-v1.json",
    "dayi/schemas/report-v2.json",
    "dayi/schemas/report-v3.json",
    "dayi/scanner.py",
    "dayi/tools/__init__.py",
    "dayi/tools/_plugin.py",
}
SDIST_REQUIRED = {
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "LICENSE",
    "MANIFEST.in",
    "README.md",
    "RELEASE_CHECKLIST.md",
    "RELEASE_NOTES_v4.0.0.md",
    "RELEASE_NOTES_v4.5.0.md",
    "RELEASE_NOTES_v4.5.1.md",
    "RELEASE_NOTES_v4.5.2.md",
    f"RELEASE_NOTES_v{EXPECTED_VERSION}.md",
    "PKG-INFO",
    "SECURITY.md",
    "docs/ANALYSIS.md",
    "docs/BENCHMARKS.md",
    "docs/INSTALLATION.md",
    "docs/INTEGRATIONS.md",
    "docs/REPORTING.md",
    "docs/SECURITY_MODEL.md",
    "docs/USAGE.md",
    "pyproject.toml",
    "scripts/check.sh",
    "scripts/run_private_regression.py",
    "scripts/validate_distribution.py",
    "tests/test_distribution_contents.py",
    "tests/test_package_metadata.py",
    *WHEEL_REQUIRED,
}
FORBIDDEN_COMPONENTS = {
    ".git",
    ".github",
    "__pycache__",
    "build",
    "dist",
    "tests",
}
PLACEHOLDER_URLS = (
    "your-org",
    "example.com",
    "MacallanTheRoot/dayi-stego-solver",
)


class DistributionValidationError(ValueError):
    """Raised when a built distribution violates a packaging invariant."""


def _normalize_member(name: str) -> str:
    """Return a safe POSIX archive member name or reject it."""
    if not name or "\x00" in name or "\\" in name:
        raise DistributionValidationError(f"unsafe archive member: {name!r}")
    raw_parts = name.rstrip("/").split("/")
    if not raw_parts or any(part in {"", ".", ".."} for part in raw_parts):
        raise DistributionValidationError(f"unsafe archive member: {name!r}")
    path = PurePosixPath(*raw_parts)
    if path.is_absolute() or ":" in raw_parts[0]:
        raise DistributionValidationError(f"unsafe archive member: {name!r}")
    return path.as_posix()


def _normalized_members(names: Iterable[str]) -> tuple[str, ...]:
    members = tuple(_normalize_member(name) for name in names)
    if len(members) != len(set(members)):
        raise DistributionValidationError("archive contains duplicate member names")
    return members


def _require_members(actual: set[str], required: set[str], archive: Path) -> None:
    missing = sorted(required - actual)
    if missing:
        raise DistributionValidationError(
            f"{archive.name} is missing required members: {', '.join(missing)}"
        )


def _wheel_metadata_names(members: Sequence[str], filename: str) -> tuple[str, str]:
    metadata = [name for name in members if name.endswith(".dist-info/METADATA")]
    entry_points = [
        name for name in members if name.endswith(".dist-info/entry_points.txt")
    ]
    if len(metadata) != 1 or len(entry_points) != 1:
        raise DistributionValidationError(
            f"{filename} must contain one METADATA and one entry_points.txt"
        )
    return metadata[0], entry_points[0]


def _validate_metadata(raw: bytes, archive: Path) -> None:
    try:
        message = Parser().parsestr(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise DistributionValidationError(
            f"{archive.name} has unreadable distribution metadata: {exc}"
        ) from exc

    expected_fields = {
        "Name": EXPECTED_NAME,
        "Version": EXPECTED_VERSION,
        "Author": EXPECTED_AUTHOR,
        "Requires-Python": EXPECTED_REQUIRES_PYTHON,
    }
    for field, expected in expected_fields.items():
        values = message.get_all(field, [])
        if values != [expected]:
            raise DistributionValidationError(
                f"{archive.name} metadata {field!r} must be {expected!r}"
            )

    classifiers = message.get_all("Classifier", [])
    if "Development Status :: 4 - Beta" not in classifiers:
        raise DistributionValidationError(
            f"{archive.name} metadata is missing the Beta classifier"
        )

    license_values = message.get_all("License-Expression", []) + message.get_all(
        "License", []
    )
    if "MIT" not in license_values:
        raise DistributionValidationError(
            f"{archive.name} metadata does not identify the MIT license"
        )

    project_urls: dict[str, str] = {}
    for value in message.get_all("Project-URL", []):
        label, separator, url = value.partition(",")
        if not separator:
            raise DistributionValidationError(
                f"{archive.name} contains malformed Project-URL metadata"
            )
        label = label.strip()
        if label in project_urls:
            raise DistributionValidationError(
                f"{archive.name} contains duplicate Project-URL {label!r}"
            )
        project_urls[label] = url.strip()
    if project_urls != EXPECTED_URLS:
        raise DistributionValidationError(
            f"{archive.name} has unexpected project URLs: {project_urls!r}"
        )

    metadata_text = raw.decode("utf-8", errors="replace").partition("\n\n")[0]
    for placeholder in PLACEHOLDER_URLS:
        if placeholder in metadata_text:
            raise DistributionValidationError(
                f"{archive.name} metadata contains placeholder URL {placeholder!r}"
            )


def _validate_package_version(raw: bytes, archive: Path) -> None:
    try:
        version = _literal_package_version(raw)
    except (ValueError, SyntaxError) as exc:
        raise DistributionValidationError(f"{archive.name} has no readable package version") from exc
    if version != EXPECTED_VERSION:
        raise DistributionValidationError(
            f"{archive.name} dayi.__version__ is {version!r}, expected {EXPECTED_VERSION!r}"
        )


def validate_wheel(path: Path) -> tuple[str, ...]:
    """Validate one wheel and return its normalized member names."""
    try:
        with zipfile.ZipFile(path) as archive:
            members = _normalized_members(info.filename for info in archive.infolist())
            actual = set(members)
            _require_members(actual, WHEEL_REQUIRED, path)

            for name in members:
                member = PurePosixPath(name)
                if (
                    FORBIDDEN_COMPONENTS.intersection(member.parts)
                    or member.suffix == ".pyc"
                ):
                    raise DistributionValidationError(
                        f"{path.name} contains forbidden wheel member: {name}"
                    )

            metadata_name, entry_points_name = _wheel_metadata_names(
                members, path.name
            )
            _validate_metadata(archive.read(metadata_name), path)
            _validate_package_version(archive.read("dayi/__init__.py"), path)
            entry_points = archive.read(entry_points_name).decode(
                "utf-8", errors="strict"
            )
    except (OSError, zipfile.BadZipFile, UnicodeDecodeError) as exc:
        raise DistributionValidationError(
            f"cannot read wheel {path.name}: {exc}"
        ) from exc

    entry_lines = {
        line.strip()
        for line in entry_points.splitlines()
        if line.strip() and not line.lstrip().startswith("[")
    }
    if entry_lines != {EXPECTED_ENTRY_POINT}:
        raise DistributionValidationError(
            f"{path.name} has unexpected console entry points: {sorted(entry_lines)!r}"
        )
    return members


def _strip_sdist_root(members: Sequence[str], archive: Path) -> tuple[str, ...]:
    roots = {PurePosixPath(name).parts[0] for name in members}
    expected_root = f"dayi_stego_solver-{EXPECTED_VERSION}"
    if roots != {expected_root}:
        raise DistributionValidationError(
            f"{archive.name} must have the single root {expected_root!r}"
        )
    stripped = []
    for name in members:
        parts = PurePosixPath(name).parts
        if len(parts) > 1:
            stripped.append(PurePosixPath(*parts[1:]).as_posix())
    return tuple(stripped)


def validate_sdist(path: Path) -> tuple[str, ...]:
    """Validate one source distribution and return root-relative members."""
    try:
        with tarfile.open(path, mode="r:gz") as archive:
            infos = archive.getmembers()
            members = _normalized_members(info.name for info in infos)
            for info in infos:
                if info.issym() or info.islnk():
                    raise DistributionValidationError(
                        f"{path.name} contains an archive link: {info.name}"
                    )
            relative = _strip_sdist_root(members, path)
            _require_members(set(relative), SDIST_REQUIRED, path)
            root = f"dayi_stego_solver-{EXPECTED_VERSION}"
            member_info = dict(zip(members, infos))
            for name, validate in (
                ("PKG-INFO", _validate_metadata),
                ("dayi/__init__.py", _validate_package_version),
            ):
                member = member_info[f"{root}/{name}"]
                if not member.isfile():
                    raise DistributionValidationError(f"{path.name} has nonregular member {name}")
                content = archive.extractfile(member)
                if content is None:
                    raise DistributionValidationError(f"{path.name} has unreadable member {name}")
                with content:
                    validate(content.read(), path)
    except (OSError, tarfile.TarError) as exc:
        raise DistributionValidationError(
            f"cannot read source distribution {path.name}: {exc}"
        ) from exc

    return relative


def _distribution_paths(dist_dir: Path) -> tuple[Path, Path]:
    wheel_pattern = f"dayi_stego_solver-{EXPECTED_VERSION}-*.whl"
    sdist_pattern = f"dayi_stego_solver-{EXPECTED_VERSION}.tar.gz"
    wheels = sorted(dist_dir.glob("*.whl"))
    sdists = sorted(dist_dir.glob("*.tar.gz"))
    if (
        len(wheels) != 1
        or len(sdists) != 1
        or not wheels[0].match(wheel_pattern)
        or sdists[0].name != sdist_pattern
    ):
        raise DistributionValidationError(
            f"{dist_dir} must contain exactly one {wheel_pattern!r} and one "
            f"{sdist_pattern!r}"
        )
    artifacts = wheels[0], sdists[0]
    for path in artifacts:
        if not re.fullmatch(r"[A-Za-z0-9_.+!\-]+", path.name):
            raise DistributionValidationError(f"unsupported distribution filename: {path.name!r}")
        if not stat.S_ISREG(path.lstat().st_mode):
            raise DistributionValidationError(f"distribution is not a regular file: {path.name}")
    return artifacts


def validate_dist_directory(dist_dir: Path) -> tuple[Path, Path]:
    """Validate the one expected wheel and sdist in a build directory."""
    wheel, sdist = _distribution_paths(dist_dir)
    validate_wheel(wheel)
    validate_sdist(sdist)
    return wheel, sdist


def _checksum_manifest(artifacts: tuple[Path, Path]) -> bytes:
    lines = []
    for path in artifacts:
        digest = hashlib.sha256()
        with path.open("rb") as artifact:
            for chunk in iter(lambda: artifact.read(1024 * 1024), b""):
                digest.update(chunk)
        lines.append(f"{digest.hexdigest()}  {path.name}\n")
    return "".join(lines).encode("ascii")


def _verify_checksums(path: Path, artifacts: tuple[Path, Path]) -> None:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise DistributionValidationError(f"{path.name} is not a regular file")
    expected = _checksum_manifest(artifacts)
    # Names come from the validated artifact selection, never from the manifest.
    with path.open("rb") as manifest:
        actual = manifest.read(len(expected) + 1)
    if actual != expected:
        raise DistributionValidationError(f"{path.name} does not match the wheel and sdist")


def _publish_checksums(path: Path, contents: bytes) -> None:
    """Publish a complete manifest without replacing an existing destination."""
    with tempfile.TemporaryDirectory(prefix=".checksums-", dir=path.parent) as scratch:
        temporary = Path(scratch) / path.name
        temporary.write_bytes(contents)
        # A hard link atomically adds the final name and fails if it already exists.
        os.link(temporary, path)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dist-dir",
        type=Path,
        default=Path("dist"),
        help="directory containing exactly one Dayı wheel and sdist",
    )
    checksums = parser.add_mutually_exclusive_group()
    checksums.add_argument(
        "--write-checksums", action="store_true",
        help=f"validate both archives and create a new {CHECKSUM_FILENAME} in the build directory",
    )
    checksums.add_argument(
        "--verify-checksums", action="store_true",
        help=f"verify both artifact files against {CHECKSUM_FILENAME} in the build directory",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    checksum_path = args.dist_dir / CHECKSUM_FILENAME
    try:
        if args.verify_checksums:
            _verify_checksums(checksum_path, _distribution_paths(args.dist_dir))
            print(f"Verified wheel and sdist checksums: {checksum_path}")
            return 0
        wheel, sdist = validate_dist_directory(args.dist_dir)
        if args.write_checksums:
            _publish_checksums(checksum_path, _checksum_manifest((wheel, sdist)))
            print(f"Wrote checksums: {checksum_path}")
    except (DistributionValidationError, OSError) as exc:
        print(f"distribution validation failed: {exc}", file=sys.stderr)
        return 1
    print(f"Validated wheel: {wheel}")
    print(f"Validated sdist: {sdist}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
