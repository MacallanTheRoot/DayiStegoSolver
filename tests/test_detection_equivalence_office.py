"""T2.6: the OLE scanner's container gate keeps its contract.

Frozen copies of ``_has_office_container_magic`` and the OpenXML branch of
``_validate_office_size`` at f15429f are compared with the migrated
functions over the detection corpus, real packages and all fallbacks.
"""
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from dayi.tools import ole_scanner
from dayi.tools.ole_scanner import OLESafetyError, _has_office_container_magic, _validate_office_size
from tests._detection_corpus import corpus

_OLE = bytes.fromhex("D0CF11E0A1B11AE1")
_ZIPS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


def _baseline_has_office_container_magic(target: Path) -> bool:
    if target.is_symlink() or not target.is_file():
        return False
    try:
        with target.open("rb") as source:
            header = source.read(len(_OLE))
    except OSError:
        return False
    return header.startswith(_OLE) or header.startswith(_ZIPS)


def _baseline_validate_office_size(target: Path) -> None:
    try:
        size = target.stat().st_size
    except OSError as exc:
        raise OLESafetyError(f"cannot stat Office input: {exc}") from exc
    if size <= 0:
        raise OLESafetyError("Office input is empty")
    if size > ole_scanner.MAX_OFFICE_BYTES:
        raise OLESafetyError(
            f"Office size {size} exceeds safety limit {ole_scanner.MAX_OFFICE_BYTES}"
        )

    try:
        with target.open("rb") as source:
            is_openxml = source.read(4).startswith(_ZIPS)
    except OSError as exc:
        raise OLESafetyError(f"cannot inspect Office input: {exc}") from exc
    if not is_openxml:
        return

    try:
        with zipfile.ZipFile(target) as archive:
            members = archive.infolist()
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile) as exc:
        raise OLESafetyError(f"invalid OpenXML ZIP container: {exc}") from exc
    if len(members) > ole_scanner.MAX_OPENXML_MEMBERS:
        raise OLESafetyError(
            f"OpenXML member count {len(members)} exceeds safety limit "
            f"{ole_scanner.MAX_OPENXML_MEMBERS}"
        )
    total_uncompressed = sum(member.file_size for member in members)
    if total_uncompressed > ole_scanner.MAX_OPENXML_UNCOMPRESSED_BYTES:
        raise OLESafetyError(
            f"OpenXML expanded size {total_uncompressed} exceeds safety limit "
            f"{ole_scanner.MAX_OPENXML_UNCOMPRESSED_BYTES}"
        )


def _outcome(function, path: Path) -> str:
    try:
        function(path)
    except OLESafetyError as exc:
        return f"{type(exc).__name__}: {exc}"
    return "ok"


class OfficeContainerEquivalenceTests(unittest.TestCase):
    def test_container_gate_matches_frozen_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            package = root / "real.docx"
            with zipfile.ZipFile(package, "w") as archive:
                archive.writestr("word/document.xml", "<w:document/>")
            paths = [package]
            for index, data in enumerate(corpus()):
                path = root / f"office{index}{('.doc', '.xlsm', '.txt')[index % 3]}"
                path.write_bytes(data)
                paths.append(path)
            for path in paths:
                with self.subTest(path=path.name):
                    self.assertIs(
                        _has_office_container_magic(path), _baseline_has_office_container_magic(path)
                    )
                    if path.stat().st_size:
                        self.assertEqual(
                            _outcome(_validate_office_size, path),
                            _outcome(_baseline_validate_office_size, path),
                        )

    def test_size_and_zip_bomb_limits_match_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            package = root / "many.docx"
            with zipfile.ZipFile(package, "w") as archive:
                for index in range(3):
                    archive.writestr(f"part{index}.xml", "x" * 100)
            ole = root / "a.doc"
            ole.write_bytes(_OLE + b"\x00" * 32)
            limits = (
                ("MAX_OPENXML_MEMBERS", 2),
                ("MAX_OPENXML_UNCOMPRESSED_BYTES", 250),
                ("MAX_OFFICE_BYTES", 16),
            )
            for name, value in limits:
                with self.subTest(limit=name), patch.object(ole_scanner, name, value):
                    for path in (package, ole):
                        self.assertEqual(
                            _outcome(_validate_office_size, path),
                            _outcome(_baseline_validate_office_size, path),
                        )
                    self.assertNotEqual(_outcome(_validate_office_size, package), "ok")
            missing = root / "missing.doc"
            self.assertEqual(
                _outcome(_validate_office_size, missing),
                _outcome(_baseline_validate_office_size, missing),
            )

    def test_fallbacks_are_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            target = root / "a.doc"
            target.write_bytes(_OLE + b"\x00" * 8)
            link = root / "link.doc"
            os.symlink(target, link)
            self.assertTrue(_has_office_container_magic(target))
            for path in (link, root, root / "missing.doc"):
                with self.subTest(path=path.name):
                    self.assertFalse(_has_office_container_magic(path))
            empty = root / "empty.doc"
            empty.write_bytes(b"")
            self.assertFalse(_has_office_container_magic(empty))
            with self.assertRaisesRegex(OLESafetyError, "empty"):
                _validate_office_size(empty)


if __name__ == "__main__":
    unittest.main()
