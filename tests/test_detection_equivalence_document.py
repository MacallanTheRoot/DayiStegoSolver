"""T2.6: document detection keeps its OLE -> RTF -> ZIP precedence.

``_baseline_detect_document_type`` is a frozen copy of the f15429f function
(the unchanged ZIP container helpers are shared). Header classification now
uses individual central signatures, so ``\\n\\r\\r\\n{\\rtf`` stays RTF even
though ``detect_format`` reports PCAPNG for it.
"""
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from dayi import filetype
from dayi.document import detect
from dayi.document.detect import DocumentType, detect_document_type
from tests._detection_corpus import corpus


def _baseline_detect_document_type(path: Path) -> DocumentType:
    if path.is_symlink() or not path.is_file():
        return DocumentType.NOT_DOCUMENT
    try:
        size = path.stat().st_size
        with path.open("rb") as source:
            header = source.read(16)
    except OSError:
        return DocumentType.INVALID_DOCUMENT
    if size <= 0:
        return DocumentType.NOT_DOCUMENT
    if header.startswith(bytes.fromhex("D0CF11E0A1B11AE1")):
        return DocumentType.OLE_DOCUMENT
    if header.lstrip().lower().startswith(b"{\\rtf"):
        return DocumentType.RTF
    if not header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return DocumentType.NOT_DOCUMENT
    if size > detect.MAX_PACKAGE_BYTES:
        return DocumentType.INVALID_DOCUMENT
    try:
        with zipfile.ZipFile(path) as archive:
            members = detect.validate_zip_members(archive)
            names = {member.filename for member in members}
            content_types = detect._read_content_types(archive)
            odf_mimetype = detect._read_odf_mimetype(archive)
    except Exception:
        return DocumentType.INVALID_DOCUMENT
    if odf_mimetype:
        mapped = detect.ODF_TYPES.get(odf_mimetype)
        if mapped is not None:
            return DocumentType(mapped)
        if odf_mimetype.startswith("application/vnd.oasis.opendocument."):
            return DocumentType.OPENDOCUMENT_GENERIC
        return DocumentType.INVALID_DOCUMENT
    if content_types is None or "_rels/.rels" not in names:
        return DocumentType.NOT_DOCUMENT
    if detect.DOCM_MAIN_TYPE in content_types or "word/vbaProject.bin" in names:
        return DocumentType.DOCM
    if detect.DOCX_MAIN_TYPE in content_types and "word/document.xml" in names:
        return DocumentType.DOCX
    if detect.XLSM_MAIN_TYPE in content_types or "xl/vbaProject.bin" in names:
        return DocumentType.XLSM
    if detect.XLSX_MAIN_TYPE in content_types and "xl/workbook.xml" in names:
        return DocumentType.XLSX
    if detect.PPTM_MAIN_TYPE in content_types or "ppt/vbaProject.bin" in names:
        return DocumentType.PPTM
    if detect.PPTX_MAIN_TYPE in content_types and "ppt/presentation.xml" in names:
        return DocumentType.PPTX
    return DocumentType.OPENXML_GENERIC


def _package(path: Path, members: dict[str, str]) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return path


def _packages(root: Path) -> list[Path]:
    types = '<Types><Override ContentType="{}"/></Types>'
    return [
        _package(root / "a.docx", {"[Content_Types].xml": types.format(detect.DOCX_MAIN_TYPE),
                                   "_rels/.rels": "<r/>", "word/document.xml": "<d/>"}),
        _package(root / "b.xlsx", {"[Content_Types].xml": types.format(detect.XLSX_MAIN_TYPE),
                                   "_rels/.rels": "<r/>", "xl/workbook.xml": "<w/>"}),
        _package(root / "c.pptm", {"[Content_Types].xml": types.format(detect.PPTM_MAIN_TYPE),
                                   "_rels/.rels": "<r/>"}),
        _package(root / "d.odt", {"mimetype": "application/vnd.oasis.opendocument.text"}),
        _package(root / "e.odx", {"mimetype": "application/vnd.oasis.opendocument.chart"}),
        _package(root / "f.zip", {"readme.txt": "plain archive"}),
        _package(root / "g.bin", {"[Content_Types].xml": "<Types/>", "_rels/.rels": "<r/>"}),
    ]


class DocumentDetectionEquivalenceTests(unittest.TestCase):
    def test_public_constants_equal_the_central_signatures(self) -> None:
        def values(file_format: filetype.FileFormat) -> tuple[bytes, ...]:
            return filetype.signature_for(file_format).fields[0][1]

        self.assertEqual(values(filetype.FileFormat.OLE), (detect.OLE_MAGIC,))
        self.assertEqual(values(filetype.FileFormat.ZIP), detect.ZIP_MAGICS)
        self.assertEqual(values(filetype.FileFormat.RTF), (detect.RTF_MAGIC,))
        self.assertTrue(filetype.signature_for(filetype.FileFormat.RTF).lenient)
        with self.assertRaises(KeyError):
            filetype.signature_for(filetype.FileFormat.UNKNOWN)

    def test_matches_frozen_baseline_on_corpus_and_packages(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            paths = _packages(root)
            for index, data in enumerate(corpus()):
                path = root / f"doc{index}{('.docx', '.rtf', '.txt')[index % 3]}"
                path.write_bytes(data)
                paths.append(path)
            for path in paths:
                result = detect_document_type(path)
                self.assertIsInstance(result, DocumentType)
                self.assertIs(result, _baseline_detect_document_type(path), path.read_bytes()[:24])

    def test_rtf_keeps_precedence_over_pcapng_whitespace(self) -> None:
        header = b"\x0a\x0d\x0d\x0a{\\rtf1"
        self.assertIs(filetype.detect_format(header), filetype.FileFormat.PCAPNG)
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "capture.pcapng"
            path.write_bytes(header + b" text}")
            self.assertIs(detect_document_type(path), DocumentType.RTF)

    def test_fallbacks_match_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            empty = root / "empty.docx"
            empty.write_bytes(b"")
            target = _packages(root)[0]
            link = root / "link.docx"
            os.symlink(target, link)
            for path in (empty, link, root, root / "missing.docx"):
                with self.subTest(path=path.name):
                    self.assertIs(detect_document_type(path), _baseline_detect_document_type(path))
            with patch.object(detect, "MAX_PACKAGE_BYTES", 8):
                self.assertIs(detect_document_type(target), DocumentType.INVALID_DOCUMENT)
                self.assertIs(_baseline_detect_document_type(target), DocumentType.INVALID_DOCUMENT)


if __name__ == "__main__":
    unittest.main()
