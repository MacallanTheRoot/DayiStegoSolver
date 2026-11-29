import asyncio
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dayi.tools._base import FileType, describe_file_type, get_file_type
from dayi.tools.exiv2 import run_exiv2
from dayi.tools.zsteg import run_zsteg


class ContentFormatDetectionTests(unittest.TestCase):
    def test_plain_utf8_text_is_detected_without_using_extension(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            extensionless = root / "carrier"
            misleading = root / "carrier.png"
            extensionless.write_text("ordinary UTF-8 text\nTürkçe içerik", encoding="utf-8")
            misleading.write_text("plain text with a misleading suffix", encoding="utf-8")

            self.assertEqual(get_file_type(extensionless), FileType.TEXT)
            self.assertEqual(get_file_type(misleading), FileType.TEXT)

    def test_binary_data_remains_unknown_and_magic_has_priority(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            binary = root / "binary.txt"
            png = root / "image.txt"
            binary.write_bytes(b"\x13\x37\x00\xff" * 16)
            png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"printable text" * 4)

            self.assertEqual(get_file_type(binary), FileType.UNKNOWN)
            self.assertEqual(get_file_type(png), FileType.PNG)

    def test_descriptions_do_not_duplicate_format_wording(self) -> None:
        self.assertEqual(describe_file_type(FileType.TEXT), "UTF-8 text")
        rendered = f"{describe_file_type(FileType.UNKNOWN)} formatında"
        self.assertEqual(rendered, "bilinmeyen formatında")
        self.assertNotIn("formatta formatında", rendered)

    def test_image_only_tools_skip_text_before_optional_tool_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "plain.data"
            target.write_text("plain UTF-8 text", encoding="utf-8")
            with patch("dayi.tools.exiv2.is_tool_available") as exiv2_available:
                exiv2_result = asyncio.run(
                    run_exiv2(target, re.compile(r"CTF\{.*?\}"))
                )
            with patch("dayi.tools.zsteg.is_tool_available") as zsteg_available:
                zsteg_result = asyncio.run(
                    run_zsteg(target, re.compile(r"CTF\{.*?\}"))
                )

        self.assertTrue(exiv2_result.skipped)
        self.assertIn("not applicable", exiv2_result.skip_reason)
        exiv2_available.assert_not_called()
        self.assertTrue(zsteg_result.skipped)
        self.assertIn("detected format: TEXT", zsteg_result.skip_reason)
        zsteg_available.assert_not_called()


# ---------------------------------------------------------------------------
# T2.5 — central signature table (dayi/filetype.py); no caller is migrated.
# ---------------------------------------------------------------------------

def _riff(form: bytes) -> bytes:
    return b"RIFF" + b"\x24\x00\x00\x00" + form


# (case name, minimal signature bytes, expected format value)
_SIGNATURE_CASES = (
    ("jpeg", b"\xff\xd8\xff", "JPEG"),
    ("png", b"\x89PNG\r\n\x1a\n", "PNG"),
    ("bmp", b"BM", "BMP"),
    ("gif87a", b"GIF87a", "GIF"),
    ("gif89a", b"GIF89a", "GIF"),
    ("tiff-le", b"II*\x00", "TIFF"),
    ("tiff-be", b"MM\x00*", "TIFF"),
    ("webp", _riff(b"WEBP"), "WEBP"),
    ("wav", _riff(b"WAVE"), "WAV"),
    *(
        (f"pnm-p{n}-{ord(ws)}", b"P%d" % n + ws, "PNM")
        for n in range(1, 7)
        for ws in (b" ", b"\t", b"\r", b"\n")
    ),
    ("zip-local", b"PK\x03\x04", "ZIP"),
    ("zip-empty", b"PK\x05\x06", "ZIP"),
    ("zip-spanned", b"PK\x07\x08", "ZIP"),
    ("pdf", b"%PDF-", "PDF"),
    ("ole", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE"),
    ("rtf", b"{\\rtf", "RTF"),
    ("rtf-upper", b"{\\RTF", "RTF"),
    ("rtf-leading-ws", b" \t\r\n\x0b\x0c{\\rtf", "RTF"),
    ("gzip", b"\x1f\x8b", "GZIP"),
    ("zlib-01", b"x\x01", "ZLIB"),
    ("zlib-9c", b"x\x9c", "ZLIB"),
    ("zlib-da", b"x\xda", "ZLIB"),
    ("rar4", b"Rar!\x1a\x07", "RAR"),
    ("7z", b"7z\xbc\xaf\x27\x1c", "7ZIP"),
    ("pcap-le-us", b"\xd4\xc3\xb2\xa1", "PCAP"),
    ("pcap-be-us", b"\xa1\xb2\xc3\xd4", "PCAP"),
    ("pcap-le-ns", b"\x4d\x3c\xb2\xa1", "PCAP"),
    ("pcap-be-ns", b"\xa1\xb2\x3c\x4d", "PCAP"),
    ("pcapng", b"\x0a\x0d\x0d\x0a", "PCAPNG"),
    ("mz", b"MZ", "MZ_EXECUTABLE"),
    ("elf", b"\x7fELF", "ELF"),
    ("shebang", b"#!", "SHEBANG_SCRIPT"),
)


def _padded(sample: bytes) -> bytes:
    return sample + b"\x00" * max(0, 16 - len(sample))


class CentralSignatureTableTests(unittest.TestCase):
    def setUp(self) -> None:
        from dayi import filetype

        self.ft = filetype

    def test_format_vocabulary_is_fixed(self) -> None:
        expected = {value for _, _, value in _SIGNATURE_CASES} | {"UNKNOWN"}
        self.assertEqual({item.value for item in self.ft.FileFormat}, expected)
        self.assertEqual(self.ft.FILETYPE_HEADER_BYTES, 16)

    def test_every_signature_is_detected_at_its_exact_minimum_length(self) -> None:
        for name, sample, expected in _SIGNATURE_CASES:
            with self.subTest(name):
                self.assertEqual(self.ft.detect_format(sample).value, expected)
                self.assertEqual(self.ft.detect_format(_padded(sample)).value, expected)

    def test_truncated_headers_are_unknown(self) -> None:
        for name, sample, _ in _SIGNATURE_CASES:
            for length in range(len(sample)):
                with self.subTest(name, length=length):
                    self.assertIs(
                        self.ft.detect_format(sample[:length]),
                        self.ft.FileFormat.UNKNOWN,
                    )

    def test_all_three_zip_signatures(self) -> None:
        for magic in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
            with self.subTest(magic=magic):
                self.assertIs(self.ft.detect_format(magic + b"\x14\x00"), self.ft.FileFormat.ZIP)

    def test_riff_form_type_at_offset_8_differentiates_wav_and_webp(self) -> None:
        self.assertIs(self.ft.detect_format(_riff(b"WAVE")), self.ft.FileFormat.WAV)
        self.assertIs(self.ft.detect_format(_riff(b"WEBP")), self.ft.FileFormat.WEBP)
        for header in (
            _riff(b"AVI "), _riff(b"wave"), _riff(b"WEB"), b"RIFFWAVE\x00\x00\x00\x00",
            b"RIFFWEBP", b"RIFX\x24\x00\x00\x00WAVE", b"WAVE", b"RIFF",
        ):
            with self.subTest(header=header):
                self.assertIs(self.ft.detect_format(header), self.ft.FileFormat.UNKNOWN)

    def test_similar_but_invalid_signatures_are_unknown(self) -> None:
        for header in (
            b"", b"\x89PNG\r\n\x1a\x00", b"\x89PNG", b"PK\x01\x02", b"PK\x03\x05",
            b"GIF88a", b"%PDF", b" %PDF-", b"{\\rt", b"\xef\xbb\xbf{\\rtf",
            b"P7 ", b"P6x", b"P0 ", b"\xff\xd8\x00", b"Rar!\x1a\x08", b"II*\x01",
            b"\x7fELG", b"x\x02", b"x^", b"\xd4\xc3\xb2\xa2", b"\x0a\x0d\x0d\x0b",
            b"\x00\x89PNG\r\n\x1a\n", b"ordinary UTF-8 text", b"\x13\x37\x00\xff" * 4,
            b"\x1f\x8a", b"7z\xbc\xaf\x27\x1d", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe0",
        ):
            with self.subTest(header=header):
                self.assertIs(self.ft.detect_format(header), self.ft.FileFormat.UNKNOWN)

    def test_fixed_signatures_are_disjoint_and_precedence_is_documented(self) -> None:
        for name, sample, expected in _SIGNATURE_CASES:
            with self.subTest(name):
                matching = {s.format.value for s in self.ft.SIGNATURES if s.matches(_padded(sample))}
                self.assertEqual(matching, {expected})
        # Only overlap: whitespace-tolerant RTF vs PCAPNG (whose magic is whitespace).
        ambiguous = b"\x0a\x0d\x0d\x0a{\\rtf1"
        matching = {s.format for s in self.ft.SIGNATURES if s.matches(ambiguous)}
        self.assertEqual(matching, {self.ft.FileFormat.PCAPNG, self.ft.FileFormat.RTF})
        self.assertIs(self.ft.detect_format(ambiguous), self.ft.FileFormat.PCAPNG)
        self.assertIs(self.ft.SIGNATURES[-1].format, self.ft.FileFormat.RTF)

    def test_table_contents_and_order_are_pinned(self) -> None:
        expected = (
            ("JPEG", ((0, (b"\xff\xd8\xff",)),), False),
            ("PNG", ((0, (b"\x89PNG\r\n\x1a\n",)),), False),
            ("BMP", ((0, (b"BM",)),), False),
            ("GIF", ((0, (b"GIF87a", b"GIF89a")),), False),
            ("TIFF", ((0, (b"II*\x00", b"MM\x00*")),), False),
            ("WEBP", ((0, (b"RIFF",)), (8, (b"WEBP",))), False),
            ("WAV", ((0, (b"RIFF",)), (8, (b"WAVE",))), False),
            ("PNM", ((0, (b"P1", b"P2", b"P3", b"P4", b"P5", b"P6")),
                     (2, (b" ", b"\t", b"\r", b"\n"))), False),
            ("ZIP", ((0, (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")),), False),
            ("PDF", ((0, (b"%PDF-",)),), False),
            ("OLE", ((0, (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",)),), False),
            ("GZIP", ((0, (b"\x1f\x8b",)),), False),
            ("ZLIB", ((0, (b"x\x01", b"x\x9c", b"x\xda")),), False),
            ("RAR", ((0, (b"Rar!\x1a\x07",)),), False),
            ("7ZIP", ((0, (b"7z\xbc\xaf\x27\x1c",)),), False),
            ("PCAP", ((0, (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
                           b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")),), False),
            ("PCAPNG", ((0, (b"\x0a\x0d\x0d\x0a",)),), False),
            ("MZ_EXECUTABLE", ((0, (b"MZ",)),), False),
            ("ELF", ((0, (b"\x7fELF",)),), False),
            ("SHEBANG_SCRIPT", ((0, (b"#!",)),), False),
            ("RTF", ((0, (b"{\\rtf",)),), True),
        )
        actual = tuple((s.format.value, s.fields, s.lenient) for s in self.ft.SIGNATURES)
        self.assertEqual(actual, expected)

    def test_only_rtf_tolerates_leading_whitespace(self) -> None:
        for name, sample, expected in _SIGNATURE_CASES:
            if expected == "RTF":
                continue
            for prefix in (b" ", b"\t", b"\n", b"\x0c"):
                with self.subTest(name, prefix=prefix):
                    self.assertIs(self.ft.detect_format(prefix + sample), self.ft.FileFormat.UNKNOWN)
        for header in (b"P6\x0b", b"P6\x0c", b"P6\x00"):
            with self.subTest(header=header):
                self.assertIs(self.ft.detect_format(header), self.ft.FileFormat.UNKNOWN)

    def test_bound_is_in_bytes_for_multibyte_views(self) -> None:
        import array

        spaces = array.array("I", [0x20202020] * 5)  # 20 space bytes
        view = memoryview(spaces.tobytes() + b"{\\rtf")
        wide = memoryview(array.array("I", [0x20202020] * 5 + [0x74725C7B, 0x66]))
        self.assertIs(self.ft.detect_format(view), self.ft.FileFormat.UNKNOWN)
        self.assertIs(self.ft.detect_format(wide), self.ft.FileFormat.UNKNOWN)
        self.assertFalse(self.ft.SIGNATURES[-1].matches(wide))
        png = array.array("B", b"\x89PNG\r\n\x1a\n")
        self.assertIs(self.ft.detect_format(memoryview(png)), self.ft.FileFormat.PNG)

    def test_rtf_whitespace_tolerance_is_bounded_by_the_header(self) -> None:
        self.assertIs(self.ft.detect_format(b" " * 11 + b"{\\rtf"), self.ft.FileFormat.RTF)
        self.assertIs(self.ft.detect_format(b" " * 12 + b"{\\rtf"), self.ft.FileFormat.UNKNOWN)

    def test_only_the_bounded_header_is_inspected(self) -> None:
        import tracemalloc

        big = b"\x89PNG\r\n\x1a\n" + b"\x00" * (16 * 1024 * 1024)
        tracemalloc.start()
        try:
            self.assertIs(self.ft.detect_format(big), self.ft.FileFormat.PNG)
            self.assertIs(self.ft.detect_format(memoryview(big)), self.ft.FileFormat.PNG)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 64 * 1024)
        self.assertIs(self.ft.detect_format(b"\x00" * 16 + b"\x89PNG\r\n\x1a\n"), self.ft.FileFormat.UNKNOWN)
        base = _padded(b"%PDF-")
        for tail in (b"", b"\xff" * 100, b"PK\x03\x04"):
            self.assertIs(self.ft.detect_format(base + tail), self.ft.FileFormat.PDF)
        for wrapper in (bytearray, memoryview):
            self.assertIs(self.ft.detect_format(wrapper(base)), self.ft.FileFormat.PDF)

    def test_detection_is_deterministic(self) -> None:
        for _, sample, _ in _SIGNATURE_CASES:
            results = {self.ft.detect_format(sample) for _ in range(3)}
            self.assertEqual(len(results), 1)

    def test_extension_is_never_consulted(self) -> None:
        import inspect

        self.assertEqual(list(inspect.signature(self.ft.detect_format).parameters), ["header"])
        with tempfile.TemporaryDirectory() as tmpdir:
            png_as_txt = Path(tmpdir) / "image.txt"
            text_as_png = Path(tmpdir) / "notes.png"
            png_as_txt.write_bytes(_padded(b"\x89PNG\r\n\x1a\n"))
            text_as_png.write_text("plain text", encoding="utf-8")
            for path, expected in ((png_as_txt, "PNG"), (text_as_png, "UNKNOWN")):
                with path.open("rb") as source:
                    header = source.read(self.ft.FILETYPE_HEADER_BYTES)
                self.assertEqual(self.ft.detect_format(header).value, expected)

    def test_module_is_pure(self) -> None:
        import ast

        source = Path(self.ft.__file__).read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add((node.module or "").split(".")[0])
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, {"open", "eval", "exec", "__import__"})
        self.assertLessEqual(imported, {"__future__", "dataclasses", "enum"})

    def test_ooxml_is_reported_as_zip_container_inspection_stays_in_document_detect(self) -> None:
        import zipfile

        from dayi.document import DocumentType, detect_document_type
        from dayi.document.detect import DOCX_MAIN_TYPE

        with tempfile.TemporaryDirectory() as tmpdir:
            docx = Path(tmpdir) / "plain.bin"
            with zipfile.ZipFile(docx, "w") as archive:
                archive.writestr(
                    "[Content_Types].xml",
                    f'<Types><Override ContentType="{DOCX_MAIN_TYPE}"/></Types>',
                )
                archive.writestr("_rels/.rels", "<Relationships/>")
                archive.writestr("word/document.xml", "<w:document/>")
            header = docx.read_bytes()[:16]
            self.assertIs(self.ft.detect_format(header), self.ft.FileFormat.ZIP)
            self.assertIs(detect_document_type(docx), DocumentType.DOCX)


class CentralTableCoversExistingClassifiersTests(unittest.TestCase):
    """Wherever an existing classifier names a format, the table agrees (T2.6 guard)."""

    def test_union_of_existing_signatures_is_covered(self) -> None:
        from dayi import filetype
        from dayi.document import DocumentType, detect_document_type
        from dayi.document.openxml import _magic_kind
        from dayi.extraction import _known_magic
        from dayi.image_analysis import detect_image_magic_bytes
        from dayi.tools.ole_scanner import _has_office_container_magic
        from dayi.tools.pcap_scanner import _carvable_magic, _has_pcap_magic
        from dayi.tools.pdf_scanner import _has_pdf_magic
        from dayi.tools.qr_scanner import classify_qr_payload

        executables = {"MZ_EXECUTABLE", "ELF", "SHEBANG_SCRIPT"}
        recognised: set[str] = set()
        with tempfile.TemporaryDirectory() as tmpdir:
            for name, sample, expected in _SIGNATURE_CASES:
                header = _padded(sample)
                path = Path(tmpdir) / f"{name}.bin"
                path.write_bytes(header)
                labels = {
                    "get_file_type": get_file_type(path).value,
                    "_known_magic": _known_magic(header),
                    "image": detect_image_magic_bytes(header),
                    "openxml": _magic_kind(header),
                    "carve": (_carvable_magic(header) or "").upper() or None,
                }
                with self.subTest(name):
                    central = filetype.detect_format(header).value
                    for source, label in labels.items():
                        if label in (None, "TEXT", "BINARY", "UNKNOWN"):
                            continue
                        recognised.add(label)
                        if label == "EXECUTABLE":
                            self.assertIn(central, executables, source)
                        else:
                            self.assertEqual(central, label, source)
                    if _has_pcap_magic(path):
                        self.assertIn(central, {"PCAP", "PCAPNG"})
                    if _has_pdf_magic(path):
                        self.assertEqual(central, "PDF")
                    if _has_office_container_magic(path):
                        self.assertIn(central, {"OLE", "ZIP"})
                    document = detect_document_type(path)
                    if document is DocumentType.OLE_DOCUMENT:
                        self.assertEqual(central, "OLE")
                    if document is DocumentType.RTF:
                        self.assertEqual(central, "RTF")
                    if classify_qr_payload(header) == "compressed-data":
                        self.assertIn(central, {"GZIP", "ZLIB"})
        self.assertTrue({"JPEG", "PNG", "BMP", "WAV", "ZIP", "PDF", "GIF", "OLE",
                         "GZIP", "RAR", "7ZIP", "TIFF", "WEBP", "PNM"} <= recognised)

    def test_existing_signature_constants_are_in_the_table(self) -> None:
        """Reverse direction over the signatures the callers declared at f15429f.

        The list is frozen here (module constants and function-local literals)
        so that migrating a caller and removing its private constants cannot
        weaken this check.
        """
        from dayi import filetype

        riff = b"RIFF\x24\x00\x00\x00"
        inventory = (
            # S1 get_file_type
            ("S1", b"\xff\xd8\xff", "JPEG"), ("S1", b"\x89PNG\r\n\x1a\n", "PNG"),
            ("S1", b"BM", "BMP"), ("S1", riff + b"WAVE", "WAV"), ("S1", b"PK\x03\x04", "ZIP"),
            # S2 extraction._known_magic
            ("S2", riff + b"WAVE", "WAV"), ("S2", b"\xff\xd8\xff", "JPEG"),
            ("S2", b"\x89PNG\r\n\x1a\n", "PNG"), ("S2", b"BM", "BMP"),
            ("S2", b"PK\x03\x04", "ZIP"), ("S2", b"PK\x05\x06", "ZIP"), ("S2", b"%PDF-", "PDF"),
            ("S2", b"GIF87a", "GIF"), ("S2", b"GIF89a", "GIF"),
            ("S2", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE"), ("S2", b"\x1f\x8b", "GZIP"),
            ("S2", b"Rar!\x1a\x07", "RAR"), ("S2", b"7z\xbc\xaf\x27\x1c", "7ZIP"),
            # S3 detect_image_magic_bytes
            ("S3", b"\x89PNG\r\n\x1a\n", "PNG"), ("S3", b"\xff\xd8\xff", "JPEG"), ("S3", b"BM", "BMP"),
            ("S3", b"GIF87a", "GIF"), ("S3", b"GIF89a", "GIF"), ("S3", b"II*\x00", "TIFF"),
            ("S3", b"MM\x00*", "TIFF"), ("S3", riff + b"WEBP", "WEBP"),
            *(("S3", b"P%d" % n + ws, "PNM") for n in range(1, 7) for ws in (b" ", b"\t", b"\r", b"\n")),
            # S4 detect_document_type
            ("S4", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE"), ("S4", b"{\\rtf", "RTF"),
            ("S4", b"PK\x03\x04", "ZIP"), ("S4", b"PK\x05\x06", "ZIP"), ("S4", b"PK\x07\x08", "ZIP"),
            # S5 ole_scanner
            ("S5", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE"), ("S5", b"PK\x03\x04", "ZIP"),
            ("S5", b"PK\x05\x06", "ZIP"), ("S5", b"PK\x07\x08", "ZIP"),
            # S6 pdf_scanner
            ("S6", b"%PDF-", "PDF"),
            # S7a pcap_scanner capture magic
            ("S7a", b"\xd4\xc3\xb2\xa1", "PCAP"), ("S7a", b"\xa1\xb2\xc3\xd4", "PCAP"),
            ("S7a", b"\x4d\x3c\xb2\xa1", "PCAP"), ("S7a", b"\xa1\xb2\x3c\x4d", "PCAP"),
            ("S7a", b"\x0a\x0d\x0d\x0a", "PCAPNG"),
            # S7b pcap carver; its 4-byte PNG prefix is stricter in the table (D-048).
            ("S7b", b"\x89PNG", "UNKNOWN"), ("S7b", b"\xff\xd8\xff", "JPEG"),
            ("S7b", b"PK\x03\x04", "ZIP"), ("S7b", b"%PDF-", "PDF"),
            # S8 openxml._magic_kind
            ("S8", b"\x89PNG\r\n\x1a\n", "PNG"), ("S8", b"\xff\xd8\xff", "JPEG"), ("S8", b"BM", "BMP"),
            ("S8", b"GIF87a", "GIF"), ("S8", b"GIF89a", "GIF"), ("S8", b"PK\x03\x04", "ZIP"),
            ("S8", b"%PDF-", "PDF"), ("S8", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE"),
            ("S8", b"MZ", "MZ_EXECUTABLE"), ("S8", b"\x7fELF", "ELF"), ("S8", b"#!", "SHEBANG_SCRIPT"),
            # C1/C2 qr_scanner compression triggers
            ("C1", b"\x1f\x8b", "GZIP"), ("C1", b"x\x9c", "ZLIB"), ("C1", b"x\xda", "ZLIB"),
            ("C2", b"x\x01", "ZLIB"),
        )
        for source, magic, expected in inventory:
            with self.subTest(source=source, magic=magic):
                self.assertEqual(filetype.detect_format(magic).value, expected)


if __name__ == "__main__":
    unittest.main()
