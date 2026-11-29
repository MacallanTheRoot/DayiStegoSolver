"""T2.6: ``get_file_type`` keeps its contract after moving to ``dayi.filetype``.

``_baseline_get_file_type`` is a frozen copy of the implementation at
f15429f; the migrated function must return the identical ``FileType`` member
for every corpus input, text variant, misleading suffix and unreadable path.
"""
import tempfile
import unittest
from pathlib import Path

from dayi.tools import _base
from dayi.tools._base import FileType, get_file_type
from tests._detection_corpus import corpus


def _baseline_looks_like_utf8_text(data: bytes) -> bool:
    if not data or b"\x00" in data:
        return False
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return False
    if not text:
        return False
    printable = sum(character in "\n\r\t" or character.isprintable() for character in text)
    return printable / len(text) >= 0.85


def _baseline_get_file_type(path: Path) -> FileType:
    try:
        with path.open("rb") as source:
            header = source.read(4 * 1024)
    except OSError:
        return FileType.UNKNOWN
    if header[:3] == b"\xff\xd8\xff":
        return FileType.JPEG
    if header[:8] == b"\x89PNG\r\n\x1a\n":
        return FileType.PNG
    if header[:2] == b"BM":
        return FileType.BMP
    if header[:4] == b"RIFF" and header[8:12] == b"WAVE":
        return FileType.WAV
    if header[:4] == b"PK\x03\x04":
        return FileType.ZIP
    if _baseline_looks_like_utf8_text(header):
        return FileType.TEXT
    return FileType.UNKNOWN


def _text_variants() -> tuple[bytes, ...]:
    euro = "€".encode("utf-8")
    return (
        b"a" * 4095 + b"\x00",
        b"a" * 4096 + b"\x00",
        b"a" * 4097,
        b"a" * 4095 + euro,  # multi-byte character split by the 4096-byte window
        b"a" * 4094 + euro,
        b"PK\x05\x06" + b"text after an empty-archive marker " * 8,
        b"PK\x07\x08" + b"text after a spanned-archive marker " * 8,
        b"GIF89a plain words follow " * 4,
        b"\x89PNG plain words follow " * 4,
        b"\x1f\x8b" + b"x" * 64,
        b"\x00" + b"x" * 64,
        b"\x01\x02\x03 mostly text but with controls \x04\x05\x06\x07\x08",
    )


class GetFileTypeEquivalenceTests(unittest.TestCase):
    def test_contract_constants_are_unchanged(self) -> None:
        self.assertEqual(_base._MAGIC_READ_BYTES, 4096)
        self.assertEqual(
            [member.value for member in FileType],
            ["JPEG", "PNG", "BMP", "WAV", "ZIP", "TEXT", "UNKNOWN"],
        )

    def test_matches_frozen_baseline_on_corpus_and_text_variants(self) -> None:
        inputs = corpus() + _text_variants() + tuple(item + b"a" * 5000 for item in corpus()[:400])
        suffixes = (".bin", ".png", ".jpg", ".zip", ".txt", "")
        with tempfile.TemporaryDirectory() as tmpdir:
            for index, data in enumerate(inputs):
                path = Path(tmpdir) / f"input{index}{suffixes[index % len(suffixes)]}"
                path.write_bytes(data)
                result = get_file_type(path)
                self.assertIsInstance(result, FileType)
                self.assertIs(result, _baseline_get_file_type(path), (index, data[:24]))

    def test_zip_contract_is_local_file_header_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            for magic, expected in (
                (b"PK\x03\x04", FileType.ZIP),
                (b"PK\x05\x06", FileType.UNKNOWN),
                (b"PK\x07\x08", FileType.UNKNOWN),
            ):
                path = Path(tmpdir) / "archive.zip"
                path.write_bytes(magic + b"\x00" * 18)
                with self.subTest(magic=magic):
                    self.assertIs(get_file_type(path), expected)

    def test_unreadable_paths_are_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            for path in (root, root / "missing.png"):
                with self.subTest(path=path.name):
                    self.assertIs(get_file_type(path), FileType.UNKNOWN)
                    self.assertIs(_baseline_get_file_type(path), FileType.UNKNOWN)


if __name__ == "__main__":
    unittest.main()
