"""T2.6: image magic detection keeps its labels and subset.

``_baseline_detect_image_magic_bytes`` is a frozen copy of the f15429f
implementation; the migrated function must return the same ``ImageKind``
literal (or ``None``) for every corpus input.
"""
import tempfile
import unittest
from pathlib import Path
from typing import get_args

from dayi.image_analysis import ImageKind, detect_image_magic, detect_image_magic_bytes
from tests._detection_corpus import corpus


def _baseline_detect_image_magic_bytes(header: bytes) -> str | None:
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if header.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if header.startswith(b"BM"):
        return "BMP"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "GIF"
    if header.startswith((b"II*\x00", b"MM\x00*")):
        return "TIFF"
    if header.startswith(b"RIFF") and header[8:12] == b"WEBP":
        return "WEBP"
    if len(header) >= 3 and header[:2] in {
        b"P1", b"P2", b"P3", b"P4", b"P5", b"P6"
    } and header[2:3] in b" \t\r\n":
        return "PNM"
    return None


class ImageMagicEquivalenceTests(unittest.TestCase):
    def test_label_vocabulary_is_unchanged(self) -> None:
        self.assertEqual(get_args(ImageKind), ("PNG", "JPEG", "BMP", "GIF", "TIFF", "WEBP", "PNM"))

    def test_matches_frozen_baseline_on_corpus(self) -> None:
        for data in corpus():
            result = detect_image_magic_bytes(data[:16])
            self.assertEqual(result, _baseline_detect_image_magic_bytes(data[:16]), data[:24])
            self.assertTrue(result is None or type(result) is str, repr(result))

    def test_path_wrapper_matches_baseline_and_ignores_suffix(self) -> None:
        suffixes = (".png", ".jpg", ".txt", "")
        with tempfile.TemporaryDirectory() as tmpdir:
            for index, data in enumerate(corpus()[::2]):
                path = Path(tmpdir) / f"image{index}{suffixes[index % len(suffixes)]}"
                path.write_bytes(data)
                self.assertEqual(detect_image_magic(path), _baseline_detect_image_magic_bytes(data[:16]))
            self.assertIsNone(detect_image_magic(Path(tmpdir)))
            self.assertIsNone(detect_image_magic(Path(tmpdir) / "missing.png"))


if __name__ == "__main__":
    unittest.main()
