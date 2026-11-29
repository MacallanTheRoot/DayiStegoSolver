"""T2.6: embedded-content kinds in OpenXML/RTF analysis keep their labels.

``_baseline_magic_kind`` is a frozen copy of ``openxml._magic_kind`` at
f15429f (text fallback shared). Embedded ZIP still needs ``PK 03 04``;
MZ, ELF and ``#!`` share the ``EXECUTABLE`` label.
"""
import unittest

from dayi.document import openxml
from dayi.document.openxml import _magic_kind
from dayi.text_stego import detect_text_bytes
from tests._detection_corpus import corpus

_BASELINE_IMAGES = {
    b"\x89PNG\r\n\x1a\n": "PNG",
    b"\xff\xd8\xff": "JPEG",
    b"BM": "BMP",
    b"GIF87a": "GIF",
    b"GIF89a": "GIF",
}


def _baseline_magic_kind(data: bytes) -> str:
    for magic, kind in _BASELINE_IMAGES.items():
        if data.startswith(magic):
            return kind
    if data.startswith(b"PK\x03\x04"):
        return "ZIP"
    if data.startswith(b"%PDF-"):
        return "PDF"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "OLE"
    if data.startswith((b"MZ", b"\x7fELF", b"#!")):
        return "EXECUTABLE"
    detected = detect_text_bytes(data)
    return "TEXT" if detected.classification == "probable-text" else "BINARY"


class EmbeddedKindEquivalenceTests(unittest.TestCase):
    def test_matches_frozen_baseline_on_corpus(self) -> None:
        texts = (
            "plain embedded words with enough letters".encode("utf-8"),
            "Türkçe gömülü metin içeriği".encode("utf-16"),
            b"PK\x05\x06" + b"words " * 20,
            b"{\\rtf1 nested rtf}",
            b"  {\\RTF1 nested rtf}",
        )
        for data in corpus() + texts + tuple(item + b"letters and words " * 4 for item in corpus()[::5]):
            result = _magic_kind(data)
            self.assertEqual(result, _baseline_magic_kind(data), data[:24])
            self.assertIs(type(result), str)

    def test_image_label_set_for_embedded_media_is_unchanged(self) -> None:
        self.assertEqual(set(openxml._IMAGE_KINDS), set(_BASELINE_IMAGES.values()))


if __name__ == "__main__":
    unittest.main()
