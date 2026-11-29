"""T2.6: extraction evidence keeps its signature subset and strength.

``_baseline_known_magic`` is a frozen copy of ``dayi.extraction._known_magic``
at f15429f. Only those signatures count as strong (``known_magic``) evidence;
weaker signatures from the central table must not raise confidence.
"""
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dayi import extraction
from dayi.extraction import _known_magic, validate_extracted_payload
from tests._detection_corpus import corpus

_FLAG = re.compile(r"flag\{[^}]{1,64}\}")


def _baseline_known_magic(data: bytes) -> str | None:
    signatures = (
        (b"\xff\xd8\xff", "JPEG"),
        (b"\x89PNG\r\n\x1a\n", "PNG"),
        (b"BM", "BMP"),
        (b"PK\x03\x04", "ZIP"),
        (b"PK\x05\x06", "ZIP"),
        (b"%PDF-", "PDF"),
        (b"GIF87a", "GIF"),
        (b"GIF89a", "GIF"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE"),
        (b"\x1f\x8b", "GZIP"),
        (b"Rar!\x1a\x07", "RAR"),
        (b"7z\xbc\xaf\x27\x1c", "7ZIP"),
    )
    if data.startswith(b"RIFF") and data[8:12] == b"WAVE":
        return "WAV"
    for signature, label in signatures:
        if data.startswith(signature):
            return label
    return None


class KnownMagicEquivalenceTests(unittest.TestCase):
    def test_matches_frozen_baseline_on_corpus(self) -> None:
        for data in corpus() + tuple(item + b"\x00" * 64 for item in corpus()):
            result = _known_magic(data)
            self.assertEqual(result, _baseline_known_magic(data), data[:24])
            self.assertTrue(result is None or type(result) is str, repr(result))

    def test_weak_central_signatures_are_not_extraction_evidence(self) -> None:
        weak = (
            b"x\x01\x00\x00", b"x\x9c\x00\x00", b"x\xda\x00\x00", b"MZ\x90\x00", b"\x7fELF\x02",
            b"#!/bin/sh", b"P6 1 1 255", b"II*\x00", b"MM\x00*", b"\xd4\xc3\xb2\xa1",
            b"\x0a\x0d\x0d\x0a", b"{\\rtf1", b"PK\x07\x08", b"RIFF\x24\x00\x00\x00WEBP",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            for index, header in enumerate(weak):
                with self.subTest(header=header):
                    self.assertIsNone(_known_magic(header))
                    path = Path(tmpdir) / f"weak{index}"
                    path.write_bytes(header + bytes(range(256)) * 4)
                    evidence = validate_extracted_payload(path, _FLAG)
                    self.assertIsNone(evidence.known_magic)
                    self.assertEqual(evidence.confidence, "low")
                    self.assertFalse(evidence.verified)

    def test_evidence_matches_baseline_classification(self) -> None:
        inputs = corpus()[::3]
        with tempfile.TemporaryDirectory() as tmpdir:
            for index, data in enumerate(inputs):
                path = Path(tmpdir) / f"out{index}.txt"
                path.write_bytes(data + b" flag{x}" * (index % 2))
                current = validate_extracted_payload(path, _FLAG)
                with patch.object(extraction, "_known_magic", _baseline_known_magic):
                    expected = validate_extracted_payload(path, _FLAG)
                self.assertEqual(current, expected, data[:24])


if __name__ == "__main__":
    unittest.main()
