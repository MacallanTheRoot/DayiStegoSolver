"""T2.6: the PCAP scanner's capture gate keeps its contract.

``_has_pcap_magic`` accepts classic PCAP (both byte orders and resolutions)
and PCAPNG, exactly as the frozen f15429f copy does. The payload carver
keeps its own table (4-byte PNG prefix, lowercase filename labels).
"""
import os
import tempfile
import unittest
from pathlib import Path

from dayi.tools.pcap_scanner import _carvable_magic, _has_pcap_magic
from tests._detection_corpus import corpus

_BASELINE_MAGICS = frozenset(
    {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"}
)


def _baseline_has_pcap_magic(target: Path) -> bool:
    if target.is_symlink() or not target.is_file():
        return False
    try:
        with target.open("rb") as source:
            magic = source.read(4)
    except OSError:
        return False
    return magic in _BASELINE_MAGICS


class PcapMagicEquivalenceTests(unittest.TestCase):
    def test_matches_frozen_baseline_on_corpus_and_fallbacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            paths = []
            for index, data in enumerate(corpus()):
                path = root / f"cap{index}{('.pcap', '.pcapng', '.txt')[index % 3]}"
                path.write_bytes(data)
                paths.append(path)
            target = root / "real.pcap"
            target.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
            link = root / "link.pcap"
            os.symlink(target, link)
            paths += [target, link, root, root / "missing.pcap"]
            for path in paths:
                with self.subTest(path=path.name):
                    self.assertIs(_has_pcap_magic(path), _baseline_has_pcap_magic(path))

    def test_carver_keeps_its_prefix_and_lowercase_labels(self) -> None:
        cases = (
            (b"\x89PNG", "png"),
            (b"\x89PNG\r\n\x1a\n", "png"),
            (b"\xff\xd8\xff\xe0", "jpeg"),
            (b"PK\x03\x04", "zip"),
            (b"PK\x05\x06", None),
            (b"%PDF-1.4", "pdf"),
            (b"GIF89a", None),
            (b"\x89PN", None),
        )
        for payload, expected in cases:
            with self.subTest(payload=payload):
                self.assertEqual(_carvable_magic(payload), expected)


if __name__ == "__main__":
    unittest.main()
