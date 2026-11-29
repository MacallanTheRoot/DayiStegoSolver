"""T2.6: the PDF scanner's magic gate keeps its contract (frozen f15429f copy)."""
import os
import tempfile
import unittest
from pathlib import Path

from dayi.tools.pdf_scanner import _has_pdf_magic
from tests._detection_corpus import corpus


def _baseline_has_pdf_magic(target: Path) -> bool:
    if target.is_symlink() or not target.is_file():
        return False
    try:
        with target.open("rb") as source:
            return source.read(5) == b"%PDF-"
    except OSError:
        return False


class PdfMagicEquivalenceTests(unittest.TestCase):
    def test_matches_frozen_baseline_on_corpus_and_fallbacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            paths = []
            for index, data in enumerate(corpus()):
                path = root / f"doc{index}{('.pdf', '.txt')[index % 2]}"
                path.write_bytes(data)
                paths.append(path)
            link = root / "link.pdf"
            target = root / "real.pdf"
            target.write_bytes(b"%PDF-1.7\n")
            os.symlink(target, link)
            paths += [target, link, root, root / "missing.pdf"]
            for path in paths:
                with self.subTest(path=path.name):
                    self.assertIs(_has_pdf_magic(path), _baseline_has_pdf_magic(path))
            self.assertTrue(_has_pdf_magic(target))
            self.assertFalse(_has_pdf_magic(link))


if __name__ == "__main__":
    unittest.main()
