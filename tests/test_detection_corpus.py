import unittest

from dayi.filetype import FileFormat, detect_format
from tests._detection_corpus import EDGE_CASES, corpus, signature_samples


class DetectionCorpusTests(unittest.TestCase):
    def test_corpus_is_deterministic_and_reaches_every_format(self) -> None:
        items = corpus()
        self.assertEqual(items, corpus())
        self.assertEqual(len(items), len(set(items)))
        self.assertEqual({detect_format(item) for item in items}, set(FileFormat))
        for sample in signature_samples() + EDGE_CASES:
            self.assertIn(sample, items)


if __name__ == "__main__":
    unittest.main()
