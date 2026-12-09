import re
import unittest
from pathlib import Path

from dayi import __version__
from dayi.plugin_inspector import inspect_plugins


class OCRQRDocumentationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.guide = Path("docs", "ANALYSIS.md").read_text(encoding="utf-8")
        cls.semantic = " ".join(cls.guide.casefold().split())
        cls.changelog = Path("CHANGELOG.md").read_text(encoding="utf-8")

    def test_ocr_cli_and_limits_are_documented(self) -> None:
        for value in (
            "--ocr-lang", "--ocr-exhaustive", "20 source images", "20 variants",
            "30 invocations per image", "200 OCR invocations", "1 MiB", "8 MiB",
            "64 MiB", "50 million", "--timeout 60",
        ):
            self.assertIn(value, self.guide)
        self.assertRegex(self.guide, re.compile(r"15\s+seconds"))
        self.assertIn("ocr remains heuristic", self.semantic)
        self.assertIn("ocr heuristic bir analizdir", self.semantic)

    def test_qr_backends_passive_policy_and_plugin_count_are_documented(self) -> None:
        for value in ("OpenCV", "pyzbar", "zbarimg"):
            self.assertIn(value, self.guide)
        for behavior in ("never opened", "fetched", "executed"):
            self.assertIn(behavior, self.semantic)
        self.assertIn("qr_scanner", self.changelog)

    def test_documented_plugin_counts_match_the_registry(self) -> None:
        report = inspect_plugins()
        concurrent_count = sum(
            plugin.phase == "CONCURRENT" for plugin in report.plugins
        )

        self.assertEqual(report.plugin_count, 22)
        self.assertEqual(concurrent_count, 12)
        self.assertRegex(
            self.semantic,
            rf"\b{report.plugin_count}\s+registered plugins\b",
        )
        self.assertRegex(
            self.semantic,
            rf"\b{concurrent_count}\s+(?:concurrent phase operations|concurrent plugins)\b",
        )
        self.assertRegex(
            self.semantic,
            rf"\b{report.plugin_count}\s+kayıtlı plugin\b",
        )
        self.assertRegex(
            self.semantic,
            rf"\b{concurrent_count}\s+(?:concurrent aşama işlemi|concurrent plugin)\b",
        )

    def test_release_status_and_version_are_current(self) -> None:
        self.assertIn("## [4.5.2] - 2026-11-26", self.changelog)
        release = self.changelog.split("## [4.5.2]", 1)[1].split("## [4.5.1]", 1)[0]
        self.assertNotIn("release candidate", release.lower())
        self.assertNotIn("Tagging and publication remain", release)
        self.assertIn(
            "[4.5.2]: https://github.com/MacallanTheRoot/DayiStegoSolver/compare/v4.5.1...v4.5.2",
            self.changelog,
        )
        self.assertIn(
            "[Unreleased]: https://github.com/MacallanTheRoot/DayiStegoSolver/compare/v4.5.2...HEAD",
            self.changelog,
        )
        self.assertEqual(Path("dayi/__init__.py").read_text(encoding="utf-8").count(__version__), 1)


if __name__ == "__main__":
    unittest.main()
