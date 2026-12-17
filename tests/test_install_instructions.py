import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LATEST = "https://github.com/MacallanTheRoot/DayiStegoSolver/releases/latest"
TAG_LINK = re.compile(r"/releases/tag/v(\d+\.\d+\.\d+)")
ARCHIVE_NAME = re.compile(r"dayi_stego_solver-(\d+\.\d+\.\d+)(?:-py3-none-any\.whl|\.tar\.gz)")
WHEEL_FROM_MANIFEST = "wheel=$(awk '$2 ~ /\\.whl$/ { print $2 }' SHA256SUMS)"
SDIST_FROM_MANIFEST = "sdist=$(awk '$2 ~ /\\.tar\\.gz$/ { print $2 }' SHA256SUMS)"


def _sections(text: str, english: str, turkish: str) -> dict[str, str]:
    start_en = text.index(english)
    start_tr = text.index(turkish)
    if start_en < start_tr:
        return {"en": text[start_en:start_tr], "tr": text[start_tr:]}
    return {"en": text[start_en:], "tr": text[start_tr:start_en]}


class LatestReleaseInstallTests(unittest.TestCase):
    """Instructions that download from releases/latest must not name a version."""

    def _check(self, path: str, english: str, turkish: str, command: str, install: str) -> None:
        text = (ROOT / path).read_text(encoding="utf-8")
        for lang, section in _sections(text, english, turkish).items():
            with self.subTest(path=path, lang=lang):
                self.assertIn(LATEST, section)
                self.assertIsNone(ARCHIVE_NAME.search(section))
                self.assertIn(command, section)
                self.assertIn(install, section)
                verify = section.index("sha256sum --check --strict SHA256SUMS")
                self.assertLess(verify, section.index(command))

    def test_readme_installs_the_verified_wheel(self) -> None:
        self._check(
            "README.md",
            "### Installation",
            "### Kurulum",
            WHEEL_FROM_MANIFEST,
            'python -m pip install "./$wheel"',
        )

    def test_installation_guide_installs_the_verified_sdist(self) -> None:
        self._check(
            "docs/INSTALLATION.md",
            "## English",
            "## Turkish",
            SDIST_FROM_MANIFEST,
            'python -m pip install "./$sdist"',
        )


class SiteInstallLinkTests(unittest.TestCase):
    def test_archive_names_match_the_linked_release(self) -> None:
        for page in ("site/index.html", "site/en.html"):
            text = (ROOT / page).read_text(encoding="utf-8")
            with self.subTest(page=page):
                install = text[text.index('id="install"'):]
                install = install[: install.index("</section>")]
                release_panel = install[install.index('data-install-panel="release"'):]
                release_code = re.search(r"<code>(.*?)</code>", release_panel.split("</div>", 1)[0], re.S)
                self.assertIsNotNone(release_code, "release panel must contain an install command")
                tags = set(TAG_LINK.findall(install))
                names = set(ARCHIVE_NAME.findall(release_code[1]))
                self.assertEqual(len(tags), 1)
                self.assertNotIn(LATEST, install)
                self.assertTrue(names)
                self.assertEqual(names, tags)
                tab = re.search(r'data-install-tab="release"[^>]*>\s*v(\d+\.\d+\.\d+)\b', install)
                self.assertIsNotNone(tab, "release tab must display the published version")
                self.assertEqual({tab[1]}, tags)
                self.assertEqual(set(TAG_LINK.findall(text)), tags)

    def test_published_features_are_not_labelled_main_only(self) -> None:
        for page in ("site/index.html", "site/en.html"):
            text = (ROOT / page).read_text(encoding="utf-8")
            for label in ("main only", "Current main only", "yalnız main", "Yalnız güncel main"):
                with self.subTest(page=page, label=label):
                    self.assertFalse(label in text, f"{page} still says {label!r}")


if __name__ == "__main__":
    unittest.main()
