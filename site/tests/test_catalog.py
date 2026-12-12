from pathlib import Path
import subprocess
import sys
import unittest


class SiteCatalogTests(unittest.TestCase):
    def test_catalog_matches_registry(self):
        root = Path(__file__).resolve().parents[2]
        result = subprocess.run(
            [sys.executable, "scripts/build_site_catalog.py", "--check"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
