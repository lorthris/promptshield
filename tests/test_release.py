"""The published pages and the customer archive carry the version of the package."""

import runpy
import shutil
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

from promptshield import __version__

ROOT = Path(__file__).resolve().parent.parent


class TestRelease(unittest.TestCase):
    def test_pages_show_the_package_version(self):
        for page in ("docs/index.html", "web/index.html"):
            with self.subTest(page=page):
                text = (ROOT / page).read_text(encoding="utf-8")
                self.assertIn(f'<span class="version-tag">v{__version__} Suite</span>', text)

    def test_customer_archive_carries_the_package_version(self):
        with tempfile.TemporaryDirectory() as folder:
            copy = Path(folder)
            for name in ("promptshield", "web", "distribution"):
                shutil.copytree(
                    ROOT / name, copy / name, ignore=shutil.ignore_patterns("__pycache__")
                )
            script = runpy.run_path(str(copy / "distribution" / "dist_package.py"))
            archive = script["build_distribution"]()
            self.assertEqual(archive.name, f"PromptShield-Pro-v{__version__}.zip")
            with ZipFile(archive) as package:
                setup = package.read(f"{archive.stem}/setup.py").decode()
        compile(setup, "setup.py", "exec")
        self.assertIn(f'version="{__version__}",', setup)
