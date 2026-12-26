"""The published pages, packages and documents carry the version and licence of the package."""

import ast
import os
import re
import runpy
import shutil
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote
from zipfile import ZipFile

from promptshield import __version__

ROOT = Path(__file__).resolve().parent.parent
LICENCE_FILES = ("LICENSE", "NOTICE", "COMMERCIAL-LICENCE.md")


class TestRelease(unittest.TestCase):
    def test_pages_show_the_package_version(self):
        for page in ("docs/index.html", "web/index.html"):
            with self.subTest(page=page):
                text = (ROOT / page).read_text(encoding="utf-8")
                self.assertIn(f'<span class="version-tag">v{__version__}</span>', text)

    def test_customer_archive_carries_the_package_version(self):
        with tempfile.TemporaryDirectory() as folder:
            copy = Path(folder)
            for name in ("promptshield", "web", "distribution"):
                shutil.copytree(
                    ROOT / name, copy / name, ignore=shutil.ignore_patterns("__pycache__")
                )
            for name in ("README.md", "DEPLOY.md", *LICENCE_FILES):
                shutil.copy(ROOT / name, copy / name)
            script = runpy.run_path(str(copy / "distribution" / "dist_package.py"))
            archive = script["build_distribution"]()
            self.assertEqual(archive.name, f"PromptShield-v{__version__}.zip")
            first = archive.read_bytes()
            os.utime(copy / "promptshield" / "cli.py", (1e9, 1e9))
            self.assertEqual(script["build_distribution"]().read_bytes(), first)
            with ZipFile(archive) as package:
                names = set(package.namelist())
                for name in LICENCE_FILES:
                    self.assertIn(f"{archive.stem}/{name}", names)
                self.assertNotIn(f"{archive.stem}/DEPLOY.md", names)
                setup = package.read(f"{archive.stem}/setup.py").decode()
        compile(setup, "setup.py", "exec")
        self.assertIn(f'version="{__version__}",', setup)
        self.assertIn('license="PolyForm-Noncommercial-1.0.0 OR LicenseRef-', setup)

    def test_the_package_configuration_ships_the_licence_files(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        listed = ast.literal_eval(re.search(r"^license-files = (\[.*\])$", text, re.MULTILINE)[1])
        self.assertEqual(set(listed), set(LICENCE_FILES))
        for name in listed:
            self.assertTrue((ROOT / name).is_file(), name)

    def test_documents_use_no_banned_licence_words(self):
        banned = re.compile(
            r"open[ -]?sourc|open[ -]?core|licen[cs]e[ -]?key"
            # Licence activation only: "activate the virtual environment" is ordinary.
            r"|(?:licen[cs]e|product|key)[ -]?activat"
            r"|activat\w*\s+(?:(?:a|the|your)\s+)?(?:licen[cs]e|product|copy|key)",
            re.IGNORECASE,
        )
        patterns = ("*.md", "*.html", "*.yml", "*.yaml", "*.toml", "docs/*.html", "docs/*.js")
        patterns += ("web/*.html", "web/*.js", "articles/*.md", "distribution/**/*.md")
        patterns += ("distribution/**/*.html", "distribution/**/*.py")
        for path in (p for pattern in patterns for p in ROOT.glob(pattern)):
            with self.subTest(document=path.relative_to(ROOT).as_posix()):
                self.assertEqual(banned.findall(unquote(path.read_text(encoding="utf-8"))), [])
