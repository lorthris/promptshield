"""The shop command never leaves a buyer without a good file."""

import contextlib
import io
import json
import runpy
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "distribution" / "gumroad" / "publish.py"
READ_ONLY = {("variants", "list"), ("products", "view"), ("products", "content", "get")}


def embed(name):
    return {"type": "fileEmbed", "attrs": {"id": name}}


class Shop:
    """The answers of the `gumroad` CLI for one product with a Solo and a Team choice."""

    def __init__(self):
        self.files = {"old": b"old archive"}
        self.pages = {name: [{"description": {"content": [embed("old")]}}] for name in ("s", "t")}
        self.names = {"s": "Solo", "t": "Team"}
        self.texts = {"description": "", "custom_summary": ""}
        self.arrives = lambda content: content
        self.changes = []

    def gumroad(self, *arguments):
        option = dict(zip(arguments, arguments[1:]))
        if arguments[:2] not in READ_ONLY and arguments[:3] not in READ_ONLY:
            self.changes.append(arguments[:3])
        if arguments[:2] == ("variants", "list"):
            return {"variants": [{"id": k, "name": v} for k, v in self.names.items()]}
        if arguments[:2] == ("variants", "update"):
            name = f"new-{arguments[2]}"
            self.files[name] = self.arrives(Path(option["--file"]).read_bytes())
            self.pages[arguments[2]][0]["description"]["content"].append(embed(name))
        if arguments[:3] == ("products", "content", "get"):
            return json.loads(json.dumps(self.pages[option["--variant"]]))
        if arguments[:3] == ("products", "content", "set"):
            pages = json.loads(Path(arguments[4]).read_text(encoding="utf-8"))
            self.pages[option["--variant"]] = pages
        if arguments[:2] == ("products", "update"):
            self.texts["description"] = option["--description"]
            self.texts["custom_summary"] = option["--custom-summary"]
        files = [{"id": name, "url": name} for name in self.files]
        return {
            "product": {**self.texts, "files": files, "published": True, "formatted_price": "$1"}
        }

    def held(self):
        """The files on the page of each choice."""
        return {
            name: [
                self.files[node["attrs"]["id"]]
                for node in pages[0]["description"]["content"]
                if node["type"] == "fileEmbed"
            ]
            for name, pages in self.pages.items()
        }


class TestPublish(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.archive = Path(folder.name) / "PromptShield-v9.zip"
        self.archive.write_bytes(b"new archive")
        self.shop = Shop()

    def publish(self, apply=True):
        script = runpy.run_path(str(SCRIPT))
        function = script["publish_product"]
        function.__globals__["gumroad"] = self.shop.gumroad
        function.__globals__["download"] = self.shop.files.__getitem__
        with contextlib.redirect_stdout(io.StringIO()) as output:
            function("pro", self.archive, apply)
        return output.getvalue()

    def test_the_new_archive_replaces_the_old_one(self):
        output = self.publish()
        self.assertEqual(self.shop.held(), {"s": [b"new archive"], "t": [b"new archive"]})
        self.assertIn("texts as in the repository", output)

    def test_the_plan_changes_nothing(self):
        self.assertIn("does not hold", self.publish(apply=False))
        self.assertEqual(self.shop.changes, [])

    def test_a_damaged_upload_leaves_the_old_archive_on_the_page(self):
        self.shop.arrives = lambda content: content[:3]
        with self.assertRaisesRegex(SystemExit, "did not arrive"):
            self.publish()
        self.assertIn(b"old archive", self.shop.held()["s"])

    def test_a_page_changed_by_hand_stops_the_command_before_any_change(self):
        group = {"type": "fileEmbedGroup", "content": [embed("old")]}
        for pages in (
            [{"description": {"content": [group]}}],
            self.shop.pages["s"] * 2,
        ):
            with self.subTest(pages=len(pages)):
                self.shop.pages["s"] = pages
                with self.assertRaisesRegex(SystemExit, "more than files and text"):
                    self.publish()
                self.assertEqual(self.shop.changes, [])

    def test_a_missing_choice_stops_the_command_before_any_change(self):
        del self.shop.names["t"]
        with self.assertRaisesRegex(SystemExit, "one Solo and one Team"):
            self.publish()
        self.assertEqual(self.shop.changes, [])


if __name__ == "__main__":
    unittest.main()
