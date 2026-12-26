"""Put a release on Gumroad: the archive, the texts beside this file and the download pages.

python distribution/gumroad/publish.py            builds the archive and shows the plan
python distribution/gumroad/publish.py --apply    changes the shop

Needs the `gumroad` CLI and its token. Run it under vw-run, see AGENTS.md:
--env GUMROAD_ACCESS_TOKEN=gumroad-publisher.access_token. A licence choice keeps its id and price.
The new archive is added and checked by a download before the old one leaves the page. The purchase
email holds the text of the Receipt tab, which this CLI cannot set.
"""

import argparse
import hashlib
import json
import re
import runpy
import subprocess
import tempfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
HOOK = "To stop commits with secrets, run this inside your repository: promptshield install-hook"
CHECK = "To check a prompt, run: promptshield guard user_prompt.txt"
PRODUCTS = {
    "pro": {
        "id": "zaXXDkTlDF8tfc0hiS9WZg==",
        "category": "0mhKVRZHJN0_SATZTY0VdQ==",
        "summary": "Local secret and PII sanitiser for AI workflows. Commercial licence for one tool.",
        "steps": [HOOK],
        "covers": "Your Pro licence covers scan, redact, restore, clip, install-hook, the "
        "promptshield-scan hook, the GitHub Action, promptshield.redactor, promptshield.detector, "
        "the shared code and the web page.",
    },
    "guard": {
        "id": "QNVKWdHzs5Z7aEpufzh-_w==",
        "category": "4gx4nhKpJc5_gEWMQo2Y-g==",
        "summary": "Detects known patterns of prompt injection and jailbreaks. "
        "Commercial licence for one tool.",
        "steps": [CHECK],
        "covers": "Your Guard licence covers the guard command, the promptshield-guard hook, "
        "promptshield.guard in Python, the shared code and the web page.",
    },
    "suite": {
        "id": "fB6CTxYTu6L7cV5zW-GiKw==",
        "category": "7AjyWzjHYpoo6sbcMa5YbA==",
        "summary": "Commercial licence for both tools: the secret sanitiser and the prompt "
        "injection pattern detector.",
        "steps": [HOOK, CHECK],
        "covers": "Your Suite licence covers both tools: everything in Pro and everything in Guard.",
    },
}


def gumroad(*arguments):
    command = ["gumroad", *arguments, "--non-interactive", "--yes", "--json"]
    run = subprocess.run(  # noqa: S603
        command, stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8"
    )
    if run.returncode:
        reason = (run.stderr or run.stdout).strip()[:300]
        raise SystemExit(
            f"STOP: gumroad {' '.join(arguments[:3])}: exit {run.returncode}: {reason}"
        )
    return json.loads(run.stdout) if run.stdout.strip() else {}


def download(url):
    with urllib.request.urlopen(url, timeout=600) as answer:  # noqa: S310
        return answer.read()


def sha256(content):
    return hashlib.sha256(content).hexdigest()


def without_gaps(html):
    """Gumroad drops the white space between two tags."""
    return re.sub(r">\s+<", "><", html.strip())


def page_lines(product, team, archive_name):
    """The text under the file on a download page."""
    seat = "up to five people in one organisation" if team else "one person"
    steps = [
        f"Extract {archive_name}.",
        "Open QUICKSTART.md, or run this in the folder: python -m pip install -e .",
        *product["steps"],
    ]
    return [f"{number}. {step}" for number, step in enumerate(steps, 1)] + [
        product["covers"],
        f"This licence is for {seat}. Your Gumroad receipt is the proof. The terms are in "
        "COMMERCIAL-LICENCE.md in the download.",
        "Questions and updates: https://github.com/lorthris/promptshield",
    ]


class Choice:
    """One licence choice of a product, Solo or Team, with its own download page."""

    def __init__(self, product, variant):
        self.product, self.id, self.name = product, variant["id"], variant["name"]
        self.team = "Team" in self.name
        self.place = ("--variant", self.id, "--category", product["category"])

    def page(self):
        """The one page of this choice. A page with anything but files and text was changed by hand."""
        answer = gumroad("products", "content", "get", self.product["id"], *self.place)
        pages = answer if isinstance(answer, list) else answer["rich_content"]
        found = [
            {node["type"] for node in page["description"].get("content", [])} for page in pages
        ]
        if len(pages) != 1 or found[0] - {"fileEmbed", "paragraph"}:
            raise SystemExit(
                f"STOP: {self.name}: the download page holds more than files and text, and this "
                f"command would delete it: {len(pages)} pages with {found}"
            )
        return pages[0]

    def digests(self, page):
        """The id and SHA-256 of each file on the page, from a download. None: no such file."""
        nodes = page["description"].get("content", [])
        wanted = [node["attrs"]["id"] for node in nodes if node["type"] == "fileEmbed"]
        files = gumroad("products", "view", self.product["id"])["product"]["files"]
        urls = {file["id"]: file["url"] for file in files}
        return [(name, sha256(download(urls[name])) if name in urls else None) for name in wanted]

    def holds_only(self, digest):
        return [found for _, found in self.digests(self.page())] == [digest]

    def publish(self, archive, digest):
        page = self.page()
        found = self.digests(page)
        if digest not in [value for _, value in found]:
            seats = "Up to five people in one organisation." if self.team else "One person."
            gumroad(
                *("variants", "update", self.id, "--product", self.product["id"]),
                *("--category", self.product["category"]),
                *("--description", f"{seats} Commercial use included."),
                *("--file", str(archive), "--file-name", archive.name),
            )
            page = self.page()
            found = self.digests(page)
        new = [name for name, value in found if value == digest]
        if not new:
            raise SystemExit(
                f"STOP: {self.name}: the new archive did not arrive. The old one stays."
            )
        nodes = page["description"]["content"]
        embed = next(n for n in nodes if n["type"] == "fileEmbed" and n["attrs"]["id"] == new[0])
        page["description"]["content"] = [embed] + [
            {"type": "paragraph", "content": [{"type": "text", "text": line}]}
            for line in page_lines(self.product, self.team, archive.name)
        ]
        with tempfile.TemporaryDirectory() as folder:
            content = Path(folder) / "content.json"
            content.write_text(json.dumps([page]), encoding="utf-8")
            gumroad("products", "content", "set", self.product["id"], str(content), *self.place)
        if not self.holds_only(digest):
            raise SystemExit(f"STOP: {self.name}: the page does not hold the new archive alone")


def choices(name):
    product = PRODUCTS[name]
    place = ("--product", product["id"], "--category", product["category"])
    found = [
        Choice(product, variant) for variant in gumroad("variants", "list", *place)["variants"]
    ]
    if sorted(choice.team for choice in found) != [False, True]:
        names = [choice.name for choice in found]
        raise SystemExit(f"STOP: {name}: expected one Solo and one Team choice, found {names}")
    return found


def publish_product(name, archive, apply):
    product = PRODUCTS[name]
    digest = sha256(archive.read_bytes())
    for choice in choices(name):
        if apply:
            choice.publish(archive, digest)
        state = "holds" if choice.holds_only(digest) else "does not hold"
        print(f"{name}, {choice.name}: {state} this {archive.name} alone")
    description = (HERE / f"{name}.html").read_text(encoding="utf-8")
    if apply:
        texts = ("--description", description, "--custom-summary", product["summary"])
        gumroad("products", "update", product["id"], *texts)
    shop = gumroad("products", "view", product["id"])["product"]
    same = without_gaps(shop["description"]) == without_gaps(description)
    same = same and shop["custom_summary"] == product["summary"]
    if apply and not same:
        raise SystemExit(f"STOP: {name}: the shop did not take the description or the summary")
    sale = "on sale" if shop["published"] else "not on sale"
    texts = "as in the repository" if same else "different from the repository"
    print(f"{name}: {shop['formatted_price']}, {sale}, texts {texts}")
    old = set(re.findall(r"[\w.-]+\.zip", shop.get("custom_receipt_text") or "")) - {archive.name}
    if old:
        print(f"{name}: change the Receipt tab by hand, it names {', '.join(sorted(old))}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "products", nargs="*", metavar="product", help=f"default: {' '.join(PRODUCTS)}"
    )
    parser.add_argument("--apply", action="store_true", help="change the shop")
    options = parser.parse_args()
    unknown = set(options.products) - set(PRODUCTS)
    if unknown:
        parser.error(f"unknown product: {', '.join(sorted(unknown))}")
    archive = runpy.run_path(str(HERE.parent / "dist_package.py"))["build_distribution"]()
    for name in options.products or PRODUCTS:
        publish_product(name, archive, options.apply)
    if not options.apply:
        print("Nothing was changed. Add --apply to change the shop.")


if __name__ == "__main__":
    main()
