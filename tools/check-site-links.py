#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check every internal link of the built documentation site (mkdocs build -> site/).

Every relative href / src in every HTML page must point to a file in the site, and a #fragment must exist as an
id in the target page. External links (with a scheme or //host) are not checked: this runs offline. 404.html is
skipped (it uses absolute URLs below site_url). Standard library only.

Usage: tools/check-site-links.py [SITE_DIR]   (default: site). Exit code 1 when a link is broken.
"""

from __future__ import annotations

import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit


class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.ids: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if value is None:
                continue
            if name == "id" or (name == "name" and tag == "a"):  # anchors; not <meta name=...>
                self.ids.add(value)
            elif name in ("href", "src"):
                self.links.append(value)


def parse(path: Path) -> Page:
    page = Page()
    page.feed(path.read_text(encoding="utf-8", errors="replace"))
    return page


def target_file(site: Path, page: Path, path: str) -> Path:
    resolved = (page.parent / unquote(path)).resolve() if path else page.resolve()
    if resolved.is_dir() or path.endswith("/"):
        resolved = resolved / "index.html"
    return resolved


def main() -> int:
    site = Path(sys.argv[1] if len(sys.argv) > 1 else "site").resolve()
    pages = sorted(p for p in site.rglob("*.html") if p.name != "404.html" or p.parent != site)
    if not pages:
        print(f"no HTML pages in {site}", file=sys.stderr)
        return 1
    cache: dict[Path, Page] = {}
    broken: list[str] = []
    checked = 0
    for page in pages:
        if page not in cache:
            cache[page] = parse(page)
        parsed = cache[page]
        for link in parsed.links:
            parts = urlsplit(link)
            if parts.scheme or parts.netloc or link.startswith(("mailto:", "javascript:", "data:")):
                continue
            checked += 1
            target = target_file(site, page, parts.path)
            where = f"{page.relative_to(site)}: {link}"
            if site not in target.parents and target != site:
                broken.append(f"{where} (outside the site)")
            elif not target.is_file():
                broken.append(f"{where} (no such file)")
            elif parts.fragment and target.suffix == ".html":
                if target not in cache:
                    cache[target] = parse(target)
                ids = cache[target].ids
                if unquote(parts.fragment) not in ids:
                    broken.append(f"{where} (no anchor #{parts.fragment})")
    for line in broken:
        print(f"BROKEN {line}")
    print(f"{len(pages)} pages, {checked} internal links checked, {len(broken)} broken")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
