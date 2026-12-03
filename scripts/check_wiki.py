#!/usr/bin/env python3
"""Check page links, headings and images in the public GitHub Wiki sources."""
from collections import Counter
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

WIKI = Path(__file__).resolve().parents[1] / "wiki"
LINK = re.compile(r"\[[^\]\n]+\]\(([^\s)]+)\)")
FENCE = re.compile(r"^`{3,}")


def prose(path):
    fenced = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if FENCE.match(line):
            fenced = not fenced
        elif not fenced:
            yield line


def anchors(lines):
    headings = Counter()
    for line in lines:
        if heading := re.match(r"^#{1,6}\s+(.+)", line):
            slug = re.sub(r"[^\w -]", "", heading[1].lower()).replace(" ", "-")
            occurrence = headings[slug]
            headings[slug] += 1
            yield f"{slug}-{occurrence}" if occurrence else slug


def main():
    pages = {path.stem: list(prose(path)) for path in WIKI.glob("*.md")}
    page_anchors = {name: set(anchors(lines)) for name, lines in pages.items()}
    errors = [f"Отсутствует {page}.md" for page in ("Home", "_Sidebar", "_Footer") if page not in pages]
    sidebar = set()
    for page, lines in pages.items():
        for line in lines:
            if "[[" in line:
                errors.append(f"{page}: используйте ссылки Markdown")
            for link in LINK.findall(line):
                target = urlsplit(link)
                if target.scheme or target.netloc:
                    continue
                path = unquote(target.path)
                if path.startswith("images/") and (WIKI / path).resolve().is_relative_to(WIKI / "images"):
                    if not (WIKI / path).is_file():
                        errors.append(f"{page}: отсутствует {path}")
                    continue
                name = path or page
                if name not in pages:
                    errors.append(f"{page}: неизвестная страница {path}")
                elif target.fragment and unquote(target.fragment) not in page_anchors[name]:
                    errors.append(f"{page}: неизвестный заголовок {link}")
                elif page == "_Sidebar":
                    sidebar.add(name)
    for page in sorted(pages.keys() - sidebar):
        if not page.startswith("_"):
            errors.append(f"{page}: добавьте страницу в _Sidebar.md")
    if errors:
        print("\n".join(errors))
        return 1
    print(f"Проверены ссылки и навигация {len(pages) - 2} страниц Wiki.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
