"""Check relative Markdown links and headings in the validator guides."""

import argparse
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
PATHS = ("docs", "vectors", "crates", "tools", "packaging", ".github", "scripts")
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+[^)]*)?\)")
HEADING = re.compile(r"^#{1,6}\s+(.+)$")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")


def guides(root):
    pages = set(root.glob("*.md"))
    for folder in PATHS:
        pages.update((root / folder).rglob("*.md"))
    return sorted(p for p in pages if p.is_file())


def prose(text):
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        match = FENCE.match(line)
        if fence:
            if (match and match[1][0] == fence[0]
                    and len(match[1]) >= len(fence) and not match[2].strip()):
                fence = None
            continue
        if match and (match[1][0] != "`" or "`" not in match[2]):
            fence = match[1]
            continue
        yield number, line


def anchors(text):
    out = set()
    for _, line in prose(text):
        if (heading := HEADING.match(line)):
            title = LINK.sub(lambda m: m.group().split("](")[0][1:], heading.group(1))
            slug = re.sub(r"[^\w -]", "", title.lower()).replace(" ", "-")
            anchor = slug
            suffix = 0
            while anchor in out:
                suffix += 1
                anchor = f"{slug}-{suffix}"
            out.add(anchor)
    return out


def check(root):
    headings = {}
    count = 0
    errors = []
    pages = guides(root)
    for page in pages:
        rel = page.relative_to(root).as_posix()
        for line_number, line in prose(page.read_text(encoding="utf-8")):
            for match in LINK.finditer(line):
                link = match.group(1)
                parts = urlsplit(link)
                if parts.scheme == "https" and parts.netloc:
                    continue
                count += 1
                destination = unquote(parts.path)
                target = (page.parent / destination).resolve() if destination else page
                if (parts.scheme or parts.netloc or "\\" in destination or destination.startswith("/")
                        or not target.is_relative_to(root) or ".git" in target.relative_to(root).parts):
                    reason = "expected a repository path or HTTPS"
                elif not target.exists():
                    reason = "missing path"
                elif any(p.name not in {child.name for child in p.parent.iterdir()}
                         for p in [target, *target.parents] if p.is_relative_to(root) and p != root):
                    reason = "different capitalization on disk"
                elif parts.fragment and target.suffix == ".md":
                    if target not in headings:
                        headings[target] = anchors(target.read_text(encoding="utf-8"))
                    if unquote(parts.fragment) in headings[target]:
                        continue
                    reason = "missing heading"
                else:
                    continue
                errors.append(f"{rel}:{line_number} {reason} ({link})")
    if errors:
        raise ValueError("\n".join(errors))
    print(f"Checked {count} local links in {len(pages)} Markdown files.")


def self_test():
    from tempfile import TemporaryDirectory

    with TemporaryDirectory() as folder:
        root = Path(folder).resolve()
        first = root / "README.md"
        (root / "docs").mkdir()
        other = root / "docs/Test.md"
        other.write_text("# A test?\n## Examples\n## Examples\n", encoding="utf-8")
        first.write_text("[a](docs/Test.md#a-test)\n[b](docs/Test.md#examples-1)\n", encoding="utf-8")
        check(root)
        first.write_text(
            "   ~~~~markdown\n~~~\n[example](missing.md)\n"
            "~~~~ not a closing fence\n[example](missing.md)\n"
            "```\n[example](missing.md)\n~~~~~ \n"
            "[real](docs/Test.md#a-test)\n",
            encoding="utf-8",
        )
        assert list(prose(first.read_text(encoding="utf-8"))) == [
            (9, "[real](docs/Test.md#a-test)")
        ]
        check(root)
        for url in ("docs/no.md", "docs/Test.md#void", "../outside", "http://example.org", "file:///foo"):
            first.write_text(f"[bad]({url})\n", encoding="utf-8")
            try:
                check(root)
            except ValueError:
                continue
            raise ValueError(f"Expected a failure for {url}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    try:
        if parser.parse_args().self_test:
            self_test()
        check(ROOT)
    except (ValueError, OSError) as error:
        raise SystemExit(str(error)) from error
