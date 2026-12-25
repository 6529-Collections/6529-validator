#!/usr/bin/env python3
"""Check the wording of Markdown files in this checkout.

Standard library only (Python 3.10 or later). Usage:

    python scripts/check_writing.py                 # every page, each hit, then the counts
    python scripts/check_writing.py --summary       # the counts only
    python scripts/check_writing.py FILE...         # these files only
    python scripts/check_writing.py --json FILE     # also write the hits as JSON

The default includes the repository guides, test documentation,
historical examples and the change notes from third-party libraries.
The shared 6529 Writer check runs separately.

A hit is a reason to look again, not a verdict: a quoted screen label, a
command or a term the page defines can be fine. Writing hits are informational; the check exits 0, or 2 on a usage
error. The optional self-test fails if its regression check fails.

Checks:

  banned      words and phrases no page uses
  flagged     words that need a reason
  hedge       may, might, could, should, generally, typically, will, aims to
  ids         design-record IDs, section signs and release-candidate tags
  process     how the work was organized: lanes, judges, rounds, the owner
  glossary    the glossary's "Words we do not use" (holder pages only)
  coined      project coinages a holder can't look up (holder pages only)
  burn        a TDH total or rule without the burn addresses
  contrast    "not just X", "X, not Y" used for rhythm
  nested      parentheses inside parentheses
  semicolons  three or more semicolons in a sentence
  refs        a list of design references inside parentheses
  emdash      an em dash
  long        a sentence over 35 words, outside code and tables
  cell        a table cell over 40 words
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

HOLDER_PAGES = ("README.md", "docs/operating.md", "docs/glossary.md")
HOLDER_DIRS = ("docs/install/",)

I = re.IGNORECASE
RULES: list[tuple[str, re.Pattern[str], bool]] = [
    # (rule, pattern, holder pages only)
    ("banned", re.compile(
        r"\b(delv\w*|leverag\w*|seamless\w*|robust\w*|cutting-edge|state-of-the-art|game-?chang\w*|"
        r"effortless\w*|supercharg\w*|empower\w*|streamlin\w*|revolutioni[sz]\w*|tapestry|testament to|"
        r"boasts?|vibrant|groundbreaking|world-class|best-in-class|next-generation|blazing\w* fast|"
        r"unparalleled|utili[sz]\w*|unlock(s|ing)? the|elevat(e|es|ing) (your|the)|journey)\b", I), False),
    ("banned", re.compile(
        r"(it.?s (important|worth) (to note|noting)|please note|in today.?s|whether you.?re|navigat\w+ the|"
        r"let.s dive|deep dive|in (summary|conclusion)|key takeaways?|plays? an? (crucial|key|pivotal|vital) role|"
        r"a (wide|diverse) (range|array) of|ever-evolving|i hope this helps|happy coding)", I), False),
    ("flagged", re.compile(
        r"\b(comprehensive|crucial|pivotal|essential|vital|ensur(e|es|ed|ing)|facilitat\w+|enhanc\w+|"
        r"foster\w*|showcas\w+|underscor\w+|highlight(s|ing)?|additionally|furthermore|moreover|notably|"
        r"significant(ly)?|various|numerous|simply|just|easy|easily|quick(ly)?|obviously|of course|very|"
        r"really|truly|highly|extremely|basically|actually|powerful|flexible|intuitive|lightweight|"
        r"scalable|in order to|via|serves as|acts as|allows you to|rather than)\b|\b(e\.g\.|i\.e\.|etc\.)", I), False),
    ("hedge", re.compile(
        r"\b(may|might|could|should|generally|typically|will|aims? to|is designed to)\b", I), False),
    ("ids", re.compile(
        r"\b(D[0-9]{2,3}|P[0-9]{1,3}|VA[0-9]+|VR[0-9]+|VX[0-9]+|LC[0-9]+|B[0-9]{2,3}|AL[1-4]|M[0-9]{1,2}|"
        r"(DEV|BUG|REL|AGREE)-[0-9]{1,3})\b|§ ?[0-9]|\brc\.[0-9]+\b"), False),
    ("process", re.compile(
        r"\b(lanes?|judges?|review rounds?|adversarial review|the owner|owner.?s|coordinator|worktrees?|"
        r"skeleton|milestones?|integration agent)\b|\b(we|I) (verified|tested|decided)\b|"
        r"\b[0-9][0-9,]* (tests|vectors|checks|theorems) (pass|passed)\b|"
        r"\b(until|since|from|before|up to) (0\.[0-9.]+-)?rc\.[0-9]+\b", I), False),
    ("glossary", re.compile(
        r"(?<!Ethereum )(?<!own )(?<!full )(?<!archive )\bnodes?\b(?![-/])|\bprenode\b|\bshards?\b|"
        r"\bregist(er|ering|ration)\b|nothing is staked|\bdata source\b|\brewards?\b", I), True),
    ("coined", re.compile(
        r"\b(fork horizon|dual run|blind gate|water-?fill|joiners?|held node|the walk|the gate|the peak|"
        r"chain [12]|program [AB]|signer view|schema pause|sinks?)\b", I), True),
    ("burn", re.compile(
        r"without (the )?(sinks|burn)|sinks? (excluded|left out)|excluding (the )?(sinks|burn)|"
        r"totals? with and without|included; without", I), False),
    ("contrast", re.compile(r"\bnot (just|only|merely) |\bit.?s not [^.]{1,40}, it.?s|, not (a |an |the )?\w+[.,;]", I), False),
    ("nested", re.compile(r"\([^()]*\([^()]*\)[^()]*\)"), False),
    ("semicolons", re.compile(r"([^;.]*;){3,}"), False),
    ("refs", re.compile(r"\([^()]*(§|\bD[0-9]{2,3}\b|\bP[0-9]{1,3}\b)[^()]*[,;][^()]*\)"), False),
    ("emdash", re.compile("—"), False),
]

LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
CODE_SPAN = re.compile(r"`[^`]*`")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")


def pages(root: pathlib.Path) -> list[pathlib.Path]:
    found = list(root.glob("*.md"))
    for folder in (".github", "docs", "crates", "tools", "packaging", "vectors", "vendor", "scripts"):
        found.extend((root / folder).rglob("*.md"))
    return sorted(path for path in found if path.is_file())


def is_holder(rel: str) -> bool:
    return rel in HOLDER_PAGES or rel.startswith(HOLDER_DIRS)


def prose(line: str) -> str:
    """The line as a reader reads it: link targets and code spans out."""
    return CODE_SPAN.sub("``", LINK.sub(r"\1", line))


def blocks(lines: list[str]):
    """Yield (kind, [(line number, text)]): "prose" for a paragraph or a list
    item, its lines joined as one; "table" for a table row. Code blocks and
    headings are skipped."""
    fence = None
    block: list[tuple[int, str]] = []
    for n, raw in enumerate(lines, 1):
        stripped = raw.strip()
        match = FENCE.match(raw)
        if fence:
            if (match and match[1][0] == fence[0]
                    and len(match[1]) >= len(fence) and not match[2].strip()):
                fence = None
            continue
        if match and (match[1][0] != "`" or "`" not in match[2]):
            if block:
                yield "prose", block
                block = []
            fence = match[1]
            continue
        starts_item = re.match(r"^([-*]|[0-9]+\.) ", stripped) is not None
        if not stripped or stripped.startswith("#") or stripped.startswith("|") or starts_item:
            if block:
                yield "prose", block
                block = []
        if stripped.startswith("|"):
            yield "table", [(n, stripped)]
        elif stripped and not stripped.startswith("#"):
            block.append((n, stripped))
    if block:
        yield "prose", block


def check(path: pathlib.Path, rel: str) -> list[dict]:
    hits: list[dict] = []
    holder = is_holder(rel)
    lines = path.read_text(encoding="utf-8", errors="replace").split("\n")
    for kind, block in blocks(lines):
        # One text per block, with the line each character came from, so a
        # phrase that wraps onto the next line is still found.
        text, where = "", []
        for n, line in block:
            part = prose(line) + " "
            text += part
            where += [n] * len(part)
        for rule, pattern, holder_only in RULES:
            if holder_only and not holder:
                continue
            for m in pattern.finditer(text):
                hits.append({"file": rel, "line": where[m.start()], "rule": rule, "text": m.group(0).strip()[:90]})
        if kind == "table":
            for cell in block[0][1].strip("|").split("|"):
                words = len(prose(cell).split())
                if words > 40:
                    hits.append({"file": rel, "line": block[0][0], "rule": "cell", "text": f"{words} words: {cell.strip()[:80]}"})
            continue
        pos = 0
        for s in re.split(r"(?<=[.!?])\s+", text):
            start = max(text.find(s, pos), 0)
            pos = start
            words = s.split()
            if len(words) > 35:
                hits.append({"file": rel, "line": where[start], "rule": "long", "text": f"{len(words)} words: {s.strip()[:90]}"})
    return hits


def self_test() -> None:
    from tempfile import TemporaryDirectory

    with TemporaryDirectory() as folder:
        path = pathlib.Path(folder) / "guide.md"
        for fence, other in (("~~~~", "```"), ("````", "~~~")):
            path.write_text(
                f"This is a robust statement.\n   {fence}text\n"
                f"{fence[:-1]}\nThis is a robust example.\n"
                f"{fence} not a closing fence\nThis is a robust example.\n"
                f"{other}\nThis is a robust example.\n{fence + fence[0]} \n"
                "This is a robust statement.\n",
                encoding="utf-8",
            )
            hits = check(path, "guide.md")
            assert [(hit["line"], hit["rule"]) for hit in hits] == [
                (1, "banned"), (10, "banned")
            ], hits


def main(argv: list[str]) -> int:
    # A hit can quote any character; a Windows console or pipe may not take it.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("files", nargs="*", help="files to check (default: every page)")
    ap.add_argument("--summary", action="store_true", help="print the counts only")
    ap.add_argument("--self-test", action="store_true", help="check fenced example handling")
    ap.add_argument("--json", metavar="FILE", help="also write the hits as JSON")
    a = ap.parse_args(argv)
    if a.self_test:
        self_test()
    if a.files:
        targets = []
        for f in a.files:
            p = pathlib.Path(f).resolve()
            if not p.is_file():
                print(f"check_writing: no such file: {f}", file=sys.stderr)
                return 2
            targets.append(p)
    else:
        targets = pages(ROOT)
    hits: list[dict] = []
    for p in targets:
        try:
            rel = p.relative_to(ROOT).as_posix()
        except ValueError:
            rel = p.as_posix()
        hits += check(p, rel)
    if not a.summary:
        for h in hits:
            print(f"{h['file']}:{h['line']}: {h['rule']}: {h['text']}")
    by_rule = collections.Counter(h["rule"] for h in hits)
    by_file = collections.Counter(h["file"] for h in hits)
    print(f"\n{len(hits)} hits in {len(by_file)} of {len(targets)} files")
    for rule, n in sorted(by_rule.items(), key=lambda x: (-x[1], x[0])):
        print(f"  {rule:<11} {n}")
    if a.summary and by_file:
        print("Most hits:")
        for f, n in by_file.most_common(10):
            print(f"  {n:>5}  {f}")
    if a.json:
        pathlib.Path(a.json).write_text(json.dumps(hits, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
