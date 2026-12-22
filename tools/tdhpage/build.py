"""Build the validator's offline TDH guide from the files in this tree."""

import argparse
import hashlib
import json
import re
from html import escape
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ASSETS = Path("crates/node-ui/assets")
TOOLS = Path("tools/tdhpage")
PAGE = ASSETS / "tdh.html"
STAMP = TOOLS / "page.sha256"
INPUTS = (
    ASSETS / "tdh.js",
    ASSETS / "tdh.css",
    TOOLS / "build.py",
    TOOLS / "audit.json",
    TOOLS / "calculation.md",
    TOOLS / "figures.html",
    TOOLS / "holders.html",
)
TREES = (
    ("crates/tdh-core/src", "*.rs"),
    ("crates/tdh-b/src", "*.rs"),
    ("vectors/tdh", "*.json"),
    ("vectors/tdh-no-vector", "*.json"),
    ("vectors/tdh-v15", "*.json"),
    ("vectors/tdh-v15-no-vector", "*.json"),
)
# SHA-256 of the 127 original audit names in byte order, each followed by LF.
AUDIT_SHA256 = "21a3326a8aecf64f1c8f2fdc708856d17e2b443d690165df040b18abcd0478af"
FIGURES = ("area", "curve", "boost", "link", "groups", "moves", "first", "calc", "why")
SCRIPT = '<script src="/assets/tdh.js"></script>'


def sources(root):
    files = list(INPUTS)
    for directory, pattern in TREES:
        paths = [path.relative_to(root) for path in (root / directory).rglob(pattern) if path.is_file()]
        if not paths:
            raise ValueError(f"no TDH inputs found in {directory}")
        files.extend(paths)
    # Read each file once. Even invalid JSON in the negative cases contributes its exact bytes.
    return {path.as_posix(): (root / path).read_bytes() for path in files}


def source_digest(data):
    digest = hashlib.sha256()
    for name, content in sorted(data.items()):
        digest.update(f"{name}\n{len(content)}\n".encode())
        digest.update(content)
    return digest.hexdigest()


def audit_names(groups):
    names = [entry["name"] for group in groups for entry in group["entries"]]
    body = "".join(name + "\n" for name in sorted(names))
    if (len(set(names)) != 127 or any(not re.fullmatch(r"[A-Za-z0-9_]+", name) for name in names)
            or hashlib.sha256(body.encode()).hexdigest() != AUDIT_SHA256):
        raise ValueError("the TDH audit inventory has changed")
    return names


def holder_guide(words, figures):
    pattern = re.compile(r'<figure class="fig" id="fig-(\w+)" data-fig="\1">.*</figure>')
    parts = {}
    for figure in figures.splitlines():
        match = pattern.fullmatch(figure)
        if not match or match[1] in parts:
            raise ValueError("invalid or repeated TDH figure")
        parts[match[1]] = figure
    slots = re.findall(r"\{figure (\w+)\}", words)
    if set(parts) != set(FIGURES) or tuple(slots) != FIGURES:
        raise ValueError("the TDH guide needs all nine figures in order")
    return re.sub(r"\{figure (\w+)\}", lambda match: parts[match[1]], words).strip()


def text_markup(paragraph):
    """The guide uses paragraphs and inline code. Escape everything else."""
    parts = escape(paragraph, quote=False).split("`")
    if len(parts) % 2 == 0:
        raise ValueError("unterminated code span")
    return "".join(f"<code>{v}</code>" if i % 2 else v for i, v in enumerate(parts))


def section_id(number):
    return "dev" if number == "11" else "s" + number.replace(".", "-")


def calculation(source):
    nav, body = [], []
    current, child = 0, 0
    for block in source.strip().split("\n\n"):
        if not block.startswith("#"):
            if not current:
                raise ValueError("expected a section heading")
            paragraph = f"<p>{text_markup(block)}</p>"
            if intro:
                paragraph = (
                    f'<aside class="plainsum" aria-label="Section {current} in plain English">'
                    f'<p class="plainh">In plain English</p>{paragraph}</aside>'
                )
                intro = False
            body.append(paragraph)
            continue
        match = re.fullmatch(r"(##|###) (\d+(?:\.\d+)?) (.+)", block)
        if not match:
            raise ValueError(f"invalid heading {block!r}")
        depth, number, title = len(match[1]), match[2], escape(match[3])
        if current:
            if intro:
                raise ValueError(f"missing summary for section {current}")
            body.append("</section>")
        intro = depth == 2
        if intro:
            current, child = current + 1, 0
        else:
            child += 1
        if number != (str(current) if intro else f"{current}.{child}"):
            raise ValueError(f"unexpected section number {number}")
        anchor = section_id(number)
        nav.append((anchor, title, number))
        body.append(
            f'<section class="sec h{depth}" id="{anchor}" aria-labelledby="{anchor}-h">'
            f'<h{depth + 1} id="{anchor}-h"><span class="num">{number}</span> {title}</h{depth + 1}>'
        )
    if current != 11 or intro:
        raise ValueError("the TDH calculation needs sections 1 through 11")
    return nav, "\n".join([*body, "</section>"])


def question_groups(groups):
    body = [
        '<p class="pintro">These questions give you a way to review the calculation. '
        'Each has a stable name so you can link to it. The index contains no formal proofs.</p>'
    ]
    for group in groups:
        anchor = "g-" + escape(group["id"])
        entries = group["entries"]
        body.append(
            f'<section class="group" id="{anchor}" aria-labelledby="{anchor}-h">'
            f'<header class="ghead"><h3 id="{anchor}-h">{escape(group["title"])}</h3></header>'
            '<p class="covers"><span>Rules</span>'
        )
        for section in group["sections"]:
            if section == "w-for":
                body.append('<a href="#w-for">signing weight</a>')
            else:
                number = escape(section)
                body.append(f'<a href="#{section_id(number)}">section {number}</a>')
        body.append(
            f'</p><div class="gplain"><p>{escape(group["summary"])}</p></div>'
            f'<details class="leanfold"><summary><span class="open">Show {len(entries)} questions</span>'
            '<span class="shut">Hide questions</span></summary><div class="entry">'
        )
        for entry in entries:
            name = entry["name"]
            body.append(
                f'<article class="thm" id="t-{name}"><header><h4>{escape(entry["question"])}</h4></header>'
                f'<pre><code><a href="#t-{name}">{name}</a></code></pre></article>'
            )
        body.append("</div></details></section>")
    return "\n".join(body)


def navigation(parts):
    nav = ['<ol class="toc1">']
    for index, (anchor, title, audience, links, _) in enumerate(parts, start=1):
        nav.append(
            f'<li class="tpart"><a href="#{anchor}"><span class="tpn">Part {index} · {audience}</span> '
            f'{title}</a><ol>'
        )
        for target, label, number in links:
            tag = f'<a href="#{target}"><span class="tn">{number}</span>' if number else (
                f'<a class="nonum" href="#{target}">'
            )
            nav.append(f'<li class="l{3 if "." in number else 2}">{tag}<span>{label}</span></a></li>')
        nav.append("</ol></li>")
    return "".join([*nav, "</ol>"])


def part(index, anchor, title, body):
    return (
        f'<section class="part" id="{anchor}" aria-labelledby="{anchor}-h">\n'
        f'<header class="phead"><p class="pnum">Part {index}</p><h2 id="{anchor}-h">{title}</h2></header>\n'
        f'{body}\n</section>'
    )


def render(data):
    def source(name):
        # Keep byte-level hashing independent of universal newline handling.
        return data[(TOOLS / name).as_posix()].decode("utf-8").replace("\r\n", "\n")

    groups = json.loads(source("audit.json"))
    names = audit_names(groups)
    holders = holder_guide(source("holders.html"), source("figures.html"))
    holder_nav = [(anchor, label.rstrip("."), "") for anchor, label in re.findall(
        r'<p id="(w-[a-z]+)"><strong>([^<]+)</strong>', holders
    )]
    algorithm_nav, algorithm = calculation(source("calculation.md"))
    group_nav = [("g-" + escape(group["id"]), escape(group["title"]), "") for group in groups]
    limits_nav = [
        ("w-what-is-proved", "What you can check", ""),
        ("w-what-isn-t", "What remains open", ""),
        ("w-section-by-section", "Where to look", ""),
    ]
    limits = """<section class="sec h2" id="w-what-is-proved"><h3>What you can check</h3>
<p>The Rust implementations let you calculate a day from its inputs. The example files give you expected answers, including cases where the validator must reject the input.</p>
<p>The figures above run in your browser. Their numbers come from examples. They never read your wallet or your validator’s records.</p></section>
<section class="sec h2" id="w-what-isn-t"><h3>What remains open</h3>
<p>An example checks one case. Two implementations can also share a mistake. Neither check establishes that a provider supplied every log, that an example matches your holdings or that the program is correct for every input.</p>
<p>The questions in part 3 identify cases to examine. Each name links to the same question across editions. A name alone cannot show what the running validator does.</p></section>
<section class="sec h2" id="w-section-by-section"><h3>Where to look</h3>
<p>Start with <a href="#dev">section 11</a> for a difference in your score. For an input dispute, check the <a href="#s4-2">cutoff block</a> and the <a href="#s3-1">log positions</a>. For differences between accounts, check <a href="#s6">wallet grouping</a> before <a href="#s7-1">transfer order</a>.</p></section>"""
    parts = [
        ("what", "What TDH is", "for holders", holder_nav, holders),
        ("algorithm", "The calculation", "for developers", algorithm_nav, algorithm),
        ("proofs", "Questions for review", "for reviewers", group_nav, question_groups(groups)),
        ("limits", "What you can verify", "for everyone", limits_nav, limits),
    ]
    nav = navigation(parts)
    main = "\n".join(part(i, a, t, b) for i, (a, t, _, _, b) in enumerate(parts, start=1))
    digest = source_digest(data)
    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="dark light">
<meta name="referrer" content="no-referrer">
<meta name="generator" content="tools/tdhpage/build.py">
<meta name="tdh-source" content="TDH implementations, test cases and guide">
<meta name="tdh-source-sha256" content="{digest}">
<title>How TDH is computed · 6529 Validator</title>
<link rel="icon" href="/assets/app-icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/assets/tdh.css">
{SCRIPT}
</head>
<body>
<a class="skip" href="#main">Skip to the text</a>
<header class="bar"><div class="barin"><a class="back" href="/help">How the validator works</a><span class="brand">6529 Validator</span></div></header>
<div class="layout">
<nav class="toc" aria-label="Contents"><p class="tochead">Contents</p>{nav}</nav>
<main id="main">
<header class="hero">
<p class="eyebrow">Help · Draft rules</p>
<h1>How TDH is computed</h1>
<p class="lede">See how long you’ve held your cards, why moving a copy can change your score and how your account’s TDH counts toward agreement. These rules can change before they become final.</p>
</header>
<details class="tocm"><summary>Contents</summary><nav aria-label="Contents">{nav}</nav></details>
{main}
<footer class="foot"><p class="prov">The build script <code>tools/tdhpage/build.py</code> lists the source files. Their combined SHA-256 digest is <code>{digest}</code>.</p><p><a href="/help">Back to How the validator works</a></p></footer>
</main>
</div>
</body>
</html>
"""
    check_html(html, names)
    return html.encode()


class PageCheck(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.links = set()
        self.cards = []
        self.scripts = 0

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if len(values) != len(attrs):
            raise ValueError(f"duplicate attribute on {tag}")
        if tag in {"style", "iframe", "object", "embed", "base", "form"}:
            raise ValueError(f"unexpected tag {tag}")
        if tag == "script":
            self.scripts += 1
        if tag == "article" and values.get("class") == "thm":
            self.cards.append(values.get("id"))
        for name, value in attrs:
            if name.startswith("on") or name in {"style", "srcset", "xlink:href", "formaction"}:
                raise ValueError(f"unexpected {name} on {tag}")
            if name == "id":
                if not value or value in self.ids:
                    raise ValueError(f"invalid or duplicate id {value!r}")
                self.ids.add(value)
            if name in {"href", "src"}:
                if tag == "a" and value and value.startswith("#"):
                    self.links.add(value[1:])
                elif (tag, name, value) not in {
                    ("script", "src", "/assets/tdh.js"), ("a", "href", "/help"),
                    ("link", "href", "/assets/app-icon.svg"), ("link", "href", "/assets/tdh.css"),
                }:
                    raise ValueError(f"unexpected {name} on {tag}")
            if name in {"aria-labelledby", "aria-describedby", "for"}:
                self.links.update(value.split())


def check_html(html, names):
    parser = PageCheck()
    parser.feed(html)
    parser.close()
    if parser.scripts != 1 or html.count(SCRIPT) != 1:
        raise ValueError("expected only the local TDH script")
    if parser.cards != ["t-" + name for name in names]:
        raise ValueError("each audit name needs one card in order")
    missing = parser.links - parser.ids
    if missing:
        raise ValueError(f"missing TDH page anchors {sorted(missing)}")


def outputs(data):
    page = render(data)
    return {PAGE: page, STAMP: (hashlib.sha256(page).hexdigest() + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare both generated files without writing")
    args = parser.parse_args()
    expected = outputs(sources(ROOT))
    for path, value in expected.items():
        target = ROOT / path
        if args.check:
            if not target.is_file() or target.read_bytes() != value:
                raise SystemExit(f"{path.as_posix()} is stale. Run python tools/tdhpage/build.py")
        else:
            target.write_bytes(value)


if __name__ == "__main__":
    main()
