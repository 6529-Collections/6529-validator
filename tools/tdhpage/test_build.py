"""Offline checks for the TDH guide. No network or running validator needed."""

import hashlib
import importlib.util
import json
import re
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("tdhpage", Path(__file__).with_name("build.py"))
guide = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guide)


class GuideTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = guide.sources(guide.ROOT)
        cls.generated = guide.outputs(cls.data)
        cls.page = cls.generated[guide.PAGE].decode()
        cls.groups = json.loads(cls.data["tools/tdhpage/audit.json"])
        cls.names = guide.audit_names(cls.groups)

    def test_exact_files_and_deterministic_render(self):
        self.assertEqual(guide.outputs(dict(reversed(list(self.data.items())))), self.generated)
        for path, content in self.generated.items():
            self.assertTrue((guide.ROOT / path).read_bytes() == content, f"stale {path}")
        stamp = hashlib.sha256(self.page.encode()).hexdigest() + "\n"
        self.assertEqual(self.generated[guide.STAMP].decode(), stamp)

    def test_an_edit_to_the_page_invalidates_its_digest(self):
        changed = self.page.replace("How TDH is computed", "Changed", 1)
        digest = hashlib.sha256(changed.encode()).hexdigest()
        self.assertNotEqual(digest, self.generated[guide.STAMP].decode().strip())

    def test_raw_bytes_path_and_order(self):
        example = {"b": b"\xff\n", "a": b"abc"}
        expected = hashlib.sha256(b"a\n3\nabcb\n2\n\xff\n").hexdigest()
        self.assertEqual(guide.source_digest(example), expected)
        self.assertNotEqual(guide.source_digest({"a": b"abc", "c": b"\xff\n"}), expected)
        self.assertNotEqual(guide.source_digest({"a": b"abc", "b": b"\xff\r\n"}), expected)

    def test_all_inputs_contribute_to_digest(self):
        original = guide.source_digest(self.data)
        self.assertIn(f'<meta name="tdh-source-sha256" content="{original}">', self.page)
        for path, content in self.data.items():
            with self.subTest(path=path):
                self.assertNotEqual(guide.source_digest({**self.data, path: content + b" "}), original)

    def test_referenced_calculation_files_exist(self):
        text = self.data["tools/tdhpage/calculation.md"].decode()
        for path in re.findall(r"`((?:vectors|crates)/[^`]+)`", text):
            self.assertTrue((guide.ROOT / path).exists(), path)

    def test_all_audit_names_have_questions(self):
        for group in self.groups:
            for entry in group["entries"]:
                self.assertTrue(entry["question"].endswith("?"))
                self.assertEqual(self.page.count(f'id="t-{entry["name"]}"'), 1)
        self.assertEqual(len(self.names), 127)

    def test_replacing_or_duplicating_one_name_is_an_error(self):
        for name in ["changed", self.names[1]]:
            groups = json.loads(self.data["tools/tdhpage/audit.json"])
            groups[0]["entries"][0]["name"] = name
            with self.assertRaisesRegex(ValueError, "audit inventory"):
                guide.audit_names(groups)

    def test_each_figure_survives_in_order(self):
        self.assertEqual(tuple(re.findall(r'<figure class="fig" id="fig-(\w+)"', self.page)), guide.FIGURES)
        for figure in self.data["tools/tdhpage/figures.html"].decode().splitlines():
            self.assertEqual(self.page.count(figure), 1)
        words = self.data["tools/tdhpage/holders.html"].decode()
        with self.assertRaisesRegex(ValueError, "all nine figures"):
            guide.holder_guide(words.replace("{figure area}", ""), self.data["tools/tdhpage/figures.html"].decode())

    def test_each_section_has_a_summary(self):
        for n in range(1, 12):
            self.assertEqual(self.page.count(f'aria-label="Section {n} in plain English"'), 1)

    def test_missing_links_and_inline_or_external_content_are_errors(self):
        for bad in [
            '<a href="#missing">Nowhere</a>',
            '<div id="main"></div>',
            '<a href="//example.invalid/">Outside</a>',
            '<p onclick="return false">Example</p>',
            '<div style="display:none"></div>',
            '<script>example()</script>',
        ]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                guide.check_html(self.page.replace("</main>", bad + "</main>"), self.names)

    def test_the_guide_escapes_formula_text(self):
        self.assertEqual(guide.text_markup("`0 < n` and a & b"), "<code>0 &lt; n</code> and a &amp; b")


if __name__ == "__main__":
    unittest.main()
