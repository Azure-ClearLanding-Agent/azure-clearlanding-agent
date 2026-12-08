"""Tests for the stdlib Word writer (azgov_assess.docx): package structure, schema-relevant details, determinism.

Run:  python3 -m unittest discover -s tests -v   (from the plugin root)
"""

import datetime as dt
import re
import sys
import unittest
import zipfile
import xml.etree.ElementTree as ET
from io import BytesIO
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "azure-governance-assessment" / "scripts"))

from azgov_assess.docx import Cell, Document, R, inline_runs  # noqa: E402

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def sample() -> Document:
    d = Document(title="T <&>", header_text="Header", footer_text="Footer", created=dt.datetime(2026, 12, 8, 10, 0))
    d.cover("Title", "Sub", [("Tenant", "Contoso")], badge=("47.3 / 100", "Developing", "C62828"), note="Note")
    d.toc()
    d.heading("Summary", 1)
    d.markdown("Text **bold** and [link](https://learn.microsoft.com).\n\n- a\n  - nested\n\n1. one\n2. two")
    d.heading("Tables", 2)
    d.table(["A", "B"], [["x\x01y", 2.5], [Cell("span", span=2, fill="DCE7F5")], [[R("chip", fill="C62828")], None]],
            widths=[3, 1], caption="Caption")
    d.kv([("Key", "Value")])
    d.callout("Call **out**\n\n- one\n- two", kind="warning", title="Heads up")
    d.bullets(["first", ("second", ["child"])], numbered=True)
    d.bullets(["again"], numbered=True)
    d.checkboxes([("a", "Alpha"), ("b", "Beta"), ("c", "Gamma")], checked=["b"], columns=2)
    d.answer_lines(2, label="Answer")
    d.section(landscape=True)
    d.heading("Wide", 1)
    d.table(["W"] + [str(i) for i in range(1, 27)], [["w"] + [""] * 26])
    d.section(landscape=False)
    d.paragraph([R("back to the top", link="#_Toc000001")])
    return d


class DocxWriterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = sample().to_bytes()
        cls.zip = zipfile.ZipFile(BytesIO(cls.data))
        cls.document = cls.zip.read("word/document.xml").decode("utf-8")

    def test_parts_are_well_formed_and_typed(self):
        names = set(self.zip.namelist())
        for part in ("[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/styles.xml", "word/numbering.xml",
                     "word/settings.xml", "word/header1.xml", "word/footer1.xml", "word/_rels/document.xml.rels",
                     "docProps/core.xml", "docProps/app.xml"):
            self.assertIn(part, names)
        for name in names:
            ET.fromstring(self.zip.read(name))
        types = self.zip.read("[Content_Types].xml").decode()
        for name in names:
            if not name.endswith(".rels") and name != "[Content_Types].xml":
                self.assertIn(f'PartName="/{name}"', types)

    def test_relationships_resolve_and_links_are_unique(self):
        rels = ET.fromstring(self.zip.read("word/_rels/document.xml.rels"))
        ids = [r.get("Id") for r in rels]
        self.assertEqual(len(ids), len(set(ids)))
        for r in rels:
            if r.get("TargetMode") != "External":
                self.assertIn("word/" + r.get("Target"), self.zip.namelist())
        for rid in re.findall(r'r:id="([^"]+)"', self.document):
            self.assertIn(rid, ids)
        self.assertIn("https://learn.microsoft.com", self.zip.read("word/_rels/document.xml.rels").decode())

    def test_toc_fields_and_page_numbers(self):
        self.assertIn('TOC \\o "1-3"', self.document)
        self.assertIn("PAGEREF _Toc000001", self.document)
        self.assertIn('<w:updateFields w:val="true"/>', self.zip.read("word/settings.xml").decode())
        footer = self.zip.read("word/footer1.xml").decode()
        self.assertIn(" PAGE ", footer)
        self.assertIn(" NUMPAGES ", footer)

    def test_numbered_lists_restart(self):
        numbering = self.zip.read("word/numbering.xml").decode()
        restarts = re.findall(r'<w:num w:numId="(\d+)"><w:abstractNumId w:val="1"/><w:lvlOverride', numbering)
        self.assertGreaterEqual(len(restarts), 3)  # markdown list + two bullets(numbered=True)

    def test_sections_body_order_and_cover(self):
        body = ET.fromstring(self.zip.read("word/document.xml")).find(W + "body")
        self.assertEqual(list(body)[-1].tag, W + "sectPr")  # final section properties come last
        self.assertEqual(self.document.count('w:orient="landscape"'), 1)
        self.assertEqual(self.document.count("<w:titlePg/>"), 1)  # only the first section hides header/footer
        for tbl in body.iter(W + "tbl"):  # every cell holds a paragraph
            for tc in tbl.iter(W + "tc"):
                self.assertIsNotNone(tc.find(W + "p"))

    def test_text_is_sanitised_and_escaped(self):
        self.assertNotIn("\x01", self.document)
        self.assertIn("xy", self.document)
        self.assertIn("T &lt;&amp;&gt;", self.zip.read("docProps/core.xml").decode())

    def test_checkboxes(self):
        self.assertIn("☒", self.document)
        self.assertEqual(self.document.count("☐"), 2)

    def test_deterministic(self):
        self.assertEqual(self.data, sample().to_bytes())

    def test_inline_markdown(self):
        runs = inline_runs("a **b** *c* `d` [e](https://f.g) snake_case_name")
        kinds = [(r.text, bool(r.bold), bool(r.italic), r.mono, r.link) for r in runs]
        self.assertIn(("b", True, False, False, None), kinds)
        self.assertIn(("c", False, True, False, None), kinds)
        self.assertIn(("d", False, False, True, None), kinds)
        self.assertIn(("e", False, False, False, "https://f.g"), kinds)
        self.assertTrue(any("snake_case_name" in r.text for r in runs))  # not italicised

    def test_large_table_is_fast(self):
        import time
        d = Document(created=dt.datetime(2026, 1, 1))
        started = time.time()
        d.table(["a", "b", "c"], [[i, f"row {i}", "x" * 40] for i in range(2000)])
        d.to_bytes()
        self.assertLess(time.time() - started, 5)


if __name__ == "__main__":
    unittest.main()
