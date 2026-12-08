"""Tests for the Word deliverables and the full document set of a synthetic run (no Azure access).

Run:  python3 -m unittest discover -s tests -v   (from the plugin root)
"""

import io
import re
import sys
import tempfile
import unittest
import zipfile
import xml.etree.ElementTree as ET
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "azure-governance-assessment" / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import fake_run  # noqa: E402
from azgov_assess import cli, intake, util, wordreport  # noqa: E402

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def docx_text(path: Path) -> str:
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if name.endswith(".xml") or name.endswith(".rels"):
                ET.fromstring(z.read(name))  # every part is well-formed
        root = ET.fromstring(z.read("word/document.xml"))
    return " ".join(t.text or "" for t in root.iter(W + "t"))


class WordDocumentsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.run_dir = fake_run.main(cls.tmp.name, with_azgovviz=True, with_layers=True)
        util.write_json(cls.run_dir / "intake.json", intake.normalize({
            "organization": {"name": "Contoso Ltd <&>", "countries": ["DE"]},
            "regulations": ["gdpr", "dora"], "sovereignty": {"targets": ["cloud", "local"]},
            "output": {"formats": ["docx"], "documents": ["report", "plan", "questionnaire"]},
            "plan": {"currency": "EUR", "startDate": "2027-01-11"}}))
        run = cli.Run(cls.run_dir)
        with redirect_stdout(io.StringIO()):
            cli.stage_analysis(run)
            cls.produced = cli.stage_report(run, formats=["docx"])

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_all_three_documents_written(self):
        self.assertEqual(set(self.produced), {"docx", "plan", "questionnaire"})
        for p in self.produced.values():
            self.assertTrue(p.exists() and p.stat().st_size > 5000, p)
            self.assertEqual(p.suffix, ".docx")

    def test_report_contents(self):
        text = docx_text(self.produced["docx"])
        for needle in ("Executive summary", "Assessment scope", "Scores by design area", "Sovereignty readiness",
                       "What you need to do", "Remediation project plan", "Findings", "Azure review checklists",
                       "Method and sources", "Contoso Ltd <&>"):
            self.assertIn(needle, text)

    def test_plan_contents(self):
        text = docx_text(self.produced["plan"])
        for needle in ("Remediation Project Plan", "Plan at a glance", "Work packages", "Schedule",
                       "Appendix A - Partner time and cost estimate", "Day rates", "Contingency", "Traceability"):
            self.assertIn(needle, text)
        plan = util.read_json(self.run_dir / "analysis" / "remediation-plan.json", {})
        self.assertIn(f"{plan['totals']['costWithContingency']:,}", text)
        self.assertTrue(re.search(r"WP-[A-Z]{3}-\d\d", text))

    def test_questionnaire_contents(self):
        text = docx_text(self.produced["questionnaire"])
        self.assertIn("Azure Assessment Questionnaire", text)
        self.assertIn("☒", text)  # answered options are ticked
        self.assertIn("DORA", text)

    def test_blank_questionnaire(self):
        path = wordreport.write_questionnaire(Path(self.tmp.name) / "blank.docx")
        text = docx_text(path)
        self.assertNotIn("☒", text)
        self.assertIn("☐", text)
        self.assertIn("Default:", text)


if __name__ == "__main__":
    unittest.main()
