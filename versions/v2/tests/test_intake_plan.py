"""Tests for the intake questionnaire, the remediation project plan and their wiring into the CLI (no Azure access).

Run:  python3 -m unittest discover -s tests -v   (from the plugin root)
"""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "azure-governance-assessment" / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from azgov_assess import cli, intake, projectplan, util  # noqa: E402


def finding(fid, domain="identity", severity="high", status="fail", effort="medium", total=1):
    return {"id": fid, "domain": domain, "title": f"Finding {fid}", "severity": severity, "status": status,
            "effort": effort, "summary": "s", "recommendation": "fix it",
            "evidence": {"columns": ["x"], "rows": [["a"]], "total": total}}


class IntakeTests(unittest.TestCase):
    def test_defaults_are_complete(self):
        it = intake.normalize(None)
        self.assertEqual(it["schema"], intake.SCHEMA)
        self.assertEqual(it["source"], "defaults")
        self.assertEqual(it["layers"], ["sovereignty", "ai_security", "migration"])
        self.assertTrue(it["plan"]["enabled"])
        self.assertEqual(it["output"]["formats"], ["docx", "pdf", "html"])
        for key in intake.DEFAULT_DAY_RATES:
            self.assertIn(key, it["plan"]["dayRates"])

    def test_set_answer_types(self):
        raw = {}
        intake.set_answer(raw, "regulations", "GDPR, nis2")
        intake.set_answer(raw, "sovereignty.targets", "cloud,local")
        intake.set_answer(raw, "migration.serverCount", "250")
        intake.set_answer(raw, "plan.dayRates", "architect=1500")
        intake.set_answer(raw, "plan.dayRates", "pm=900")  # merges with the previous answer
        intake.set_answer(raw, "layers", "none")
        self.assertEqual(raw["regulations"], ["GDPR", "nis2"])
        self.assertEqual(raw["migration"]["serverCount"], 250)
        self.assertEqual(raw["plan"]["dayRates"], {"architect": 1500, "pm": 900})
        self.assertEqual(raw["layers"], [])
        with self.assertRaises(ValueError):
            intake.set_answer(raw, "nonsense.key", "x")
        it = intake.normalize(raw)
        self.assertEqual(it["regulations"], ["gdpr", "nis2"])
        self.assertEqual(it["plan"]["dayRates"]["architect"], 1500)
        self.assertEqual(it["plan"]["dayRates"]["security"], intake.DEFAULT_DAY_RATES["security"])
        self.assertEqual(it["layers"], [])

    def test_validate_reports_unknown_options_and_bad_values(self):
        problems = intake.validate({"regulations": ["gdpr", "made_up"], "output": {"formats": ["docx", "odt"]},
                                    "organization": {"countries": ["Germany"]}, "plan": {"currency": "euro",
                                                                                         "dayRates": {"wizard": 5}},
                                    "migration": {"targetDate": "next year"}})
        text = "\n".join(problems)
        for needle in ("made_up", "odt", "Germany", "currency", "wizard", "targetDate"):
            self.assertIn(needle, text)
        self.assertEqual(intake.validate({"regulations": ["gdpr"]}), [])

    def test_conditional_questions_follow_answers(self):
        q = intake.QUESTION_BY_ID["sovereignty.targets"]
        self.assertTrue(intake.visible(q, {}))                      # defaults: every layer on
        self.assertFalse(intake.visible(q, {"layers": []}))         # explicitly none
        self.assertFalse(intake.visible(intake.QUESTION_BY_ID["plan.currency"], {"output": {"documents": ["report"]}}))
        rows = dict(intake.summary_rows(intake.normalize({"layers": ["migration"]})))
        self.assertIn("Which migration tools are (or will be) used?", rows)
        self.assertNotIn("Which sovereign target(s) should the plan lead to?", rows)

    def test_layers_pull_in_their_checklists(self):
        it = intake.normalize({"layers": ["migration"], "checklists": ["alz"],
                               "migration": {"tools": ["azure_migrate"]}})
        self.assertIn("azure_migrate", it["checklists"])
        self.assertNotIn("dr_migrate", it["checklists"])  # Dr Migrate not selected

    def test_markdown_and_json_list_every_question(self):
        md = intake.questions_markdown()
        js = intake.questions_json()
        self.assertEqual(len(js), len(intake.QUESTIONS))
        for q in intake.QUESTIONS:
            self.assertIn(f"`{q['id']}`", md)
        self.assertTrue(any(o["key"] == "alz" for q in js if q["id"] == "checklists" for o in q["options"]))


class PlanTests(unittest.TestCase):
    def _findings(self):
        return {"findings": [finding("IAM-001", severity="critical", effort="low", total=4),
                             finding("ORG-001", domain="resource_org", severity="high", effort="high"),
                             finding("GOV-001", domain="governance", severity="medium", status="warn"),
                             finding("NET-001", domain="network", severity="low"),
                             finding("SEC-001", domain="security", status="pass")]}

    def test_work_packages_phases_costs(self):
        it = intake.normalize({"plan": {"startDate": "2027-01-13", "contingencyPct": 10, "currency": "chf"},
                               "layers": []})
        plan = projectplan.build(self._findings(), None, {}, it)
        self.assertEqual(plan["currency"], "CHF")
        self.assertEqual(plan["startDate"], "2027-01-11")  # aligned to Monday
        refs = {t["ref"]: w for w in plan["workPackages"] for t in w["tasks"]}
        self.assertNotIn("SEC-001", refs)                  # passed findings are not planned
        self.assertEqual(refs["IAM-001"]["phase"], "now")  # critical
        self.assertEqual(refs["ORG-001"]["phase"], "next")
        self.assertEqual(refs["NET-001"]["phase"], "later")
        gov = refs["GOV-001"]
        self.assertIn(refs["ORG-001"]["id"], gov["dependsOn"])  # hierarchy before policy
        self.assertGreater(gov["startWeek"], refs["ORG-001"]["endWeek"])
        t = plan["totals"]
        self.assertEqual(t["cost"], sum(w["cost"] for w in plan["workPackages"]))
        self.assertEqual(t["contingency"], round(t["cost"] * 0.10))
        self.assertEqual(t["costWithContingency"], t["cost"] + t["contingency"])
        self.assertTrue(any(w["workstream"] == "pmo" for w in plan["workPackages"]))
        for w in plan["workPackages"]:
            self.assertAlmostEqual(sum(w["roles"].values()), w["days"], delta=0.2)

    def test_ai_roadmap_phase_wins(self):
        it = intake.normalize({"layers": []})
        ai = {"roadmap": [{"phase": "Now (0-30 days)", "items": [{"title": "x", "relatedFindings": ["NET-001"]}]}]}
        plan = projectplan.build(self._findings(), None, {}, it, ai)
        phase = {t["ref"]: w["phase"] for w in plan["workPackages"] for t in w["tasks"]}
        self.assertEqual(phase["NET-001"], "now")

    def test_layer_controls_become_tasks(self):
        layers = {"sovereignty": {"key": "sovereignty", "groups": [{"key": "cloud", "title": "Sovereign Public Cloud"},
                                                                   {"key": "cloud_confidential", "title": "Confidential"}],
                                  "controls": [
                                      {"id": "SOV-CL-01", "group": "cloud", "title": "Allowed locations", "status": "gap",
                                       "severity": "high", "effort": "medium", "phase": "now"},
                                      {"id": "SOV-CL-02", "group": "cloud", "title": "Lockbox", "status": "manual",
                                       "severity": "medium", "phase": "now"},
                                      {"id": "SOV-CC-01", "group": "cloud_confidential", "title": "CVMs",
                                       "status": "gap", "severity": "high", "effort": "high", "phase": "next",
                                       "dependsOn": ["SOV-CL-01"]},
                                      {"id": "SOV-CL-03", "group": "cloud", "title": "Met", "status": "met"}]}}
        plan = projectplan.build({"findings": []}, None, layers, intake.normalize({"layers": ["sovereignty"]}))
        tasks = {t["ref"]: (t, w) for w in plan["workPackages"] for t in w["tasks"]}
        self.assertNotIn("SOV-CL-03", tasks)
        self.assertTrue(tasks["SOV-CL-02"][0]["title"].startswith("Assess and decide"))
        conf_wp = tasks["SOV-CC-01"][1]
        self.assertIn(tasks["SOV-CL-01"][1]["id"], conf_wp["dependsOn"])
        self.assertIn("Confidential", conf_wp["title"])

    def test_checklist_items_of_layers_are_not_planned_twice(self):
        cls = {"checklists": [
            {"key": "alz", "items": [{"guid": "g1", "id": "A01", "text": "t", "severity": "High",
                                      "status": "non_compliant", "domain": "network", "counts": {"nonCompliant": 8}}]},
            {"key": "ai_lz", "layer": "ai_security",
             "items": [{"guid": "g2", "id": "B01", "text": "t", "severity": "High", "status": "non_compliant"}]}]}
        plan = projectplan.build({"findings": []}, cls, {}, intake.normalize({"layers": []}))
        refs = [t["ref"] for w in plan["workPackages"] for t in w["tasks"]]
        self.assertIn("alz/A01", refs)
        self.assertNotIn("ai_lz/B01", refs)

    def test_empty_plan(self):
        plan = projectplan.build({"findings": []}, None, {}, intake.normalize({"layers": []}))
        self.assertEqual(plan["workPackages"], [])
        self.assertEqual(plan["totals"]["cost"], 0)


class CliIntakeTests(unittest.TestCase):
    @staticmethod
    def _call(args):
        with redirect_stdout(io.StringIO()):
            return args.func(args)

    def test_intake_command_writes_and_merges(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "intake.json"
            parser = cli.build_parser()
            args = parser.parse_args(["intake", "--out", str(out), "--set", "regulations=gdpr,dora",
                                      "--set", "output.formats=docx", "--json"])
            self.assertEqual(self._call(args), 0)
            args = parser.parse_args(["intake", "--out", str(out), "--set", "plan.currency=CHF"])
            self.assertEqual(self._call(args), 0)
            saved = json.loads(out.read_text())
            self.assertEqual(saved["regulations"], ["gdpr", "dora"])
            self.assertEqual(saved["plan"]["currency"], "CHF")
            args = parser.parse_args(["intake", "--out", str(out), "--set", "output.formats=odt"])
            self.assertEqual(self._call(args), 1)  # invalid answers are not saved
            self.assertEqual(json.loads(out.read_text())["output"]["formats"], ["docx"])

    def test_resolve_intake_cli_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "intake.json"
            f.write_text(json.dumps({"checklists": ["alz"], "layers": ["sovereignty"],
                                     "output": {"formats": ["docx", "pdf"]}}))
            parser = cli.build_parser()
            args = parser.parse_args(["run", "--tenant", "00000000-0000-0000-0000-000000000001", "--intake", str(f),
                                      "--layers", "none", "--no-pdf"])
            it = cli._resolve_intake(args)
            self.assertEqual(it["layers"], [])
            self.assertEqual(it["checklists"], ["alz"])
            self.assertEqual(it["output"]["formats"], ["docx"])
            args = parser.parse_args(["run", "--tenant", "00000000-0000-0000-0000-000000000001", "-c", "waf",
                                      "--formats", "html"])
            it = cli._resolve_intake(args)
            self.assertEqual(it["checklists"][0], "waf")
            self.assertEqual(it["output"]["formats"], ["html"])

    def test_bad_layer_or_format_rejected(self):
        parser = cli.build_parser()
        with self.assertRaises(SystemExit):
            parser.parse_args(["run", "--layers", "quantum"])
        with self.assertRaises(SystemExit):
            parser.parse_args(["report", "--formats", "odt"])


class LegacyRunTests(unittest.TestCase):
    def test_runs_of_plugin_1x_render_without_layers(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "old"
            run_dir.mkdir()
            util.write_json(run_dir / "run.json", {"tool": {"version": "1.1.0"}, "options": {"checklists": ["alz"]}})
            it = cli._run_intake(cli.Run(run_dir))
            self.assertEqual(it["layers"], [])
            self.assertFalse(it["plan"]["enabled"])
            self.assertEqual(it["output"]["formats"], ["pdf", "html"])


if __name__ == "__main__":
    unittest.main()
