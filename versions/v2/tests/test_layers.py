"""Tests for the assessment layers (sovereignty, AI security, migration) on synthetic evidence - no Azure access.

Run:  python3 -m unittest discover -s tests -v   (from the plugin root)
"""

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "azure-governance-assessment" / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import fake_run  # noqa: E402
from azgov_assess import checklists as cl, intake, layers  # noqa: E402
from azgov_assess.layers import ai_security, migration, sovereignty  # noqa: E402


def ctx(inventory=None, answers=None, findings=None, checklists=None, azgv=None):
    inv = fake_run.layer_inventory() if inventory is None else inventory
    return layers.LayerContext(tenant={"tenantId": fake_run.TENANT}, inventory=inv, azgv=azgv,
                               findings=findings or [], checklists=checklists, intake=intake.normalize(answers or {}))


def by_id(result):
    return {c["id"]: c for c in result["controls"]}


class FakeAzGovViz:
    def __init__(self, tables):
        self.tables = tables

    def has(self, suffix):
        return suffix in self.tables

    def table(self, suffix):
        return self.tables.get(suffix, [])


DEPLOYMENTS = [{"DeploymentName": "a", "DeploymentSku": "DataZoneStandard", "ModelName": "gpt-4.1", "Requests429": "0"},
               {"DeploymentName": "b", "DeploymentSku": "GlobalStandard", "ModelName": "gpt-4.1-mini",
                "Requests429": "12"}]


class LayerContractTests(unittest.TestCase):
    """Every layer returns the documented result shape and never raises for missing evidence."""

    def check_shape(self, res):
        for key in ("key", "title", "summary", "score", "status", "groups", "controls", "actions", "notes"):
            self.assertIn(key, res)
        ids = [c["id"] for c in res["controls"]]
        self.assertEqual(len(ids), len(set(ids)), "control IDs are unique")
        groups = {g["key"] for g in res["groups"]}
        for c in res["controls"]:
            self.assertIn(c["status"], layers.CONTROL_STATUSES, c["id"])
            self.assertIn(c["severity"], ("critical", "high", "medium", "low"), c["id"])
            self.assertIn(c["phase"], layers.PHASES, c["id"])
            self.assertIn(c["effort"], layers.EFFORTS, c["id"])
            self.assertIn(c["group"], groups, c["id"])
            self.assertTrue(c["title"] and c["evidence"], c["id"])
            if c["status"] in ("gap", "partial"):
                self.assertTrue(c["action"], c["id"])
            for r in c.get("references") or []:
                self.assertTrue(r["url"].startswith("https://"), c["id"])
        for a in res["actions"]:
            self.assertTrue(set(a["controls"]) <= set(ids))
        json.dumps(res)  # serialisable

    def test_all_layers_with_evidence(self):
        c = ctx(answers={"sovereignty": {"targets": ["cloud", "local"]}})
        results = layers.run_layers(c, layers.LAYER_ORDER)
        self.assertEqual([r["key"] for r in results.values()], layers.LAYER_ORDER)
        for res in results.values():
            self.assertNotEqual(res["status"], "error", res.get("summary"))
            self.check_shape(res)

    def test_all_layers_without_evidence(self):
        empty = {"errors": {k: "probe failed" for k in layers.probes(layers.LAYER_ORDER)}}
        for mod in (sovereignty, ai_security, migration):
            res = mod.evaluate(ctx(inventory=empty))
            self.check_shape(res)
            statuses = {c["status"] for c in res["controls"]}
            self.assertNotIn("met", statuses, mod.KEY)  # nothing is claimed without evidence

    def test_probe_keys_are_prefixed(self):
        for mod, prefix in ((sovereignty, "sov_"), (ai_security, "ai_"), (migration, "mig_")):
            for key in list(mod.PROBES) + list(getattr(mod, "ARM_PROBES", {})):
                self.assertTrue(key.startswith(prefix), key)


class SovereigntyTests(unittest.TestCase):
    def test_targets_and_boundary(self):
        res = sovereignty.evaluate(ctx(answers={"sovereignty": {"targets": ["cloud_confidential"]}}))
        sel = {g["key"]: g["selected"] for g in res["groups"]}
        self.assertEqual(sel, {"cloud": False, "cloud_confidential": True, "local": False})
        out = {(r["type"], r["region"]) for r in res["extra"]["outOfBoundary"]}
        self.assertIn(("microsoft.compute/virtualmachines", "eastus"), out)
        self.assertTrue(all(r["region"] != "westeurope" for r in res["extra"]["outOfBoundary"]))

    def test_unenforced_allowed_locations_is_not_met(self):
        c = by_id(sovereignty.evaluate(ctx()))
        self.assertEqual(c["SOV-CL-01"]["status"], "met")       # approved regions decided, inside the boundary
        self.assertEqual(c["SOV-CL-05"]["status"], "partial")   # ... but the policy is not enforced
        self.assertIn("DoNotEnforce", c["SOV-CL-05"]["evidence"])
        self.assertEqual(c["SOV-CL-02"]["status"], "partial")   # most resources inside, some in eastus
        self.assertIn("eastus", json.dumps(c["SOV-CL-02"]["evidenceTable"]))

    def test_resource_manager_data_boundary(self):
        c = by_id(sovereignty.evaluate(ctx()))["SOV-CL-16"]     # Global, the default, under the EU Data Boundary
        self.assertEqual(c["status"], "gap")
        self.assertIn("Global (the default)", c["evidence"])
        inv = copy.deepcopy(fake_run.layer_inventory())
        inv["sov_dataBoundary"] = {"properties": {"dataBoundary": "EU", "provisioningState": "Succeeded"}}
        self.assertEqual(by_id(sovereignty.evaluate(ctx(inventory=inv)))["SOV-CL-16"]["status"], "met")
        inv["sov_dataBoundary"] = None
        inv["errors"] = {"sov_dataBoundary": "HTTP 403 AuthorizationFailed"}
        c = by_id(sovereignty.evaluate(ctx(inventory=inv)))["SOV-CL-16"]
        self.assertEqual(c["status"], "unknown")                # never a pass without evidence
        self.assertIn("403", c["evidence"])
        for boundary in ({"boundary": "none"}, {"boundary": "country", "countries": ["DE", "GB"]}):
            c = by_id(sovereignty.evaluate(ctx(answers={"sovereignty": boundary})))["SOV-CL-16"]
            self.assertEqual(c["status"], "not_applicable", boundary)
        c = by_id(sovereignty.evaluate(ctx(answers={"sovereignty": {"boundary": "country", "countries": ["DE"]}})))
        self.assertEqual(c["SOV-CL-16"]["status"], "gap")       # one EU country: the EU boundary still applies


class AiSecurityTests(unittest.TestCase):
    def test_workload_controls(self):
        res = ai_security.evaluate(ctx(azgv=FakeAzGovViz({"ModelDeploymentInsights": DEPLOYMENTS})))
        c = by_id(res)
        self.assertEqual(c["AIS-01"]["status"], "partial")     # 2 of 3 accounts keyless
        self.assertEqual(c["AIS-03"]["status"], "partial")     # 1 of 3 private
        self.assertEqual(c["AIS-05"]["status"], "partial")     # an API Management instance exists
        self.assertEqual(c["AIS-07"]["status"], "partial")     # 1 of 2 deployments global
        self.assertEqual(c["AIS-08"]["status"], "gap")         # public, key-based search
        self.assertEqual(c["AIS-09"]["status"], "gap")         # hub without managed network isolation
        self.assertEqual(c["AIS-12"]["status"], "unknown")     # Defender plans not in this inventory
        self.assertEqual(res["extra"]["estate"]["modelDeployments"], 2)
        self.assertIn("12 throttled", c["AIS-05"]["evidence"])

    def test_risk_register(self):
        res = ai_security.evaluate(ctx(answers={"dataClassification": "highly_confidential"}))
        reg = res["extra"]["riskRegister"]
        self.assertEqual(len(reg), 10)
        self.assertEqual({r["risk"][:5] for r in reg}, set(ai_security.OWASP))
        for r in reg:
            levels = ai_security.LEVELS
            self.assertLessEqual(levels.index(r["residualRisk"]), levels.index(r["inherentRisk"]))
        top = reg[0]
        self.assertIn(top["residualRisk"], ("Critical", "High"))
        self.assertTrue(top["treatment"])

    def test_frameworks_follow_the_questionnaire(self):
        res = ai_security.evaluate(ctx(answers={"ai": {"frameworks": ["owasp_llm"]}, "regulations": ["gdpr"]}))
        keys = {k for c in res["controls"] for k in c["frameworks"]}
        self.assertEqual(keys, {"owasp_llm"})
        self.assertNotIn("ATLAS", res["extra"]["riskRegister"][0]["risk"])
        res = ai_security.evaluate(ctx(answers={"regulations": ["eu_ai_act"]}))
        self.assertTrue(any("eu_ai_act" in c["frameworks"] for c in res["controls"]))

    def test_model_endpoints(self):
        inv = copy.deepcopy(fake_run.layer_inventory())
        hub = inv["ai_workspaces"][0]["id"]
        inv["ai_workspaces"][0]["publicNetworkAccess"] = "Disabled"
        inv["ai_endpoints"] = [
            {"id": hub + "/onlineEndpoints/scoring", "name": "scoring", "authMode": "Key", "publicNetworkAccess": "Enabled"},
            {"id": hub + "/onlineEndpoints/chat", "name": "chat", "authMode": "AADToken", "publicNetworkAccess": "Disabled"},
            {"id": hub + "/serverlessEndpoints/llama", "name": "llama", "authMode": "Key", "publicNetworkAccess": ""}]
        c = by_id(ai_security.evaluate(ctx(inventory=inv)))["AIS-25"]
        self.assertEqual(c["status"], "partial")                # only 'chat' is private and keyless
        self.assertIn("1 of 3", c["evidence"])
        self.assertIn("key authentication: 2, public network access: 1", c["evidence"])
        rows = {r[0]: r for r in c["evidenceTable"]["rows"]}
        self.assertEqual(rows["llama"][1:], ["serverless API", "Key", "disabled"])  # follows its workspace
        inv.pop("ai_endpoints")
        self.assertEqual(by_id(ai_security.evaluate(ctx(inventory=inv)))["AIS-25"]["status"], "unknown")
        inv["typeCountMap"] = {"microsoft.machinelearningservices/workspaces": 1}
        self.assertEqual(by_id(ai_security.evaluate(ctx(inventory=inv)))["AIS-25"]["status"], "not_applicable")

    def test_no_ai_resources(self):
        inv = copy.deepcopy(fake_run.layer_inventory())
        inv.update({"ai_accounts": [], "ai_workspaces": [], "ai_search": []})
        res = ai_security.evaluate(ctx(inventory=inv))
        c = by_id(res)
        self.assertEqual(c["AIS-01"]["status"], "not_applicable")
        self.assertEqual(c["AIS-16"]["status"], "not_applicable")
        self.assertEqual(c["AIS-25"]["status"], "not_applicable")    # no workspaces, so no model endpoints
        self.assertEqual(c["AIS-21"]["status"], "manual")      # prepare the register before the first workload
        self.assertEqual(res["extra"]["riskRegister"], [])
        self.assertIn("No Azure OpenAI", res["summary"])

    def test_checklist_items_reference_the_ai_landing_zone(self):
        res = ai_security.evaluate(ctx())
        refs = {i["id"] for c in res["controls"] for i in c["relatedChecklistItems"]}
        self.assertTrue({"AI.102", "AI.103", "AI.109", "AI.34", "AI.175"} <= refs)
        self.assertTrue(all(i["checklist"] == "ai_lz" for c in res["controls"] for i in c["relatedChecklistItems"]))


class MigrationTests(unittest.TestCase):
    def test_bundled_checklists(self):
        guids = set()
        for key, prefix, count in (("azure_migrate", "MIG-", 35), ("dr_migrate", "DRM-", 17)):
            data = json.loads((cl.BUNDLED_DIR / cl.CATALOG[key]["bundled"]).read_text(encoding="utf-8"))
            items = data["items"]
            self.assertEqual(len(items), count)
            for i in items:
                self.assertTrue(i["id"].startswith(prefix))
                self.assertIn(i["severity"], ("High", "Medium", "Low"))
                self.assertTrue(i["link"].startswith("https://"))
                self.assertNotIn(i["guid"], guids)
                guids.add(i["guid"])
                if i.get("graph"):
                    self.assertRegex(i["graph"], r"\bcompliant\b")  # review-checklists verdict convention
            self.assertTrue(all(ord(ch) < 128 for ch in json.dumps(data, ensure_ascii=False)))

    def test_controls_per_subcategory(self):
        res = migration.evaluate(ctx(answers={"migration": {"serverCount": 500}}))
        c = by_id(res)
        self.assertTrue({"MIG-LZ-01", "MIG-A01", "MIG-B01", "MIG-C02", "MIG-D01", "DRM-A01", "DRM-D01"} <= set(c))
        self.assertEqual(c["MIG-C03"]["status"], "not_applicable")  # Azure Local is not a target
        self.assertEqual(c["MIG-LZ-01"]["status"], "unknown")        # no governance findings given
        self.assertEqual(c["MIG-B01"]["evidenceTable"]["total"], 6)
        self.assertGreater(c["MIG-B01"]["effortDays"], c["MIG-A01"]["effortDays"])  # scaled for 500 servers
        self.assertIn("scaled", " ".join(res["notes"]))

    def test_dr_migrate_follows_the_tools_answer(self):
        res = migration.evaluate(ctx(answers={"migration": {"tools": ["azure_migrate"]}}))
        self.assertFalse(any(cid.startswith("DRM-") for cid in by_id(res)))
        self.assertNotIn("dr_migrate", [g["key"] for g in res["groups"]])

    def test_findings_and_local_target(self):
        findings = [{"id": "ORG-002", "status": "pass", "summary": "ok"},
                    {"id": "ORG-003", "status": "fail", "summary": "no separation"}]
        res = migration.evaluate(ctx(findings=findings, answers={"layers": ["sovereignty", "migration"],
                                                                 "sovereignty": {"targets": ["local"]}}))
        c = by_id(res)
        self.assertEqual(c["MIG-LZ-01"]["status"], "partial")
        self.assertEqual(c["MIG-LZ-01"]["effortDays"], 0.25)  # remediation is planned with the governance findings
        self.assertNotEqual(c["MIG-C03"]["status"], "not_applicable")

    def test_evaluated_checklist_verdicts_are_used(self):
        items = [dict(i, status="non_compliant" if i.get("graph") else "manual")
                 for i in migration.bundled_items("azure_migrate")]
        results = {"checklists": [{"key": "azure_migrate", "items": items}]}
        res = migration.evaluate(ctx(checklists=results, answers={"migration": {"tools": ["azure_migrate"]}}))
        c = by_id(res)
        self.assertEqual(c["MIG-A01"]["status"], "gap")        # every query item failed, no item met
        self.assertIn("by query", c["MIG-A01"]["evidence"])


if __name__ == "__main__":
    unittest.main()
