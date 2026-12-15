"""Tests for assessments without tenant access (`azgov-assess import`): AzGovViz exports as folder, zip or HTML report,
the inventory derived from them, checklists without queries, evidence coverage - synthetic data, no Azure access.

Run:  python3 -m unittest discover -s tests -v   (from the plugin root)
"""

import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "azure-governance-assessment" / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import fake_run  # noqa: E402
from azgov_assess import azgovviz_html, checklists as cl, cli, intake, layers, offline, util  # noqa: E402
from azgov_assess.azgovviz import AzGovVizData  # noqa: E402
from azgov_assess.layers import ai_security, sovereignty  # noqa: E402

S0, S1, S2 = (s for s, _ in fake_run.SUBS)


def run_cli(*argv: str) -> int:
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return cli.main(list(argv))


def newest_run(root: Path) -> Path:
    return max((p.parent for p in root.glob("*/run.json")), key=lambda p: p.stat().st_mtime)


def export_folder(tmp: Path) -> Path:
    """A synthetic AzGovViz output folder (the CSV set of fake_run plus model deployments)."""
    fake_run.write_azgovviz(tmp / "export")
    fake_run.write_model_deployments(tmp / "export")
    folder = tmp / "export" / "azgovviz"
    for p in folder.glob("AzGovViz_6.7.4_*"):  # one AzGovViz run writes every file with the same version and time
        p.rename(folder / p.name.replace("AzGovViz_6.7.4_", "AzGovViz_6.7.2_"))
    return folder


def _table(tid, heads, rows):
    head = "".join(f"<th>{h}</th>" for h in heads)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<table id="{tid}"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


def _grid(gid, rows):
    """AzGovViz's dictionary-encoded AG Grid data for these rows."""
    columns = list(dict.fromkeys(k for r in rows for k in r))
    dictionaries = [list(dict.fromkeys(str(r.get(c, "")) for r in rows)) for c in columns]
    encoded = [[dictionaries[i].index(str(r.get(c, ""))) for i, c in enumerate(columns)] for r in rows]
    payload = (f"{{rows:{json.dumps(encoded)}, dictionaries:{json.dumps(dictionaries)}, fragments:[], "
               f"columns:{json.dumps(columns)}}}")
    return f"var rowData4{gid} = agvExpandDictionaries({payload});\n"


def html_report(tmp: Path) -> Path:
    """A synthetic AzGovViz HTML report: summary tables, ScopeInsights, hierarchy settings and AG Grid data."""
    src = AzGovVizData(export_folder(tmp))
    t = fake_run.TENANT
    lz = f"{t}/contoso-landingzones"
    parts = ["<html><body>",
             _table("TenantSummary_ManagementGroups", ["Level", "ManagementGroup", "ManagementGroup Id", "Path"],
                    [[0, "Tenant Root Group", t, t], [1, "Landing zones", "contoso-landingzones", lz],
                     [1, "Sandbox", "contoso-sandbox", f"{t}/contoso-sandbox"]]),
             _table("TenantSummary_subs", ["Subscription", "SubscriptionId", "QuotaId", "Tags", "MDfC Score",
                                           "MDfC 'Email notifications' state", "MDfC 'Email notifications' severity",
                                           "MDfC 'Email notifications' roles", "MDfC 'Email notifications' emails",
                                           "Management Group Path"],
                    [[n, s, "MSDN_2014-09-01", "'env':'prod'" if s == S0 else "", "36% (18 of 50 points)", "On",
                      "High", "Owner", "'secops@contoso.com'", lz if s != S2 else t] for s, n in fake_run.SUBS]),
             _table("TenantSummary_DefenderPlansBySubscription",
                    ["Subscription", "SubscriptionId", "Subscription MG path", "CloudPosture", "VirtualMachines", "Arm"],
                    [[n, s, lz, "Standard", "Free", "Standard"] for s, n in fake_run.SUBS]),
             _table(f"ScopeInsights_DiagnosticsSub_{S0.replace('-', '_')}",
                    ["Diagnostic setting", "Target", "Target Id", "Administrative", "Security"],
                    [["toLA", "LA", f"/subscriptions/{S0}/resourceGroups/rg/providers/x/workspaces/la", "true", "true"]]),
             _table(f"ScopeInsights_DefenderPlans_{S1.replace('-', '_')}", ["Plan", "Tier"], [["Arm", "Standard"]]),
             _table(f"ScopeInsights_Resources_{S0.replace('-', '_')}", ["ResourceType", "Location", "Count"],
                    [["microsoft.storage/storageaccounts", "westeurope", "9"],
                     ["microsoft.operationalinsights/workspaces", "westeurope", "1"]]),
             "<p>Hierarchy Settings | Default Management Group Id: ' contoso-sandbox ' learn</p>",
             "<p>Hierarchy Settings | Require authorization for Management Group creation: ' True ' learn</p>",
             "<p>No PIM Eligibility</p><p>No Policies to remediate</p><p>0 Custom Role definitions (Tenant wide)</p>",
             "<script>", _grid("TenantSummary_roleAssignmentsAll", src.table("RoleAssignments")),
             _grid("TenantSummary_policyAssignmentsAll", src.table("PolicyAssignments")), "</script></body></html>"]
    path = tmp / "report-only" / f"AzGovViz_6.7.4_20261008_101010_{t}.html"
    path.parent.mkdir(parents=True)
    path.write_text("".join(parts), encoding="utf-8")
    return path


class OfflineChecklistTests(unittest.TestCase):
    class Source:
        ref, commit, commit_date, local = "main", "abc1234", None, None

        def load(self, key):
            return {"metadata": {"name": key}, "items": [
                {"guid": "11111111-0000-0000-0000-000000000001", "id": "A01", "text": "Key vaults purge-protected",
                 "recommendationResourceType": "Microsoft.KeyVault/vaults", "severity": "High",
                 "graph": "resources | where type =~ 'microsoft.keyvault/vaults' | project id, compliant=true"},
                {"guid": "11111111-0000-0000-0000-000000000002", "id": "A02", "text": "Storage HTTPS only",
                 "recommendationResourceType": "Microsoft.Storage/storageAccounts", "severity": "Medium",
                 "graph": "resources | where type =~ 'microsoft.storage/storageaccounts' | project id, compliant=true"},
                {"guid": "11111111-0000-0000-0000-000000000003", "id": "A03", "text": "Document the RACI",
                 "severity": "Low"}]}

        def path_for(self, key):
            return f"checklists/{key}.json"

    def test_no_query_runs_and_absent_types_are_not_applicable(self):
        ev = cl.OfflineEvaluator(self.Source(), {"microsoft.storage/storageaccounts": 3}, "AzGovViz export")
        with contextlib.redirect_stderr(io.StringIO()):
            res = ev.evaluate(["test"], progress=False)
        items = {i["id"]: i for i in res["checklists"][0]["items"]}
        self.assertEqual(items["A01"]["status"], "not_applicable")
        self.assertEqual(items["A02"]["status"], "needs_access")
        self.assertEqual(items["A03"]["status"], "manual")
        self.assertEqual(res["queries"]["unique"], 0)
        self.assertTrue(res["queries"]["offline"])
        counts = res["checklists"][0]["summary"]["statusCounts"]
        self.assertEqual((counts["needs_access"], counts["not_applicable"], counts["manual"]), (1, 1, 1))
        self.assertIsNone(res["checklists"][0]["summary"]["score"])  # nothing was evaluated


class DeriveInventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.azgv = AzGovVizData(export_folder(self.tmp))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_tenant_from_the_root_management_group(self):
        self.assertEqual(offline.detect_tenant(self.azgv), fake_run.TENANT)

    def test_derived_and_missing_probes(self):
        inv = offline.derive_inventory(self.azgv, fake_run.TENANT, ["sov_locations", "ai_accounts", "sov_vms"])
        self.assertEqual(inv["source"], "azgovviz")
        self.assertEqual({r["type"]: r["n"] for r in inv["typeCounts"]}, {"microsoft.storage/storageaccounts": 9})
        self.assertEqual(len(inv["subscriptions"]), 3)
        chain = {s["subscriptionId"]: [c["name"] for c in s["mgChain"]] for s in inv["subscriptions"]}
        self.assertEqual(chain[S0], ["contoso-landingzones", fake_run.TENANT])
        # what AzGovViz cannot answer stays unknown, with the reason
        for key in ("keyVaults", "nsgOpenInbound", "securityRecommendations", "sov_vms"):
            self.assertIsNone(inv[key])
            self.assertIn(offline.NOT_IN_EXPORT, inv["errors"][key])
        self.assertIsNone(inv["defenderPlans"])  # this export has no MDfCCoverage CSV
        self.assertEqual(inv["sov_locations"], [{"location": "westeurope", "type": "microsoft.storage/storageaccounts",
                                                 "n": 9}])
        self.assertEqual(inv["derived"]["typeCounts"]["from"], "AzGovViz ResourcesAll")
        self.assertGreater(inv["typeCountMap"]["microsoft.resources/subscriptions/resourcegroups"], 0)

    def test_policy_assignment_parameters_give_allowed_locations(self):
        self.assertEqual(offline._allowed_locations("effect=Audit, listOfAllowedLocations=westeurope; northeurope"),
                         ["westeurope", "northeurope"])
        self.assertIsNone(offline._allowed_locations("effect=Deny"))

    def test_secure_score_text(self):
        self.assertEqual(offline._score("58.7% (21.72 of 37 points)"),
                         {"percentage": 0.587, "current": 21.72, "max": 37.0})
        self.assertIsNone(offline._score("n/a"))

    def test_field_known(self):
        inv = {"derived": {"ai_accounts": {"from": "x", "fields": ["id", "name"]}}}
        self.assertTrue(offline.field_known(inv, "ai_accounts", "name"))
        self.assertFalse(offline.field_known(inv, "ai_accounts", "disableLocalAuth"))
        self.assertTrue(offline.field_known({}, "ai_accounts", "disableLocalAuth"))  # a Resource Graph probe


class HtmlReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.html = html_report(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_grid_data_is_decoded(self):
        rep = azgovviz_html.Report(self.html)
        rows = rep.grid("TenantSummary_roleAssignmentsAll")
        original = AzGovVizData(self.tmp / "export" / "azgovviz").table("RoleAssignments")
        self.assertEqual(len(rows), len(original))
        self.assertEqual(rows[0]["RoleAssignmentId"], original[0]["RoleAssignmentId"])
        self.assertIsNone(rep.grid("TenantSummary_missing"))

    def test_facts_only_the_report_shows(self):
        rep = azgovviz_html.Report(self.html)
        self.assertEqual(azgovviz_html.hierarchy_settings(rep),
                         {"defaultManagementGroup": "contoso-sandbox", "requireAuthorizationForGroupCreation": True})
        diag = azgovviz_html.subscription_diagnostics(rep)
        self.assertEqual([d["name"] for d in diag[S0]], ["toLA"])
        self.assertEqual(diag[S0][0]["categories"], ["Administrative", "Security"])
        self.assertEqual(diag[S1], [])           # ScopeInsights without a diagnostics table: none configured
        self.assertNotIn(S2, diag)               # no ScopeInsights: unknown

    def test_rebuilt_csvs(self):
        dest = self.tmp / "rebuilt"
        dest.mkdir()
        written = azgovviz_html.rebuild_csvs(self.html, dest, "AzGovViz_6.7.4_20261008_101010_" + fake_run.TENANT)
        for suffix in ("", "SubscriptionDetails", "MDfCCoverage", "MDfCEmailNotifications", "RoleAssignments",
                       "PolicyAssignments"):
            self.assertIn(suffix, written)
        azgv = AzGovVizData(dest)
        self.assertTrue(azgv.available)
        base = azgv.table("")
        subs = {r["SubscriptionId"]: r for r in base if r.get("SubscriptionId")}
        self.assertEqual(subs[S0]["mgId"], "contoso-landingzones")
        self.assertEqual(subs[S0]["SubscriptionTagsCount"], "1")
        self.assertEqual(offline.detect_tenant(azgv), fake_run.TENANT)
        plans = {(r["subscriptionId"], r["plan"]): r["pricingTier"] for r in azgv.table("MDfCCoverage")}
        self.assertEqual(plans[(S0, "VirtualMachines")], "Free")
        # tables the report cannot give are unknown, not empty; empty sections it states in words are known
        self.assertFalse(azgv.known("ClassicAdministrators"))
        self.assertFalse(azgv.known("PolicyExemptions"))
        self.assertTrue(azgv.known("PIMEligibility"))
        self.assertTrue(azgv.known("PolicyRemediation"))


class ImportCommandTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.out = self.tmp / "runs"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _import(self, path: Path, *extra: str) -> Path:
        rc = run_cli("import", str(path), "--output-dir", str(self.out), "--formats", "html", "--checklists", "",
                     *extra)
        self.assertEqual(rc, 0)
        return newest_run(self.out)

    def test_custom_checklist(self):
        isv = self.tmp / "isv.json"
        isv.write_text(json.dumps({"metadata": {"name": "ISV prerequisites"}, "items": [
            {"id": "ISV-01", "text": "Key vaults use RBAC", "severity": "High",
             "graph": "resources | where type =~ 'microsoft.keyvault/vaults' "
                      "| project id, compliant = tobool(properties.enableRbacAuthorization)"}]}), encoding="utf-8")
        run = self._import(export_folder(self.tmp).parent, "--layers", "none", "--custom-checklist", str(isv))
        self.assertTrue((run / "checklists" / "custom" / "custom_isv.json").exists())  # kept with the run
        c = util.read_json(run / "checklists" / "results.json")["checklists"][0]
        self.assertEqual((c["key"], c["title"], c.get("custom")), ("custom_isv", "ISV prerequisites (custom)", True))
        self.assertIn(c["items"][0]["status"], ("needs_access", "not_applicable"))  # no queries without tenant access

    def test_output_folder(self):
        run = self._import(export_folder(self.tmp).parent, "--layers", "sovereignty,ai_security",
                           "--tenant-name", "Contoso")
        data = util.read_json(run / "run.json")
        self.assertEqual(data["mode"], "offline")
        self.assertEqual(data["tenant"]["tenantId"], fake_run.TENANT)
        self.assertEqual(data["source"]["format"], "folder")
        self.assertEqual(data["stages"]["azgovviz"]["status"], "imported")
        self.assertEqual(util.read_json(run / "inventory.json")["source"], "azgovviz")
        findings = {f["id"]: f for f in util.read_json(run / "analysis" / "findings.json")["findings"]}
        self.assertIn("IAM-001", findings)              # AzGovViz role assignments are assessed as usual
        self.assertNotIn("NET-001", findings)           # NSG rules are not in an AzGovViz export
        html = next((run / "report").glob("*.html")).read_text(encoding="utf-8")
        self.assertIn("AzGovViz-only assessment", html)
        self.assertIn('id="coverage"', html)
        self.assertIn("To complete the assessment", html)
        brief = (run / "analysis" / "brief.md").read_text(encoding="utf-8")
        self.assertIn("Evidence coverage (AzGovViz-only assessment)", brief)
        layer = util.read_json(run / "analysis" / "layers.json")["layers"]["ai_security"]
        self.assertEqual({c["id"]: c["status"] for c in layer["controls"]}["AIS-01"], "unknown")

    def test_zip_of_the_output_folder(self):
        folder = export_folder(self.tmp)
        archive = self.tmp / "azgovviz.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            for p in folder.iterdir():
                zf.write(p, f"wiki/AzGovViz/{p.name}")
        run = self._import(archive, "--layers", "none")
        self.assertEqual(util.read_json(run / "run.json")["source"]["format"], "zip")
        self.assertTrue(list((run / "azgovviz").glob("AzGovViz_*_RoleAssignments.csv")))

    def test_html_report_only(self):
        run = self._import(html_report(self.tmp), "--layers", "none")
        src = util.read_json(run / "run.json")["source"]
        self.assertEqual(src["format"], "html")
        self.assertIn("RoleAssignments", src["rebuiltFromHtml"])
        findings = {f["id"]: f for f in util.read_json(run / "analysis" / "findings.json")["findings"]}
        self.assertEqual(findings["ORG-007"]["status"], "pass")     # hierarchy settings from the report
        self.assertIn("1 of 2 subscriptions", findings["MGT-001"]["summary"])  # S2 has no ScopeInsights
        self.assertNotIn("IAM-010", findings)                         # classic administrators: not in the report
        self.assertNotIn("GOV-011", findings)                         # exemptions: not in the report
        self.assertIn("GOV-014", findings)                            # "No Policies to remediate" is in the report
        self.assertEqual(findings["IAM-009"]["summary"], "No custom roles defined.")  # "0 Custom Role definitions"

    def test_collected_run_folder(self):
        collected = fake_run.main(str(self.tmp / "customer"), with_azgovviz=True, with_checklists=False)
        archive = self.tmp / "run.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            for p in collected.rglob("*"):
                if p.is_file():
                    zf.write(p, f"{collected.name}/{p.relative_to(collected)}")
        run = self._import(archive)
        data = util.read_json(run / "run.json")
        self.assertNotEqual(data.get("mode"), "offline")             # evidence from a run with tenant access
        self.assertEqual(data["imported"]["from"], "run.zip")
        self.assertTrue((run / "analysis" / "findings.json").exists())
        self.assertIn("-imported_", run.name)

    def test_not_an_export(self):
        empty = self.tmp / "empty"
        empty.mkdir()
        self.assertEqual(run_cli("import", str(empty), "--output-dir", str(self.out)), 2)


class CoverageTests(unittest.TestCase):
    def test_areas_and_sentence(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            azgv = AzGovVizData(export_folder(tmp))
            inv = offline.derive_inventory(azgv, fake_run.TENANT, [])
            run = {"mode": "offline", "source": {"format": "folder", "azGovVizVersion": "6.7.2",
                                                 "collectedAt": "2026-10-08T08:10:10Z"}}
            cov = offline.coverage(run, inv, azgv.dir, None, {"ai_security": {"title": "AI security risks",
                                                                              "controls": [{"status": "unknown"}]}})
            areas = {a["area"]: a for a in cov["areas"]}
            self.assertEqual(areas["Identity and access"]["status"], "assessed")
            self.assertEqual(areas["Storage and Key Vault security"]["status"], "partial")
            self.assertIn("Key Vault settings", " ".join(areas["Storage and Key Vault security"]["missing"]))
            self.assertEqual(areas["Defender for Cloud"]["status"], "partial")  # secure scores, no recommendations
            self.assertIn("Defender for Cloud recommendations", " ".join(areas["Defender for Cloud"]["missing"]))
            text = offline.coverage_sentence(cov)
            self.assertIn("without access to the tenant", text)
            self.assertIn("1 layer requirements have no evidence", text)
            self.assertIsNone(offline.coverage({"mode": None}, inv, azgv.dir))  # runs with tenant access
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class LayerUnknownFieldTests(unittest.TestCase):
    def _ctx(self, inventory):
        return layers.LayerContext(tenant={"tenantId": fake_run.TENANT}, inventory=inventory, azgv=None, findings=[],
                                   checklists=None, intake=intake.normalize({}))

    def _accounts(self, public):
        return [{"id": f"/x/{i}", "name": f"ai{i}", "kind": "OpenAI", "location": "swedencentral", "sku": "S0",
                 "publicNetworkAccess": public[i], "defaultAction": None, "privateEndpoints": 0,
                 "disableLocalAuth": None, "keySource": None, "identity": None, "restrictOutbound": None,
                 "subscriptionId": S0} for i in range(len(public))]

    def _derived(self, accounts):
        inv = fake_run.layer_inventory()
        inv["ai_accounts"] = accounts
        inv["source"] = "azgovviz"
        inv["derived"] = {"ai_accounts": {"from": "AzGovViz", "fields": ["id", "name", "kind", "location", "sku",
                                                                          "subscriptionId", "privateEndpoints",
                                                                          "publicNetworkAccess"]}}
        return inv

    def test_settings_not_in_the_export_are_unknown(self):
        res = ai_security.evaluate(self._ctx(self._derived(self._accounts(["Disabled", "Disabled"]))))
        st = {c["id"]: c["status"] for c in res["controls"]}
        for cid in ("AIS-01", "AIS-02", "AIS-04", "AIS-06"):
            self.assertEqual(st[cid], "unknown", cid)
        self.assertEqual(st["AIS-03"], "met")      # every account has public network access disabled

    def test_public_access_without_network_rules_is_unknown_not_a_gap(self):
        res = ai_security.evaluate(self._ctx(self._derived(self._accounts(["Disabled", "Enabled"]))))
        c = {c["id"]: c for c in res["controls"]}["AIS-03"]
        self.assertEqual(c["status"], "unknown")
        self.assertIn("selected networks", c["evidence"])

    def test_key_vault_skus_unknown(self):
        inv = fake_run.layer_inventory()
        inv["sov_keyVaultSku"] = None
        inv["sov_special"] = [{"type": "microsoft.hybridcompute/machines", "n": 3, "confidential": None}]
        res = sovereignty.evaluate(self._ctx(inv))
        self.assertEqual({c["id"]: c["status"] for c in res["controls"]}["SOV-CL-10"], "unknown")

    def test_aks_node_pools_unknown(self):
        inv = fake_run.layer_inventory()
        inv["sov_aksPools"] = None
        inv["typeCountMap"] = {"microsoft.containerservice/managedclusters": 1}
        res = sovereignty.evaluate(self._ctx(inv))
        self.assertEqual({c["id"]: c["status"] for c in res["controls"]}["SOV-CC-08"], "unknown")


class PolicyComplianceFallbackTests(unittest.TestCase):
    def test_compliance_per_assignment_from_azgovviz(self):
        from azgov_assess.analyzers import policy

        class Ctx:
            def inv(self, key):
                return None

            def t(self, suffix):
                return [{"PolicyAssignmentId": "a1", "Inheritance": "thisScope Mg", "PolicyAssignmentDisplayName": "MCSB",
                         "MgName": "Landing zones", "NonCompliantResources": "40", "CompliantResources": "60"},
                        {"PolicyAssignmentId": "a1", "Inheritance": "inherited x", "NonCompliantResources": "40",
                         "CompliantResources": "60"},
                        {"PolicyAssignmentId": "a2", "Inheritance": "thisScope Sub", "NonCompliantResources": "0",
                         "CompliantResources": "100"}]

        found = policy._policy_states(Ctx())
        self.assertEqual(len(found), 1)
        f = found[0]
        self.assertEqual((f.id, f.status, f.source), ("GOV-015", "warn", "AzGovViz PolicyAssignments"))
        self.assertIn("40 of 200 resource evaluations (20.0%)", f.summary)
        self.assertEqual(f.evidence["rows"], [["MCSB", "Landing zones", 40, 60]])


if __name__ == "__main__":
    unittest.main()
