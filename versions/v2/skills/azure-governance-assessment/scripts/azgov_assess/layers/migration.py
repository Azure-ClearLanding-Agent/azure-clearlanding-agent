"""Migration readiness layer: Azure Migrate (Azure Catalyst) and Dr Migrate.

Two sources of evidence:

* the landing-zone prerequisites a migration depends on, read from the governance findings (structure, guardrails,
  identity, network, monitoring, backup, security, cost), and
* the bundled readiness checklists (`checklists/azure_migrate_checklist.en.json`, `dr_migrate_checklist.en.json`),
  summarised per checklist subcategory; items with a Resource Graph query carry their verdict, the others are
  activities to confirm or complete in workshops.

The estimate covers readiness and planning work, not the migration of the workloads themselves.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import LayerContext, counts, score

KEY = "migration"
TITLE = "Migration readiness"
CHECKLISTS = ["azure_migrate", "dr_migrate"]

PROBES = {
    "mig_projects": (
        "resources | where type in~ ('microsoft.migrate/migrateprojects','microsoft.migrate/assessmentprojects') "
        "| project id, name, type=tolower(type), location=tolower(location), "
        "publicNetworkAccess=tostring(properties.publicNetworkAccess), subscriptionId"),
    "mig_replication": (
        "recoveryservicesresources | where type =~ "
        "'microsoft.recoveryservices/vaults/replicationfabrics/replicationprotectioncontainers/replicationprotecteditems' "
        "| summarize n=count() by state=tostring(properties.protectionStateDescription)"),
    "mig_estate": (
        "resources | where type in~ ('microsoft.offazure/vmwaresites','microsoft.offazure/hypervsites',"
        "'microsoft.offazure/serversites','microsoft.offazure/mastersites','microsoft.offazure/importsites',"
        "'microsoft.hybridcompute/machines','microsoft.network/virtualnetworkgateways',"
        "'microsoft.network/expressroutecircuits','microsoft.network/vpngateways',"
        "'microsoft.network/expressroutegateways','microsoft.compute/virtualmachines') "
        "| summarize n=count() by type=tolower(type)"),
}

GROUPS = [
    ("landing_zone", "Target landing zone",
     "Prerequisites from the governance assessment: the environment that receives the migrated workloads."),
    ("plan", "Plan and prepare", "Migration project, access, connectivity and target capacity."),
    ("discover", "Discover and assess", "Discovery, dependencies, business case, assessments and wave plan."),
    ("migrate", "Migrate", "Replication, test migrations and cutover."),
    ("operate", "Post-migration", "Backup, monitoring, security, optimisation and decommissioning."),
    ("dr_migrate", "Dr Migrate planning", "Application-centric planning in Dr Migrate and the handover to Azure Migrate."),
]
CATEGORY_GROUP = {"Plan and prepare": "plan", "Discover and assess": "discover", "Migrate": "migrate",
                  "Post-migration": "operate"}
GROUP_PHASE = {"landing_zone": "now", "plan": "now", "discover": "now", "migrate": "next", "operate": "later"}
DRM_PHASE = {"Set up": "now", "Assess": "now", "Plan": "next", "Execute": "next"}

# Landing-zone prerequisites: (id, title, requirement, findings, action, workstream)
PREREQUISITES = [
    ("MIG-LZ-01", "Landing-zone structure", "Platform and application landing zones are separated in a management "
     "group hierarchy that new subscriptions land in.", ["ORG-002", "ORG-003", "ORG-006"],
     "Create the landing-zone management groups and the subscriptions for the first waves before replication starts.",
     "resource_org"),
    ("MIG-LZ-02", "Guardrails for migrated workloads", "Policy guardrails (allowed locations, deny rules, security "
     "baseline) are assigned at management-group scope, so migrated servers are governed from day one.",
     ["GOV-001", "GOV-003", "GOV-005"], "Assign the guardrail initiatives at the landing-zones management group before "
                                         "the first cutover.", "governance"),
    ("MIG-LZ-03", "Identity and privileged access", "Administrators of the target environment use groups and "
     "just-in-time access.", ["IAM-005", "IAM-008"],
     "Use groups and PIM-eligible roles for the migration and operations teams.", "identity"),
    ("MIG-LZ-04", "Network foundation", "A hub-and-spoke or Virtual WAN topology with enough address space and no "
     "management ports open to the internet.", ["NET-001", "NET-002", "NET-004"],
     "Build the connectivity hub and the spoke networks of the first waves, sized for the migrated servers.",
     "network"),
    ("MIG-LZ-05", "Monitoring", "Activity logs and resource logs go to a central Log Analytics workspace with health "
     "alerts.", ["MGT-001", "MGT-002", "MGT-003"],
     "Connect the target subscriptions to the central workspace and alerts before the first cutover.", "management"),
    ("MIG-LZ-06", "Backup", "Virtual machines are backed up.", ["MGT-005"],
     "Assign the backup policy for VMs in the landing zones so migrated servers are protected automatically.",
     "resiliency"),
    ("MIG-LZ-07", "Threat protection", "Defender CSPM and Defender for Servers cover the target subscriptions.",
     ["SEC-001", "SEC-002"], "Enable Defender CSPM and Defender for Servers on the target subscriptions.", "security"),
    ("MIG-LZ-08", "Cost control", "Budgets and tags let the programme track the cost of each wave.",
     ["CST-001", "ORG-008"], "Create budgets per target subscription and enforce the cost-allocation tags.", "cost"),
]

REF = {
    "catalyst": ("Azure Catalyst (formerly Azure Migrate) overview",
                 "https://learn.microsoft.com/azure/migrate/migrate-services-overview"),
    "whatsnew": ("What's new in Azure Catalyst", "https://learn.microsoft.com/azure/migrate/whats-new"),
    "caf": ("Cloud Adoption Framework: landing zones", "https://learn.microsoft.com/azure/cloud-adoption-framework/"
            "ready/landing-zone/"),
    "cutover": ("Cloud Adoption Framework: execute the cutover", "https://learn.microsoft.com/azure/"
                "cloud-adoption-framework/migration/execution-cutover"),
    "drmigrate": ("Dr Migrate documentation (Altra)", "https://docs.altra.cloud/docs/overview/"),
    "local": ("Migrate VMs to Azure Local with Azure Migrate", "https://learn.microsoft.com/azure/azure-local/migrate/"
              "migration-azure-migrate-overview"),
}

ITEM_STATUS = {"compliant": "met", "partial": "partial", "non_compliant": "gap", "manual": "manual", "info": "manual",
               "no_data": "unknown", "error": "unknown", "not_applicable": "not_applicable", "needs_access": "unknown"}
GAP_DAYS = {"high": 1.0, "medium": 0.75, "low": 0.5}       # fix what a query found
ACTIVITY_DAYS = {"high": 1.0, "medium": 0.75, "low": 0.5}  # confirm or complete a readiness activity
OVERLAP = 0.5  # Dr Migrate's application-centric planning replaces part of the Azure Migrate assessment work


def _ref(*keys: str) -> List[Dict[str, str]]:
    return [{"title": REF[k][0], "url": REF[k][1]} for k in keys if k in REF]


def bundled_items(key: str) -> List[Dict[str, Any]]:
    """Items of a bundled checklist when it was not evaluated: query items are unknown, the rest manual."""
    from .. import checklists as cl
    name = (cl.CATALOG.get(key) or {}).get("bundled")
    if not name:
        return []
    try:
        data = json.loads((cl.BUNDLED_DIR / name).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return []
    return [dict(i, status="no_data" if i.get("graph") else "manual") for i in data.get("items") or []]


def _items(ctx: LayerContext, key: str) -> Tuple[List[Dict[str, Any]], bool]:
    """(items, evaluated) of a migration checklist."""
    if ctx.checklist(key):
        return [i for _, i in ctx.checklist_items(key)], True
    return bundled_items(key), False


def _n(count: int, one: str, many: str = "") -> str:
    return f"{count} {one if count == 1 else (many or one + 's')}"


def _clip(text: str, n: int) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[:n].rsplit(" ", 1)[0] + " …"


def _combine(statuses: Sequence[str]) -> str:
    """Status of a control from its parts: met when all parts are met, gap when nothing is, partial in between."""
    parts = [s for s in statuses if s != "not_applicable"]
    if not parts:
        return "not_applicable"
    known = [s for s in parts if s in ("met", "partial", "gap")]
    if not known:
        return "unknown" if "unknown" in parts else "manual"
    if all(s == "met" for s in parts):
        return "met"
    if all(s == "gap" for s in known) and not [s for s in parts if s == "met"]:
        return "gap"
    return "partial"


def _prerequisites(ctx: LayerContext, estate: Dict[str, int]) -> List[Dict[str, Any]]:
    out = []
    for cid, title, req, fids, action, ws in PREREQUISITES:
        statuses, evidence = [], []
        for fid in fids:
            f = ctx.finding(fid)
            if not f or f.get("status") not in ("pass", "warn", "fail"):
                continue
            statuses.append({"pass": "met", "warn": "partial", "fail": "gap"}[f["status"]])
            evidence.append(f"{fid} {f['status']}: {_clip(f.get('summary') or f.get('title'), 120)}")
        status = _combine(statuses) if statuses else "unknown"
        if cid == "MIG-LZ-04":
            gw = sum(estate.get(t, 0) for t in ("microsoft.network/virtualnetworkgateways",
                                                 "microsoft.network/expressroutecircuits",
                                                 "microsoft.network/vpngateways", "microsoft.network/expressroutegateways"))
            evidence.append(f"{gw} VPN/ExpressRoute gateway(s) or circuit(s) for hybrid connectivity.")
        out.append({
            "id": cid, "group": "landing_zone", "title": title, "requirement": req, "status": status,
            "severity": "high" if cid in ("MIG-LZ-01", "MIG-LZ-02", "MIG-LZ-04") else "medium",
            "evidence": " ".join(evidence) or "The governance findings for this prerequisite were not evaluated.",
            "action": action + " (planned in the governance work packages; confirm before wave 1).",
            # the fix itself is estimated with the governance findings - only the readiness check is counted here
            "effort": "low", "effortDays": 0.25, "phase": "now", "workstream": "migration",
            "references": _ref("caf"), "relatedFindings": list(fids), "relatedChecklistItems": [],
            "dependsOn": [], "frameworks": {}})
    return out


def _subcategory_controls(ctx: LayerContext, key: str, items: List[Dict[str, Any]], evaluated: bool,
                          scale: float, local_target: bool, overlap: float = 1.0) -> List[Dict[str, Any]]:
    by_sub: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for i in items:
        code = (i.get("id") or "").rsplit(".", 1)[0] or (i.get("subcategory") or "?")
        by_sub.setdefault((code, i.get("category") or "", i.get("subcategory") or ""), []).append(i)
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    label = "Dr Migrate" if key == "dr_migrate" else "Azure Migrate"
    out = []
    for (code, cat, sub), its in by_sub.items():
        group = "dr_migrate" if key == "dr_migrate" else CATEGORY_GROUP.get(cat, "plan")
        st_items = [(i, ITEM_STATUS.get(i.get("status") or "manual", "unknown")) for i in its]
        if code == "MIG-C03" and not local_target:
            st_items = [(i, "not_applicable") for i, _ in st_items]
        status = _combine([s for _, s in st_items])
        c = Counter(s for _, s in st_items)
        open_items = [(i, s) for i, s in st_items if s in ("gap", "partial", "manual", "unknown")]
        open_items.sort(key=lambda p: (["gap", "partial", "unknown", "manual"].index(p[1]),
                                       sev_rank.get((p[0].get("severity") or "medium").lower(), 1)))
        days = 0.0
        for i, s in open_items:
            sev = (i.get("severity") or "Medium").lower()
            days += {"gap": GAP_DAYS.get(sev, 0.75), "partial": 0.6 * GAP_DAYS.get(sev, 0.75), "unknown": 0.25}.get(
                s, ACTIVITY_DAYS.get(sev, 1.0))
        if group in ("discover", "migrate", "dr_migrate"):
            days *= scale
        if group == "dr_migrate":
            days *= overlap
        days = round(days * 2) / 2
        sevs = [(i.get("severity") or "Medium").lower() for i, _ in (open_items or st_items)]
        severity = min(sevs, key=lambda s: sev_rank.get(s, 1)) if sevs else "medium"
        queried = c["met"] + c["gap"] + c["partial"]
        if status == "not_applicable":
            evidence = "Azure Local is not a sovereignty target in the questionnaire."
        else:
            evidence = (_n(len(its), "item") + ": " + (f"{c['met']} met, {c['gap']} gaps, {c['partial']} partial by "
                                                         "query; " if queried else "")
                        + f"{c['manual']} to confirm or complete in workshops"
                        + (f"; {_n(c['unknown'], 'query', 'queries')} without a result" if c["unknown"] else "") + "."
                        + ("" if evaluated else " The checklist was not evaluated (run `azgov-assess checklists`)."))
        action = ("Complete: " + "; ".join(f"{i.get('id')} {_clip(i.get('text'), 110)}" for i, _ in open_items[:4])
                  + (f"; and {len(open_items) - 4} more items." if len(open_items) > 4 else ".")) if open_items else ""
        if group == "dr_migrate":
            phase = DRM_PHASE.get(cat, "next")
        else:
            phase = GROUP_PHASE.get(group, "next")
        depends = {"discover": ["MIG-A01"], "migrate": ["MIG-A02", "MIG-B02", "MIG-LZ-01", "MIG-LZ-02", "MIG-LZ-04"],
                   "operate": ["MIG-C02"]}.get(group, [])
        if key == "dr_migrate":
            depends = ["MIG-B01"] if cat in ("Assess", "Plan") else (["MIG-A01"] if cat == "Execute" else [])
        out.append({
            "id": code, "group": group, "title": f"{label}: {sub}",
            "requirement": f"The '{sub}' items of the {label} readiness checklist are in place.",
            "status": status, "severity": severity, "evidence": evidence, "action": action,
            "effort": "low" if days <= 2 else ("medium" if days <= 6 else "high"), "effortDays": days or 0.25,
            "phase": phase, "workstream": "migration",
            "references": [{"title": f"{i.get('id')} guidance", "url": i["link"]} for i in its[:1] if i.get("link")]
                          + (_ref("drmigrate") if key == "dr_migrate" else _ref("catalyst")),
            "relatedFindings": [], "dependsOn": depends, "frameworks": {},
            "relatedChecklistItems": [{"checklist": key, "id": i.get("id"), "guid": i.get("guid")} for i in its],
            "evidenceTable": {"columns": ["Item", "Requirement", "Severity", "Status"],
                              "rows": [[i.get("id"), _clip(i.get("text"), 160), i.get("severity") or "",
                                        s.replace("_", " ")] for i, s in st_items], "total": len(st_items)},
        })
    return out


PHASE_ORDER = {"now": 0, "next": 1, "later": 2}
STATUS_ORDER = {"gap": 0, "partial": 1, "unknown": 2, "manual": 3}


def _actions(controls: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    out = []
    for g, _, _ in GROUPS:
        todo = [c for c in controls if c["group"] == g and c["status"] in STATUS_ORDER]
        todo.sort(key=lambda c: (PHASE_ORDER.get(c["phase"], 1), STATUS_ORDER[c["status"]],
                                 sev_rank.get(c["severity"], 2), c["id"]))
        for i, c in enumerate(todo, 1):
            verb = {"unknown": "Confirm the evidence for: ", "manual": "Complete and confirm: "}.get(c["status"], "")
            out.append({"order": i, "group": g, "title": verb + c["title"], "detail": c["action"],
                        "controls": [c["id"]], "phase": c["phase"], "effort": c["effort"]})
    return out


def evaluate(ctx: LayerContext) -> Dict[str, Any]:
    mig = ctx.intake.get("migration") or {}
    tools = [t for t in mig.get("tools") or CHECKLISTS if t in CHECKLISTS]
    estate = {r.get("type"): int(r.get("n") or 0) for r in ctx.inv("mig_estate") or []}
    servers = mig.get("serverCount")
    scale = min(3.0, 1.0 + float(servers) / 250.0) if isinstance(servers, (int, float)) and servers > 0 else 1.0
    sov = ctx.intake.get("sovereignty") or {}
    local_target = "sovereignty" in (ctx.intake.get("layers") or []) and "local" in (sov.get("targets") or [])
    controls = _prerequisites(ctx, estate)
    coverage = []
    for key in tools:
        items, evaluated = _items(ctx, key)
        overlap = OVERLAP if key == "dr_migrate" and "azure_migrate" in tools else 1.0
        controls += _subcategory_controls(ctx, key, items, evaluated, scale, local_target, overlap)
        st = Counter(ITEM_STATUS.get(i.get("status") or "manual", "unknown") for i in items)
        coverage.append({"checklist": "Dr Migrate" if key == "dr_migrate" else "Azure Migrate (Azure Catalyst)",
                         "items": len(items),
                         "withQuery": sum(1 for i in items if i.get("graph") or i.get("query") or i.get("automated")),
                         "met": st["met"], "gaps": st["gap"] + st["partial"], "toConfirm": st["manual"],
                         "evaluated": "yes" if evaluated else "no"})
    groups = [{"key": k, "title": t, "description": d, "score": score([c for c in controls if c["group"] == k]),
               "counts": counts([c for c in controls if c["group"] == k]), "selected": False}
              for k, t, d in GROUPS if k != "dr_migrate" or "dr_migrate" in tools]
    projects = ctx.inv("mig_projects")
    repl = ctx.inv("mig_replication")
    geos = sorted({p.get("location") or "?" for p in projects or [] if p.get("type") == "microsoft.migrate/migrateprojects"})
    outside: List[str] = []
    if "sovereignty" in (ctx.intake.get("layers") or []) and geos:
        from .sovereignty import boundary_countries, location_inside
        _, countries = boundary_countries(ctx.intake)
        allowed = {r.lower() for r in sov.get("allowedRegions") or []} or None
        outside = [g for g in geos if location_inside(g, allowed, countries) is False]
    from ..intake import MIGRATION_SOURCES
    sources = ", ".join(MIGRATION_SOURCES.get(s, s) for s in mig.get("sources") or []) or "not given"
    extra = {
        "migrationEstate": {
            "azureMigrateProjects": (sum(1 for p in projects if p.get("type") == "microsoft.migrate/migrateprojects")
                                     if projects is not None else "not readable"),
            "projectLocations": ", ".join(geos) or "-",
            "discoverySites": sum(n for t, n in estate.items() if t.startswith("microsoft.offazure/")),
            "replicatingServers": sum(int(r.get("n") or 0) for r in repl) if repl is not None else "not readable",
            "arcEnabledServers": estate.get("microsoft.hybridcompute/machines", 0),
            "azureVirtualMachines": estate.get("microsoft.compute/virtualmachines", 0),
            "sourceEnvironments": sources,
            "serversToMigrate": servers if servers else "not given",
            "targetDate": mig.get("targetDate") or "not given",
        },
        "checklistCoverage": coverage,
    }
    c = counts(controls)
    lz = [x for x in controls if x["group"] == "landing_zone"]
    lz_met = sum(1 for x in lz if x["status"] == "met")
    summary = (f"Landing-zone prerequisites: {lz_met} of {len(lz)} met. "
               + " ".join(f"{cv['checklist']}: {cv['items']} items, {cv['met']} met, {cv['gaps']} gaps by query, "
                          f"{cv['toConfirm']} to confirm or complete." for cv in coverage)
               + f" Overall {c['gap']} gaps and {c['partial']} partially met areas; the actions below are ordered by "
                 "migration phase.")
    notes = [
        "The estimate covers migration readiness and planning; replicating and cutting over the workloads is "
        "estimated per wave once the assessments are done.",
        "Azure Migrate was renamed Azure Catalyst in November 2026; projects, roles and resource types keep their "
        "names.",
        "Landing-zone prerequisites come from the governance findings; their remediation is estimated in the "
        "governance work packages, so the migration plan only counts the readiness check.",
    ]
    if "dr_migrate" in tools:
        notes.append("Dr Migrate runs outside Azure Resource Manager (Azure Marketplace or SaaS); its items are "
                     "confirmed in workshops with the Dr Migrate project data.")
        if "azure_migrate" in tools:
            notes.append("With both tools, Dr Migrate's planning effort is counted at half: its application mapping, "
                         "treatments, business case and waves replace part of the Azure Migrate assessment work.")
    else:
        notes.append("Dr Migrate is not among the migration tools in the questionnaire, so its checklist was skipped.")
    if outside:
        notes.append(f"Azure Migrate project metadata is stored outside the sovereignty boundary: {', '.join(outside)}.")
    if scale > 1:
        notes.append(f"Discovery, migration and Dr Migrate activities are scaled by {scale:.1f} for {servers} servers.")
    return {
        "key": KEY, "title": TITLE, "summary": summary, "score": score(controls),
        "status": "assessed" if ctx.findings else "partial",
        "groups": groups, "controls": controls, "actions": _actions(controls),
        "extra": extra, "notes": notes,
        "references": _ref("catalyst", "whatsnew", "caf", "cutover") + (_ref("drmigrate") if "dr_migrate" in tools
                                                                        else []),
    }
