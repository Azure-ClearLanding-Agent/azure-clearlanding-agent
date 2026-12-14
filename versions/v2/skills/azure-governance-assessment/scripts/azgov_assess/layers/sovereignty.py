"""Sovereignty layer: what the tenant must do to run as a Sovereign Public Cloud, with confidential computing, or as a
Sovereign Private Cloud on Azure Local.

Requirements follow Microsoft's sovereignty model (data residency, encryption at rest and in transit with customer-held
keys, encryption in use with confidential computing; operator-access control; Sovereign Landing Zone policy
initiatives) and the Azure Local / Azure Arc options for a private cloud. Evidence comes from Resource Graph, the
Customer Lockbox and Resource Manager data-boundary APIs, AzGovViz and the governance findings. The result supports
evidence for sovereignty requirements; it is not a compliance attestation.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import LayerContext, counts, score

KEY = "sovereignty"
TITLE = "Sovereignty readiness"
CHECKLISTS: List[str] = []

PROBES = {
    "sov_locations": "resources | summarize n=count() by location=tolower(location), type=tolower(type)",
    "sov_rgLocations": ("resourcecontainers | where type =~ 'microsoft.resources/subscriptions/resourcegroups' "
                        "| summarize n=count() by location=tolower(location)"),
    "sov_policyAssignments": (
        "policyresources | where type =~ 'microsoft.authorization/policyassignments' "
        "| project id, name, displayName=tostring(properties.displayName), "
        "defId=tolower(tostring(properties.policyDefinitionId)), mode=tostring(properties.enforcementMode), "
        "scope=tolower(tostring(properties.scope)), allowed=properties.parameters.listOfAllowedLocations.value"),
    "sov_keyCustody": (
        "resources | where type in~ ('microsoft.storage/storageaccounts','microsoft.compute/disks','microsoft.sql/servers',"
        "'microsoft.sql/managedinstances','microsoft.documentdb/databaseaccounts','microsoft.cognitiveservices/accounts',"
        "'microsoft.containerregistry/registries','microsoft.servicebus/namespaces','microsoft.eventhub/namespaces',"
        "'microsoft.search/searchservices') | extend t=tolower(type) | extend cmk = case("
        "t == 'microsoft.storage/storageaccounts', tostring(properties.encryption.keySource) =~ 'Microsoft.Keyvault', "
        "t == 'microsoft.compute/disks', tostring(properties.encryption.type) contains 'CustomerKey', "
        "t in ('microsoft.sql/servers','microsoft.sql/managedinstances'), isnotempty(tostring(properties.keyId)), "
        "t == 'microsoft.documentdb/databaseaccounts', isnotempty(tostring(properties.keyVaultKeyUri)), "
        "t == 'microsoft.cognitiveservices/accounts', tostring(properties.encryption.keySource) =~ 'Microsoft.KeyVault', "
        "t == 'microsoft.containerregistry/registries', tostring(properties.encryption.status) =~ 'enabled', "
        "t in ('microsoft.servicebus/namespaces','microsoft.eventhub/namespaces'), "
        "tostring(properties.encryption.keySource) =~ 'Microsoft.KeyVault', "
        "t == 'microsoft.search/searchservices', tostring(properties.encryptionWithCmk.enforcement) =~ 'Enabled', false) "
        "| summarize total=count(), cmk=countif(cmk) by type=t"),
    "sov_vms": (
        "resources | where type =~ 'microsoft.compute/virtualmachines' | project id, name, location=tolower(location), "
        "size=tostring(properties.hardwareProfile.vmSize), secType=tostring(properties.securityProfile.securityType), "
        "encHost=tobool(properties.securityProfile.encryptionAtHost), "
        "osDiskSec=tostring(properties.storageProfile.osDisk.managedDisk.securityProfile.securityEncryptionType)"),
    "sov_special": (
        "resources | where type in~ ('microsoft.keyvault/managedhsms','microsoft.attestation/attestationproviders',"
        "'microsoft.confidentialledger/ledgers','microsoft.azurestackhci/clusters','microsoft.hybridcompute/machines',"
        "'microsoft.kubernetes/connectedclusters','microsoft.resourceconnector/appliances',"
        "'microsoft.extendedlocation/customlocations','microsoft.azurestackhci/virtualmachineinstances',"
        "'microsoft.containerinstance/containergroups') "
        "| summarize n=count(), confidential=countif(tostring(properties.sku) =~ 'Confidential') by type=tolower(type)"),
    "sov_keyVaultSku": ("resources | where type =~ 'microsoft.keyvault/vaults' "
                        "| summarize n=count(), premium=countif(tostring(properties.sku.name) =~ 'premium')"),
    "sov_aksPools": ("resources | where type =~ 'microsoft.containerservice/managedclusters' "
                     "| mv-expand pool = properties.agentPoolProfiles "
                     "| project id, size=tostring(pool.vmSize), runtime=tostring(pool.workloadRuntime)"),
}
ARM_PROBES = {"sov_lockbox": ("/providers/Microsoft.CustomerLockbox/tenantOptedIn/{tenantId}", "2018-02-28-preview"),
              "sov_dataBoundary": ("/providers/Microsoft.Resources/dataBoundaries/default", "2024-08-01")}

# --- geography ------------------------------------------------------------------------------------------------------
EU27 = set("AT BE BG HR CY CZ DK EE FI FR DE GR HU IE IT LV LT LU MT NL PL PT RO SK SI ES SE".split())
EFTA = set("IS LI NO CH".split())
EEA = EU27 | set("IS LI NO".split())
REGION_COUNTRY = {
    "northeurope": "IE", "westeurope": "NL", "francecentral": "FR", "francesouth": "FR", "germanywestcentral": "DE",
    "germanynorth": "DE", "swedencentral": "SE", "swedensouth": "SE", "norwayeast": "NO", "norwaywest": "NO",
    "switzerlandnorth": "CH", "switzerlandwest": "CH", "polandcentral": "PL", "italynorth": "IT", "spaincentral": "ES",
    "austriaeast": "AT", "belgiumcentral": "BE", "denmarkeast": "DK", "uksouth": "GB", "ukwest": "GB",
    "eastus": "US", "eastus2": "US", "centralus": "US", "northcentralus": "US", "southcentralus": "US",
    "westcentralus": "US", "westus": "US", "westus2": "US", "westus3": "US", "canadacentral": "CA", "canadaeast": "CA",
    "mexicocentral": "MX", "brazilsouth": "BR", "brazilsoutheast": "BR", "chilecentral": "CL",
    "southeastasia": "SG", "eastasia": "HK", "japaneast": "JP", "japanwest": "JP", "koreacentral": "KR",
    "koreasouth": "KR", "australiaeast": "AU", "australiasoutheast": "AU", "australiacentral": "AU",
    "newzealandnorth": "NZ", "centralindia": "IN", "southindia": "IN", "westindia": "IN", "indonesiacentral": "ID",
    "malaysiawest": "MY", "uaenorth": "AE", "uaecentral": "AE", "qatarcentral": "QA", "israelcentral": "IL",
    "saudiarabiaeast": "SA", "southafricanorth": "ZA", "southafricawest": "ZA",
}
# geography-scoped "locations" some services use instead of a region
GEO_LOCATIONS = {"europe": EU27 | EFTA, "eu": EU27, "germany": {"DE"}, "france": {"FR"}, "switzerland": {"CH"},
                 "norway": {"NO"}, "unitedstates": {"US"}, "unitedkingdom": {"GB"}}
NON_REGIONAL = {"global", "", "none"}

# --- policy definitions / initiatives (built-in GUIDs) ---------------------------------------------------------------
ALLOWED_LOCATIONS = "e56962a6-4747-49cd-b67b-bf8b01975c4c"
ALLOWED_RG_LOCATIONS = "e765b5de-1225-4ba3-bd56-1ac6695af988"
SLZ_GLOBAL = "c1cbff38-87c0-4b9f-9f70-035c7a3b5523"
SLZ_CONFIDENTIAL = "03de05a4-c324-4ccd-882f-a814ea8ab9ea"

CONFIDENTIAL_SIZE = re.compile(r"(?i)^standard_(dc|ec)\d+[a-z]*(a|e)[a-z]*s?_v[56]$|^standard_ncc\d+ads_h100_v5$")
CMK_SERVICES = {
    "microsoft.storage/storageaccounts": "Storage accounts", "microsoft.compute/disks": "Managed disks",
    "microsoft.sql/servers": "Azure SQL servers", "microsoft.sql/managedinstances": "SQL Managed Instances",
    "microsoft.documentdb/databaseaccounts": "Cosmos DB accounts",
    "microsoft.cognitiveservices/accounts": "Azure AI / OpenAI accounts",
    "microsoft.containerregistry/registries": "Container registries",
    "microsoft.servicebus/namespaces": "Service Bus namespaces", "microsoft.eventhub/namespaces": "Event Hubs namespaces",
    "microsoft.search/searchservices": "AI Search services",
}

# What runs on a Sovereign Private Cloud (Azure Local + Azure Arc); None = no local equivalent today.
LOCAL_EQUIVALENT = {
    "microsoft.compute/virtualmachines": "Azure Local VMs",
    "microsoft.compute/disks": "Azure Local VM disks",
    "microsoft.compute/virtualmachinescalesets": "Azure Local VMs (no scale-set equivalent)",
    "microsoft.network/networkinterfaces": "Azure Local logical networks / NICs",
    "microsoft.network/virtualnetworks": "Azure Local logical networks",
    "microsoft.network/networksecuritygroups": "Azure Local network security groups",
    "microsoft.network/loadbalancers": "Software load balancer (SDN)",
    "microsoft.containerservice/managedclusters": "AKS enabled by Azure Arc on Azure Local",
    "microsoft.containerregistry/registries": "Container registry (disconnected operations)",
    "microsoft.keyvault/vaults": "Key Vault (disconnected operations)",
    "microsoft.sql/servers": "SQL Managed Instance enabled by Azure Arc",
    "microsoft.sql/managedinstances": "SQL Managed Instance enabled by Azure Arc",
    "microsoft.dbforpostgresql/flexibleservers": "PostgreSQL enabled by Azure Arc (preview)",
    "microsoft.desktopvirtualization/hostpools": "Azure Virtual Desktop on Azure Local",
    "microsoft.hybridcompute/machines": "Azure Arc-enabled servers",
    "microsoft.kubernetes/connectedclusters": "Azure Arc-enabled Kubernetes",
    "microsoft.storage/storageaccounts": None, "microsoft.web/sites": None, "microsoft.web/serverfarms": None,
    "microsoft.documentdb/databaseaccounts": None, "microsoft.cognitiveservices/accounts": None,
    "microsoft.search/searchservices": None, "microsoft.logic/workflows": None, "microsoft.datafactory/factories": None,
    "microsoft.synapse/workspaces": None, "microsoft.databricks/workspaces": None, "microsoft.servicebus/namespaces": None,
    "microsoft.eventhub/namespaces": None, "microsoft.apimanagement/service": None, "microsoft.cdn/profiles": None,
    "microsoft.network/frontdoors": None, "microsoft.network/applicationgateways": None,
    "microsoft.network/azurefirewalls": None, "microsoft.cache/redis": None,
    "microsoft.machinelearningservices/workspaces": None, "microsoft.app/containerapps": None,
}
# Supporting types that move with their parent or are platform plumbing (not counted in the portability analysis).
SUPPORTING = re.compile(r"^(microsoft\.(insights|alertsmanagement|operationalinsights|operationsmanagement|"
                        r"managedidentity|security|resources|authorization|portal|automation)/|"
                        r"microsoft\.network/(publicipaddresses|privateendpoints|privatednszones.*|networkwatchers.*|"
                        r"dnszones|routetables|natgateways|virtualnetworkgateways|connections|localnetworkgateways)|"
                        r"microsoft\.compute/(snapshots|images|galleries.*|restorepointcollections|sshpublickeys|"
                        r"virtualmachines/extensions)|microsoft\.recoveryservices/)")

REF = {
    "sovereign": ("What is Microsoft Sovereign Cloud?", "https://learn.microsoft.com/azure/azure-sovereign-clouds/"
                  "microsoft-sovereign-cloud"),
    "eudb": ("What is the EU Data Boundary?", "https://learn.microsoft.com/privacy/eudb/eu-data-boundary-learn"),
    "arm_boundary": ("Configure data boundary - Azure Resource Manager", "https://learn.microsoft.com/azure/"
                     "azure-resource-manager/management/manage-data-boundary"),
    "slz": ("Sovereign Landing Zone (SLZ)", "https://learn.microsoft.com/azure/azure-sovereign-clouds/public/"
            "overview-sovereign-landing-zone"),
    "policy": ("Implement controls and principles in the Sovereign Landing Zone (sovereignty baseline policies)",
               "https://learn.microsoft.com/azure/azure-sovereign-clouds/public/implement-controls-principles"),
    "lockbox": ("Customer Lockbox for Microsoft Azure", "https://learn.microsoft.com/azure/security/fundamentals/"
                "customer-lockbox-overview"),
    "cmk": ("Data encryption with customer-managed keys", "https://learn.microsoft.com/azure/security/fundamentals/"
            "encryption-models"),
    "mhsm": ("Azure Key Vault Managed HSM", "https://learn.microsoft.com/azure/key-vault/managed-hsm/overview"),
    "acc": ("Azure confidential computing", "https://learn.microsoft.com/azure/confidential-computing/overview"),
    "cvm": ("Azure confidential VMs", "https://learn.microsoft.com/azure/confidential-computing/confidential-vm-overview"),
    "skr": ("Secure Key Release with confidential computing", "https://learn.microsoft.com/azure/confidential-computing/"
            "concept-skr-attestation"),
    "attest": ("Microsoft Azure Attestation", "https://learn.microsoft.com/azure/attestation/overview"),
    "trusted": ("Trusted launch for Azure VMs", "https://learn.microsoft.com/azure/virtual-machines/trusted-launch"),
    "aks_cc": ("Confidential containers on AKS", "https://learn.microsoft.com/azure/aks/confidential-containers-overview"),
    "local": ("What is Azure Local?", "https://learn.microsoft.com/azure/azure-local/overview"),
    "private": ("What is Sovereign Private Cloud?", "https://learn.microsoft.com/azure/azure-sovereign-clouds/private/"
                "overview/sovereign-private-cloud"),
    "disconnected": ("Disconnected operations for Azure Local", "https://learn.microsoft.com/azure/azure-local/manage/"
                     "disconnected-operations-overview"),
    "arc": ("Azure Arc overview", "https://learn.microsoft.com/azure/azure-arc/overview"),
    "ai_residency": ("Deployment types for Foundry Models", "https://learn.microsoft.com/azure/foundry/foundry-models/"
                     "concepts/deployment-types"),
    "allowed": ("Azure Policy built-in definitions: General (Allowed locations)",
                "https://learn.microsoft.com/azure/governance/policy/samples/built-in-policies#general"),
}

TARGETS = [
    ("cloud", "Sovereign Public Cloud",
     "Azure public regions inside the chosen boundary with sovereignty guardrails: residency policies, customer-held "
     "keys, operator-access approval, logs kept in the boundary."),
    ("cloud_confidential", "Sovereign Public Cloud with confidential computing",
     "Builds on the Sovereign Public Cloud: sensitive workloads also encrypted in use (confidential VMs and containers, "
     "attestation, keys released only to attested hardware). Its score counts the public-cloud requirements too."),
    ("local", "Sovereign Private Cloud on Azure Local",
     "Workloads in the customer's or a partner's datacentre on Azure Local, managed through Azure Arc, connected or "
     "disconnected; only services with a local equivalent can move there."),
]


def _ref(*keys: str) -> List[Dict[str, str]]:
    return [{"title": REF[k][0], "url": REF[k][1]} for k in keys if k in REF]


def boundary_countries(intake: Dict[str, Any]) -> Tuple[str, Optional[set]]:
    """(label, ISO countries) of the residency boundary; None = no restriction."""
    sov = intake.get("sovereignty") or {}
    b = sov.get("boundary") or "eu_data_boundary"
    if b == "none":
        return "No geographic restriction", None
    if b == "eea":
        return "European Economic Area", set(EEA)
    if b == "country":
        countries = set(sov.get("countries") or (intake.get("organization") or {}).get("countries") or [])
        if countries:
            return "Countries: " + ", ".join(sorted(countries)), countries
        return "EU Data Boundary (no country given)", EU27 | EFTA
    return "EU Data Boundary (EU + EFTA)", EU27 | EFTA


def location_inside(location: str, allowed_regions: Optional[set], countries: Optional[set]) -> Optional[bool]:
    """True/False for regional locations; None for global or unknown locations (judged separately)."""
    loc = (location or "").lower().replace(" ", "")
    if loc in NON_REGIONAL:
        return None
    if allowed_regions:
        return loc in allowed_regions
    if countries is None:
        return True
    if loc in GEO_LOCATIONS:
        return GEO_LOCATIONS[loc] <= countries
    country = REGION_COUNTRY.get(loc)
    return None if country is None else country in countries


# --- evidence --------------------------------------------------------------------------------------------------------
def _assignments(ctx: LayerContext, guid: str) -> Optional[List[Dict[str, Any]]]:
    """Assignments of a policy (set) definition: Resource Graph first, else AzGovViz; None = unknown."""
    rows = ctx.inv("sov_policyAssignments")
    if rows is not None:
        return [{"scope": r.get("scope") or "", "mode": r.get("mode") or "Default", "name": r.get("displayName") or r.get("name"),
                 "allowed": r.get("allowed")} for r in rows if guid in (r.get("defId") or "")]
    table = ctx.table("PolicyAssignments")
    if table is None:
        return None
    out, seen = [], set()
    for r in table:
        if guid in (r.get("PolicyId") or "").lower() and r.get("PolicyAssignmentId") not in seen:
            seen.add(r.get("PolicyAssignmentId"))
            out.append({"scope": r.get("PolicyAssignmentScopeName") or r.get("MgId") or r.get("subscriptionId") or "",
                        "mode": r.get("PolicyAssignmentEnforcementMode") or "Default",
                        "name": r.get("PolicyAssignmentDisplayName"), "allowed": None})
    return out


def _assignment_status(found: Optional[List[Dict[str, Any]]]) -> Tuple[str, str]:
    if found is None:
        return "unknown", "policy assignments could not be read"
    if not found:
        return "gap", "not assigned"
    enforced = [a for a in found if (a.get("mode") or "Default").lower() == "default"]
    scopes = ", ".join(sorted({str(a.get("scope")).rsplit("/", 1)[-1] for a in found}))[:200]
    if enforced:
        return "met", f"assigned and enforced ({len(enforced)} of {len(found)} assignment(s); scope {scopes})"
    return "partial", f"assigned in audit mode only (DoNotEnforce) at {scopes}"


def _ai_deployments(ctx: LayerContext) -> Optional[List[Dict[str, str]]]:
    rows = ctx.table("ModelDeploymentInsights")
    if rows is None:
        return None
    return [{"sku": r.get("DeploymentSku") or "", "location": (r.get("Location") or "").lower(),
             "model": r.get("ModelName") or ""} for r in rows if r.get("DeploymentName")]


def gather(ctx: LayerContext) -> Dict[str, Any]:
    """Everything the requirements look at, computed once."""
    intake = ctx.intake or {}
    label, countries = boundary_countries(intake)
    allowed = {r.lower() for r in (intake.get("sovereignty") or {}).get("allowedRegions") or []}
    loc_rows = ctx.inv("sov_locations")
    if loc_rows is None and ctx.inv("locationCounts") is not None:  # base inventory: per location only
        loc_rows = [{"location": r.get("location"), "type": "", "n": r.get("n")} for r in ctx.inv("locationCounts")]
    regions: Dict[str, int] = defaultdict(int)
    outside: Dict[Tuple[str, str], int] = defaultdict(int)
    global_types: Dict[str, int] = defaultdict(int)
    unknown_locs: Dict[str, int] = defaultdict(int)
    inside_n = outside_n = 0
    for r in loc_rows or []:
        loc, n = (r.get("location") or "").lower(), int(r.get("n") or 0)
        regions[loc] += n
        verdict = location_inside(loc, allowed or None, countries)
        if loc in NON_REGIONAL:
            global_types[r.get("type") or "(unknown type)"] += n
        elif verdict is None:
            unknown_locs[loc] += n
        elif verdict:
            inside_n += n
        else:
            outside_n += n
            outside[(r.get("type") or "", loc)] += n
    rg_rows = ctx.inv("sov_rgLocations")
    rg_out = sum(int(r.get("n") or 0) for r in rg_rows or []
                 if location_inside(r.get("location") or "", allowed or None, countries) is False)
    rg_total = sum(int(r.get("n") or 0) for r in rg_rows or [])
    special = {r.get("type"): r for r in ctx.inv("sov_special") or []}
    type_counts = (ctx.inventory or {}).get("typeCountMap") or {}
    return {
        "boundary": label, "countries": countries, "allowed": allowed, "locKnown": loc_rows is not None,
        "regions": dict(regions), "inside": inside_n, "outside": outside_n, "outsideByType": dict(outside),
        "global": dict(global_types), "unknownLocations": dict(unknown_locs),
        "rgKnown": rg_rows is not None, "rgOutside": rg_out, "rgTotal": rg_total,
        "custody": ctx.inv("sov_keyCustody"), "vms": ctx.inv("sov_vms"), "special": special,
        "specialKnown": ctx.inv("sov_special") is not None, "kvSku": (ctx.inv("sov_keyVaultSku") or [None])[0],
        "aksPools": ctx.inv("sov_aksPools"), "lockbox": ctx.inv("sov_lockbox"),
        "lockboxError": ctx.inv_error("sov_lockbox"), "dataBoundary": ctx.inv("sov_dataBoundary"),
        "dataBoundaryError": ctx.inv_error("sov_dataBoundary"), "deployments": _ai_deployments(ctx), "types": type_counts,
    }


def _n(special: Dict[str, Any], t: str) -> int:
    return int((special.get(t) or {}).get("n") or 0)


def _control(cid: str, group: str, title: str, requirement: str, status: str, severity: str, evidence: str,
             action: str, effort: str = "medium", phase: str = "next", refs: Sequence[str] = (),
             findings: Sequence[str] = (), table: Optional[Dict[str, Any]] = None, regs: Sequence[str] = (),
             depends: Sequence[str] = (), workstream: str = "sovereignty") -> Dict[str, Any]:
    out = {"id": cid, "group": group, "title": title, "requirement": requirement, "status": status,
           "severity": severity, "evidence": evidence, "action": action, "effort": effort, "phase": phase,
           "workstream": workstream, "references": _ref(*refs), "relatedFindings": list(findings),
           "dependsOn": list(depends)}
    if table and table.get("rows"):
        out["evidenceTable"] = table
    if regs:
        out["frameworks"] = {"regulations": list(regs)}
    return out


def _finding_status(ctx: LayerContext, fid: str) -> Tuple[str, str]:
    f = ctx.finding(fid)
    if not f:
        return "unknown", f"{fid} not evaluated"
    st = {"pass": "met", "warn": "partial", "fail": "gap"}.get(f.get("status"), "unknown")
    return st, f"{fid}: {f.get('summary') or f.get('title')}"


def _share(part: int, total: int) -> str:
    return f"{part} of {total}" + (f" ({100 * part / total:.0f}%)" if total else "")


# --- Sovereign Public Cloud ------------------------------------------------------------------------------------------
def _cloud(ctx: LayerContext, ev: Dict[str, Any]) -> List[Dict[str, Any]]:
    regs = set(ctx.intake.get("regulations") or [])
    sensitive = ctx.intake.get("dataClassification") in ("confidential", "highly_confidential")
    out = []
    g = "cloud"
    allowed_assign = _assignments(ctx, ALLOWED_LOCATIONS)
    listed = sorted({str(loc).lower() for a in allowed_assign or [] for loc in (a.get("allowed") or [])
                     if isinstance(a.get("allowed"), list)})
    listed_out = [r for r in listed if location_inside(r, None, ev["countries"]) is False]
    decided = bool(ev["allowed"]) or bool(listed)
    out.append(_control(
        "SOV-CL-01", g, "Boundary and approved regions decided",
        "The data boundary and the list of approved Azure regions (including the disaster-recovery region) are decided "
        "and documented.", "manual" if not decided else ("partial" if listed_out and not ev["allowed"] else "met"),
        "high",
        (f"Approved regions from the questionnaire: {', '.join(sorted(ev['allowed']))}." if ev["allowed"] else
         f"Allowed-locations policies list {len(listed)} locations, {len(listed_out)} of them outside the boundary "
         f"({', '.join(listed_out[:8])})." if listed_out else
         f"Allowed-locations policies list: {', '.join(listed)}." if listed else
         f"No approved-region list recorded; boundary from the questionnaire: {ev['boundary']}."),
        "Decide the boundary and the approved regions with legal and the business (primary and DR region; note that "
        "several EU regions have no paired region) and record them in the design authority log.",
        "low", "now", ("eudb", "sovereign"), regs=[r for r in ("gdpr", "nis2", "dora") if r in regs]))
    if not ev["locKnown"]:
        st, evid = "unknown", "Resource locations could not be read."
    else:
        total = ev["inside"] + ev["outside"]
        st = "not_applicable" if not total else ("met" if not ev["outside"] else
                                                 ("partial" if ev["inside"] >= 0.8 * total else "gap"))
        evid = (f"{_share(ev['inside'], total)} regional resources are inside the boundary ({ev['boundary']})"
                + (f"; {ev['outside']} outside" if ev["outside"] else "") + ".")
    top = sorted(ev["outsideByType"].items(), key=lambda kv: -kv[1])[:25]
    out.append(_control(
        "SOV-CL-02", g, "Resources deployed inside the boundary",
        "Every regional resource that stores or processes customer data runs in an approved region.", st, "high", evid,
        "Move or rebuild the resources outside the boundary in approved regions (Azure Resource Mover or redeployment "
        "as code); retire what is no longer needed.", "high", "next", ("eudb",),
        table={"columns": ["Resource type", "Region", "Resources"],
               "rows": [[t or "(all types)", loc, n] for (t, loc), n in top], "total": len(ev["outsideByType"])},
        regs=[r for r in ("gdpr",) if r in regs], depends=["SOV-CL-01"]))
    if ev["rgKnown"] and ev["rgTotal"]:
        st = "met" if not ev["rgOutside"] else "gap"
        evid = f"{ev['rgOutside']} of {ev['rgTotal']} resource groups have their metadata location outside the boundary."
    else:
        st, evid = ("unknown", "Resource-group locations could not be read.") if not ev["rgKnown"] else \
            ("not_applicable", "No resource groups.")
    out.append(_control(
        "SOV-CL-03", g, "Resource-group metadata inside the boundary",
        "Resource groups (which store deployment metadata) are created in approved regions.", st, "medium", evid,
        "Recreate resource groups whose location is outside the boundary in an approved region (resources can be moved "
        "between resource groups) and enforce 'Allowed locations for resource groups'.", "medium", "next", ("eudb",),
        depends=["SOV-CL-01"]))
    glob = sorted(ev["global"].items(), key=lambda kv: -kv[1])
    out.append(_control(
        "SOV-CL-04", g, "Non-regional (global) services reviewed",
        "Global services (for example Front Door, DNS, Traffic Manager, Entra-integrated apps) are reviewed for the data "
        "they handle; 'Allowed locations' does not govern them.",
        "manual" if glob else ("not_applicable" if ev["locKnown"] else "unknown"), "medium",
        (f"{sum(n for _, n in glob)} global resources of {len(glob)} types." if glob else "No global resources found."),
        "Document which global services process customer data and either accept them as residency exceptions or "
        "replace them with regional alternatives.", "low", "next", ("eudb",),
        table={"columns": ["Resource type", "Resources"], "rows": [[t, n] for t, n in glob[:20]], "total": len(glob)}))
    st, evid = _assignment_status(allowed_assign)
    if st == "met" and listed_out:
        st, evid = "partial", evid + f", but it allows {len(listed_out)} location(s) outside the boundary"
    out.append(_control(
        "SOV-CL-05", g, "'Allowed locations' policy enforced",
        "The built-in policy 'Allowed locations' (e56962a6-4747-49cd-b67b-bf8b01975c4c) with the approved regions is "
        "assigned at the top landing-zone management group and enforced (Deny).", st, "high",
        f"Allowed locations: {evid}.",
        "Assign 'Allowed locations' with the approved regions at the intermediate root management group, in audit mode "
        "first, then switch the enforcement mode to Default once the remaining resources are moved.", "low", "now",
        ("allowed", "slz"), findings=["GOV-005"] if ctx.finding("GOV-005") else [], depends=["SOV-CL-01"],
        regs=[r for r in ("gdpr",) if r in regs], workstream="governance"))
    st, evid = _assignment_status(_assignments(ctx, ALLOWED_RG_LOCATIONS))
    out.append(_control(
        "SOV-CL-06", g, "'Allowed locations for resource groups' enforced",
        "The built-in policy 'Allowed locations for resource groups' (e765b5de-1225-4ba3-bd56-1ac6695af988) is "
        "assigned with the approved regions.", st, "medium", f"Allowed locations for resource groups: {evid}.",
        "Assign 'Allowed locations for resource groups' next to 'Allowed locations' (same regions, same scope).",
        "low", "now", ("allowed",), depends=["SOV-CL-01"], workstream="governance"))
    st, evid = _assignment_status(_assignments(ctx, SLZ_GLOBAL))
    out.append(_control(
        "SOV-CL-07", g, "Sovereignty Baseline - Global Policies assigned",
        "The built-in initiative 'Sovereignty Baseline - Global Policies' (c1cbff38-87c0-4b9f-9f70-035c7a3b5523: data "
        "residency and Trusted Launch) is assigned at the sovereign landing-zone scope.", st, "medium",
        f"Sovereignty Baseline - Global Policies: {evid}.",
        "Assign the initiative at the landing-zones management group (audit first), as in the Sovereign Landing Zone, "
        "and review its compliance in the policy dashboard.", "low", "next", ("policy", "slz"), depends=["SOV-CL-05"],
        workstream="governance"))
    lockbox = ev["lockbox"]
    if isinstance(lockbox, dict) and "isOptedIn" in lockbox:
        st = "met" if lockbox.get("isOptedIn") else "gap"
        evid = "Customer Lockbox is " + ("enabled" if lockbox.get("isOptedIn") else "not enabled") + " for the tenant."
    else:
        st, evid = "unknown", f"Customer Lockbox state could not be read ({(ev['lockboxError'] or 'no data')[:120]})."
    out.append(_control(
        "SOV-CL-08", g, "Customer Lockbox enabled",
        "Microsoft engineers need the customer's approval before they can access customer data during support cases.",
        st, "high", evid,
        "Enable Customer Lockbox (a Global Administrator, in the Azure portal under Customer Lockbox; needs a Developer "
        "or higher support plan) and name the approvers (subscription Owners or the Customer Lockbox Approver role).",
        "low", "now", ("lockbox",), regs=[r for r in ("dora", "nis2", "gdpr") if r in regs], workstream="security"))
    custody = ev["custody"]
    if custody is None:
        st, evid, rows = "unknown", "Encryption settings could not be read.", []
    else:
        total = sum(int(r.get("total") or 0) for r in custody)
        cmk = sum(int(r.get("cmk") or 0) for r in custody)
        st = "not_applicable" if not total else ("met" if cmk == total else ("partial" if cmk else "gap"))
        evid = f"{_share(cmk, total)} data-service resources use customer-managed keys."
        rows = [[CMK_SERVICES.get(r.get("type"), r.get("type")), r.get("total"), r.get("cmk")]
                for r in sorted(custody, key=lambda r: -int(r.get("total") or 0))]
    out.append(_control(
        "SOV-CL-09", g, "Customer-managed keys for data at rest",
        "Services that hold customer data encrypt it with keys the customer controls (Key Vault Premium or Managed HSM), "
        "as required for confidential data (Sovereign Landing Zone level L2).", st, "high" if sensitive else "medium", evid,
        "Introduce customer-managed keys for storage, databases, disks (disk encryption sets) and AI services holding "
        "sensitive data; assign the 'Enforce Encryption-at-Rest with CMK' policy initiative in audit mode to track it.",
        "high", "next", ("cmk", "mhsm"), table={"columns": ["Service", "Resources", "With CMK"], "rows": rows},
        depends=["SOV-CL-10"], regs=[r for r in ("gdpr", "dora") if r in regs], workstream="security"))
    kv = ev["kvSku"] or {}
    mhsm = _n(ev["special"], "microsoft.keyvault/managedhsms")
    if not ev["specialKnown"] and not kv:
        st, evid = "unknown", "Key Vault and Managed HSM inventory could not be read."
    elif not kv and not mhsm:  # Managed HSMs known (none), Key Vault SKUs not (AzGovViz-only run)
        st, evid = "unknown", "No Managed HSM found; Key Vault SKUs (Standard / Premium) could not be read."
    else:
        premium = int(kv.get("premium") or 0)
        st = "met" if mhsm else ("partial" if premium else "gap")
        evid = f"{mhsm} Managed HSM(s); {premium} of {int(kv.get('n') or 0)} key vaults are Premium (HSM-backed keys)."
    out.append(_control(
        "SOV-CL-10", g, "Hardware-protected key custody",
        "Keys for customer-managed encryption live in a FIPS 140-3 Level 3 HSM the customer controls (Managed HSM, or "
        "Key Vault Premium for HSM-backed keys) in an approved region, with purge protection.", st,
        "high" if sensitive else "medium", evid,
        "Provision Azure Key Vault Managed HSM (or Key Vault Premium) in an approved region, with purge protection, "
        "local RBAC and a security-domain backup held by the customer.", "medium", "now", ("mhsm", "cmk"),
        workstream="security"))
    kvs = ctx.inv("keyVaults")
    if kvs is None:
        st, evid = "unknown", "Key vault settings could not be read."
    else:
        purge = sum(1 for k in kvs if k.get("purgeProtection"))
        st = "not_applicable" if not kvs else ("met" if purge == len(kvs) else ("partial" if purge else "gap"))
        evid = f"{_share(purge, len(kvs))} key vaults have purge protection."
    out.append(_control(
        "SOV-CL-11", g, "Purge protection on key stores",
        "Key vaults holding encryption keys cannot be purged before the retention period ends.", st, "medium", evid,
        "Enable purge protection on every key vault that holds customer-managed keys (it cannot be switched off later).",
        "low", "now", ("cmk",), findings=[f for f in ("SEC-006",) if ctx.finding(f)], workstream="security"))
    las = ctx.inv("logAnalytics")
    if las is None:
        st, evid = "unknown", "Log Analytics workspaces could not be read."
    else:
        bad = [w for w in las if location_inside(w.get("location") or "", ev["allowed"] or None, ev["countries"]) is False]
        st = "gap" if not las else ("met" if not bad else "partial")
        evid = (f"{len(las) - len(bad)} of {len(las)} Log Analytics workspaces are inside the boundary."
                if las else "No Log Analytics workspace found.")
    out.append(_control(
        "SOV-CL-12", g, "Logs and security data kept in the boundary",
        "Activity logs, diagnostics and security data are collected in workspaces inside the boundary.", st, "medium",
        evid, "Create the central Log Analytics workspace(s) in an approved region, route activity logs and "
              "diagnostics there and remove exports to workspaces outside the boundary.", "medium", "next", ("eudb",),
        findings=[f for f in ("MGT-001", "MGT-002") if ctx.finding(f)], workstream="management"))
    st, evid = _finding_status(ctx, "IAM-008")
    out.append(_control(
        "SOV-CL-13", g, "Just-in-time privileged access",
        "Administrative access to the sovereign environment is time-bound, approved and audited (PIM).", st, "high", evid,
        "Make privileged Azure roles PIM-eligible with approval and justification, and review them quarterly.", "medium",
        "now", ("sovereign",), findings=["IAM-008"], regs=[r for r in ("dora", "nis2") if r in regs],
        workstream="identity"))
    dep = ev["deployments"]
    if dep is None:
        st, evid, rows = "unknown", "Model deployments need AzGovViz 6.7.4+ (Model Deployment Insights).", []
    else:
        outside_skus = [d for d in dep if re.match(r"(?i)^(global|developer)", d["sku"])]
        st = "not_applicable" if not dep else ("met" if not outside_skus else "gap")
        evid = (f"{len(outside_skus)} of {len(dep)} AI model deployments use Global or Developer deployment types "
                "(prompts can be processed outside the boundary)." if dep else "No AI model deployments found.")
        by_sku: Dict[str, int] = defaultdict(int)
        for d in dep:
            by_sku[d["sku"] or "(unknown)"] += 1
        rows = [[s, n] for s, n in sorted(by_sku.items(), key=lambda kv: -kv[1])]
    out.append(_control(
        "SOV-CL-14", g, "AI inference processed inside the boundary",
        "Azure OpenAI / Foundry model deployments use Standard (regional) or EU Data Zone deployment types, so prompts "
        "and completions are processed inside the boundary.", st, "high", evid,
        "Redeploy Global / Developer deployments as Data Zone (EU) or Standard deployments in approved regions, and "
        "deny Global SKUs with a custom Azure Policy on Microsoft.CognitiveServices/accounts/deployments.",
        "medium", "next", ("ai_residency",), table={"columns": ["Deployment type", "Deployments"], "rows": rows},
        regs=[r for r in ("gdpr", "eu_ai_act") if r in regs], workstream="ai_security"))
    country = (ctx.tenant or {}).get("countryCode")
    st = "manual"
    evid = (f"Tenant address country {country}; the Microsoft Entra ID data location is fixed when the tenant is "
            "created." if country else "Tenant country not available.")
    out.append(_control(
        "SOV-CL-15", g, "Residency exceptions documented",
        "Data that the platform processes outside the boundary is known and accepted: Microsoft Entra ID components, "
        "Resource Graph and Azure Policy metadata, support data, global services.", st, "low", evid,
        "Write the residency-exception register from Microsoft's EU Data Boundary documentation and get it accepted "
        "by the data-protection officer.", "low", "next", ("eudb",), regs=[r for r in ("gdpr",) if r in regs]))
    boundary = ev["dataBoundary"]
    value = str((boundary.get("properties") or {}).get("dataBoundary") or "") if isinstance(boundary, dict) else ""
    if ev["countries"] is None or not ev["countries"] <= (EU27 | EFTA):
        st, evid = "not_applicable", (f"The boundary ({ev['boundary']}) is not limited to EU and EFTA countries, so the "
                                      "EU data boundary of Azure Resource Manager does not apply.")
    elif not value:
        st, evid = "unknown", ("The Azure Resource Manager data boundary could not be read "
                               f"({(ev['dataBoundaryError'] or 'no data')[:120]}).")
    elif value.upper() == "EU":
        st, evid = "met", "The tenant is opted into the EU data boundary of Azure Resource Manager."
    else:
        st, evid = "gap", (f"The tenant's Azure Resource Manager data boundary is {value}"
                           f"{' (the default)' if value.lower() == 'global' else ''}: Resource Manager does not "
                           "restrict deployments to EU regions, and Professional Services Data is not stored in the EU "
                           "Data Boundary.")
    out.append(_control(
        "SOV-CL-16", g, "Azure Resource Manager data boundary set to EU",
        "The tenant is opted into the EU data boundary of Azure Resource Manager (Microsoft.Resources/dataBoundaries), "
        "so Professional Services Data is stored in the EU Data Boundary and Resource Manager deploys only to EU "
        "regions.", st, "high" if sensitive else "medium", evid,
        "The data boundary can be set only on a new tenant, before it has management groups, subscriptions or "
        "resources, and cannot be changed afterwards. For this tenant, record it as a residency exception "
        "(SOV-CL-15); where the requirement is strict, create a new tenant with the EU data boundary for the sovereign "
        "workloads and redeploy them there (subscriptions cannot be moved into or out of such a tenant).",
        "high", "later", ("arm_boundary", "eudb"), regs=[r for r in ("gdpr",) if r in regs], depends=["SOV-CL-01"]))
    return out


# --- Sovereign Public Cloud with confidential computing --------------------------------------------------------------
def _confidential(ctx: LayerContext, ev: Dict[str, Any]) -> List[Dict[str, Any]]:
    g = "cloud_confidential"
    out = []
    st, evid = _assignment_status(_assignments(ctx, SLZ_CONFIDENTIAL))
    out.append(_control(
        "SOV-CC-01", g, "Sovereignty Baseline - Confidential Policies assigned",
        "The built-in initiative 'Sovereignty Baseline - Confidential Policies' (03de05a4-c324-4ccd-882f-a814ea8ab9ea: "
        "residency, customer-managed keys, confidential computing SKUs) is assigned at the confidential landing-zone "
        "scope.", st, "high", f"Sovereignty Baseline - Confidential Policies: {evid}.",
        "Create a 'Confidential' landing-zone management group (as in the Sovereign Landing Zone) and assign the "
        "initiative there, audit first.", "medium", "next", ("policy", "slz"), depends=["SOV-CL-07"],
        workstream="governance"))
    vms = ev["vms"]
    if vms is None:
        st, evid, cvms = "unknown", "Virtual machine settings could not be read.", []
    else:
        cvms = [v for v in vms if (v.get("secType") or "").lower() == "confidentialvm"
                or CONFIDENTIAL_SIZE.match(v.get("size") or "")]
        st = "not_applicable" if not vms else ("met" if len(cvms) == len(vms) else ("partial" if cvms else "gap"))
        evid = f"{_share(len(cvms), len(vms))} virtual machines are confidential VMs."
    sizes: Dict[str, int] = defaultdict(int)
    for v in vms or []:
        sizes[v.get("size") or "(unknown)"] += 1
    out.append(_control(
        "SOV-CC-02", g, "Confidential VMs for sensitive workloads",
        "Virtual machines that process sensitive data run as confidential VMs (AMD SEV-SNP DCas/ECas v5-v6 or Intel TDX "
        "DCes/ECes v6) with memory encrypted in use.", st, "high", evid,
        "Rebuild the sensitive workloads on confidential VM sizes (a running VM cannot be converted; plan for no Azure "
        "Site Recovery, no live migration and confidential OS disks up to 128 GB).", "high", "later", ("cvm", "acc"),
        table={"columns": ["VM size", "VMs"], "rows": [[s, n] for s, n in sorted(sizes.items(), key=lambda kv: -kv[1])][:20]},
        depends=["SOV-CC-01", "SOV-CC-06"]))
    if vms is None:
        st, evid = "unknown", "Virtual machine settings could not be read."
    elif not cvms:
        st, evid = "not_applicable", "No confidential VMs yet."
    else:
        enc = [v for v in cvms if (v.get("osDiskSec") or "").lower() == "diskwithvmgueststate"]
        st = "met" if len(enc) == len(cvms) else ("partial" if enc else "gap")
        evid = f"{_share(len(enc), len(cvms))} confidential VMs use confidential OS disk encryption."
    out.append(_control(
        "SOV-CC-03", g, "Confidential OS disk encryption",
        "Confidential VMs bind the OS disk encryption to the VM's TPM (DiskWithVMGuestState), ideally with a customer "
        "key.", st, "medium", evid,
        "Deploy confidential VMs with confidential OS disk encryption and a customer-managed key in Managed HSM.",
        "medium", "later", ("cvm",), depends=["SOV-CC-02"]))
    if vms is None:
        st, evid = "unknown", "Virtual machine settings could not be read."
    else:
        tl = [v for v in vms if (v.get("secType") or "").lower() in ("trustedlaunch", "confidentialvm")]
        st = "not_applicable" if not vms else ("met" if len(tl) == len(vms) else ("partial" if tl else "gap"))
        evid = f"{_share(len(tl), len(vms))} VMs use Trusted Launch or are confidential VMs."
    out.append(_control(
        "SOV-CC-04", g, "Trusted Launch (secure boot, vTPM) for other VMs",
        "VMs that are not confidential use Trusted Launch, so the boot chain is measured (sovereignty objective SO-5).",
        st, "medium", evid, "Enable Trusted Launch on supported Gen2 VMs (in place for existing Gen2 VMs) and set it as "
                            "the default for new deployments.", "medium", "next", ("trusted",),
        depends=["SOV-CL-07"]))
    if vms is None:
        st, evid = "unknown", "Virtual machine settings could not be read."
    else:
        eh = [v for v in vms if v.get("encHost")]
        st = "not_applicable" if not vms else ("met" if len(eh) == len(vms) else ("partial" if eh else "gap"))
        evid = f"{_share(len(eh), len(vms))} VMs use encryption at host."
    out.append(_control(
        "SOV-CC-05", g, "Encryption at host for VM disks and caches",
        "Temporary disks and disk caches are encrypted on the host, closing the gap left by server-side encryption.", st,
        "low", evid, "Register the EncryptionAtHost feature and enable encryption at host on the VMs.", "low", "next",
        ("cmk",)))
    attest = _n(ev["special"], "microsoft.attestation/attestationproviders")
    st = "unknown" if not ev["specialKnown"] else ("met" if attest else "gap")
    out.append(_control(
        "SOV-CC-06", g, "Attestation service in place",
        "Azure Attestation (or the shared regional provider with a customer policy) verifies the trusted execution "
        "environment before keys are released.", st, "medium",
        f"{attest} attestation provider(s) found." if ev["specialKnown"] else "Inventory could not be read.",
        "Create an Azure Attestation provider in an approved region with a customer-defined attestation policy.",
        "low", "next", ("attest",), depends=["SOV-CC-07"]))
    mhsm = _n(ev["special"], "microsoft.keyvault/managedhsms")
    st = "unknown" if not ev["specialKnown"] else ("met" if mhsm else "gap")
    out.append(_control(
        "SOV-CC-07", g, "Secure Key Release from Managed HSM",
        "Keys for confidential workloads are exportable only to attested confidential VMs or containers (Secure Key "
        "Release policy on Managed HSM).", st, "high",
        f"{mhsm} Managed HSM(s) found." if ev["specialKnown"] else "Inventory could not be read.",
        "Use Managed HSM keys with a release policy bound to the attestation provider for the confidential workloads.",
        "medium", "next", ("skr", "mhsm"), depends=["SOV-CL-10"], workstream="security"))
    pools = ev["aksPools"]
    aci = ev["special"].get("microsoft.containerinstance/containergroups") or {}
    if (pools is None and not ev["specialKnown"]) or (pools is None and ev["types"].get(
            "microsoft.containerservice/managedclusters")) or (aci.get("n") and aci.get("confidential") is None):
        st, evid = "unknown", "Container inventory could not be read (AKS node pools or container group SKUs)."
    else:
        conf_pools = [p for p in pools or [] if CONFIDENTIAL_SIZE.match(p.get("size") or "")
                      or "kata" in (p.get("runtime") or "").lower()]
        total = len(pools or []) + int(aci.get("n") or 0)
        conf = len(conf_pools) + int(aci.get("confidential") or 0)
        st = "not_applicable" if not total else ("met" if conf == total else ("partial" if conf else "gap"))
        evid = (f"{_share(conf, total)} AKS node pools and container groups are confidential."
                if total else "No AKS clusters or container groups found.")
    out.append(_control(
        "SOV-CC-08", g, "Confidential containers for sensitive container workloads",
        "Containers that process sensitive data run on confidential node pools (AKS) or confidential container groups "
        "(ACI).", st, "medium", evid,
        "Add confidential VM node pools to AKS (or use confidential ACI container groups) for the sensitive services; "
        "AKS confidential containers with Kata are still preview - check the status before committing.", "high",
        "later", ("aks_cc", "acc"), depends=["SOV-CC-01"]))
    out.append(_control(
        "SOV-CC-09", g, "Confidential computing fit per workload",
        "Each sensitive workload is checked against confidential computing constraints (no Azure Site Recovery or live "
        "migration for confidential VMs, size families per region, SQL Always Encrypted with VBS enclaves - Intel SGX "
        "support ends 31 October 2027).", "manual", "medium",
        f"{len(vms or [])} VMs in scope; workload classification needed to select which must be encrypted in use.",
        "Classify the workloads (data classification), pick those that need encryption in use and validate each one "
        "against the confidential computing constraints in a proof of concept.", "medium", "now", ("acc", "cvm")))
    return out


# --- Sovereign Private Cloud on Azure Local --------------------------------------------------------------------------
def portability(types: Dict[str, int]) -> List[Dict[str, Any]]:
    rows = []
    for t, n in sorted(types.items(), key=lambda kv: -kv[1]):
        if not t or "/" not in t or SUPPORTING.match(t) or t.startswith("microsoft.resources/"):
            continue
        if t in LOCAL_EQUIVALENT:
            eq = LOCAL_EQUIVALENT[t]
            rows.append({"type": t, "resources": n, "localEquivalent": eq or "none - stays in a public region or is "
                                                                             "replaced", "portable": eq is not None})
        else:
            rows.append({"type": t, "resources": n, "localEquivalent": "to be assessed", "portable": None})
    return rows


def _local(ctx: LayerContext, ev: Dict[str, Any]) -> List[Dict[str, Any]]:
    g = "local"
    out = []
    sp, known = ev["special"], ev["specialKnown"]
    conn = (ctx.intake.get("sovereignty") or {}).get("connectivity") or "connected"
    clusters = _n(sp, "microsoft.azurestackhci/clusters")
    out.append(_control(
        "SOV-LO-01", g, "Azure Local instance deployed and registered",
        "An Azure Local instance on validated hardware is deployed in the customer's or a partner's datacentre and "
        "registered with Azure Arc.", "unknown" if not known else ("met" if clusters else "gap"), "high",
        f"{clusters} Azure Local instance(s) registered." if known else "Inventory could not be read.",
        "Size the workloads that must move, choose validated Azure Local hardware (an Integrated System or Validated "
        "Node from the catalogue), deploy the instance and register it with Azure Arc.", "high", "next", ("local",),
        depends=["SOV-LO-03", "SOV-LO-05"]))
    bridge = _n(sp, "microsoft.resourceconnector/appliances") + _n(sp, "microsoft.extendedlocation/customlocations")
    out.append(_control(
        "SOV-LO-02", g, "Arc resource bridge and custom location",
        "The Arc resource bridge and a custom location let Azure Local VMs, AKS and data services be managed through "
        "Azure Resource Manager.", "unknown" if not known else ("met" if bridge else "gap"), "medium",
        f"{_n(sp, 'microsoft.resourceconnector/appliances')} resource bridge(s), "
        f"{_n(sp, 'microsoft.extendedlocation/customlocations')} custom location(s)." if known else
        "Inventory could not be read.",
        "Deploy the Arc resource bridge and custom location as part of the Azure Local deployment.", "medium", "next",
        ("local", "arc"), depends=["SOV-LO-01"]))
    disconnected = conn == "disconnected"
    out.append(_control(
        "SOV-LO-03", g, "Connectivity model and its prerequisites",
        "The private cloud's connectivity is decided: connected (control plane in an Azure region), intermittently "
        "connected, or disconnected (local control plane, Azure Local disconnected operations).", "manual",
        "high" if disconnected else "medium",
        f"Questionnaire answer: {conn}." + (" Disconnected operations need a supported Azure Local release, an eligible "
                                            "agreement and support plan, and a dedicated management cluster."
                                            if disconnected else ""),
        ("Confirm eligibility for Azure Local disconnected operations with Microsoft, plan the management cluster and "
         "the offline update and licensing process." if disconnected else
         "Confirm that a connected control plane in an approved Azure region meets the sovereignty requirement; "
         "otherwise plan for disconnected operations."), "medium", "now", ("disconnected", "local")))
    arc = _n(sp, "microsoft.hybridcompute/machines") + _n(sp, "microsoft.kubernetes/connectedclusters")
    out.append(_control(
        "SOV-LO-04", g, "Hybrid estate governed through Azure Arc",
        "On-premises servers and Kubernetes clusters are Arc-enabled so Azure Policy, Defender for Cloud and Azure "
        "Monitor cover them.", "unknown" if not known else ("met" if arc else "gap"), "medium",
        f"{_n(sp, 'microsoft.hybridcompute/machines')} Arc-enabled server(s), "
        f"{_n(sp, 'microsoft.kubernetes/connectedclusters')} Arc-enabled Kubernetes cluster(s)." if known else
        "Inventory could not be read.",
        "Arc-enable the on-premises servers and clusters and extend the landing-zone policies, Defender for Cloud and "
        "monitoring to them.", "medium", "next", ("arc",)))
    rows = portability(ev["types"])
    movable = [r for r in rows if r["portable"]]
    blocked = [r for r in rows if r["portable"] is False]
    st = "not_applicable" if not rows else ("met" if not blocked and movable else ("partial" if movable else "gap"))
    out.append(_control(
        "SOV-LO-05", g, "Workloads that can run on Azure Local",
        "Each workload is mapped to an Azure Local / Arc equivalent; services without one stay in a sovereign public "
        "region or are replaced.", st if ev["types"] else "unknown", "high",
        (f"{sum(r['resources'] for r in movable)} resources ({len(movable)} types) have a local equivalent; "
         f"{sum(r['resources'] for r in blocked)} resources ({len(blocked)} types) have none."
         if rows else "No resource inventory."),
        "Decide per workload: move to Azure Local (VMs, AKS, Arc-enabled SQL), keep in a sovereign public region, or "
        "replace the PaaS service (for example App Service or Cosmos DB) with a containerised alternative.", "high",
        "now", ("local",), table={"columns": ["Resource type", "Resources", "On Azure Local"],
                                  "rows": [[r["type"], r["resources"], r["localEquivalent"]] for r in rows[:30]],
                                  "total": len(rows)}))
    for cid, title, req, action, sev in (
            ("SOV-LO-06", "Identity for local operations",
             "Administrators and workloads can authenticate when the private cloud is isolated (Active Directory / local "
             "identity, break-glass accounts), and the dependency on Microsoft Entra ID is understood.",
             "Design the identity model for the private cloud (AD DS integration, local identity for disconnected "
             "operations, break-glass procedure).", "high"),
            ("SOV-LO-07", "Local key management and PKI",
             "Encryption keys and certificates for the private cloud are issued and stored locally (Key Vault in "
             "disconnected operations, HSM, internal PKI).",
             "Design key management and the certificate authority for the private cloud, including rotation and backup.",
             "high"),
            ("SOV-LO-08", "Update and lifecycle process",
             "Azure Local solution updates, firmware and drivers are applied on a defined cadence (offline update "
             "packages when disconnected).",
             "Define the update ring, maintenance windows and the offline update process with the hardware vendor.",
             "medium"),
            ("SOV-LO-09", "Backup and disaster recovery for the private cloud",
             "Workloads on Azure Local are backed up and can be recovered at a second site without leaving the boundary.",
             "Design backup (for example Azure Backup Server or a partner solution) and a second-site recovery plan.",
             "medium"),
            ("SOV-LO-10", "Operating model and skills",
             "A team (or managed-service partner) operates the hardware, Azure Local and Arc services 24x7 with runbooks.",
             "Agree the operating model (in-house or partner), staff skills and runbooks before go-live.", "low")):
        out.append(_control(cid, g, title, req, "manual", sev, "Not visible in Azure; confirm in a workshop.", action,
                            "medium", "now" if cid in ("SOV-LO-06", "SOV-LO-07") else "next", ("local",),
                            depends=["SOV-LO-03"]))
    return out


# --- result -----------------------------------------------------------------------------------------------------------
PHASE_ORDER = {"now": 0, "next": 1, "later": 2}
STATUS_ORDER = {"gap": 0, "partial": 1, "manual": 2, "unknown": 3}


def _actions(controls: List[Dict[str, Any]], groups: Iterable[str]) -> List[Dict[str, Any]]:
    """Ordered 'what you need to do' per target: phase, then dependencies (catalogue order), then severity."""
    out = []
    for g in groups:
        todo = [c for c in controls if c["group"] == g and c["status"] in STATUS_ORDER]
        index = {c["id"]: i for i, c in enumerate(controls)}
        todo.sort(key=lambda c: (PHASE_ORDER.get(c["phase"], 1), index[c["id"]]))
        for c in todo:
            verb = {"unknown": "Confirm the evidence for: ", "manual": "Decide and document: "}.get(c["status"], "")
            out.append({"order": len([a for a in out if a["group"] == g]) + 1, "group": g,
                        "title": verb + c["title"], "detail": c["action"], "controls": [c["id"]],
                        "phase": c["phase"], "effort": c["effort"]})
    return out


def evaluate(ctx: LayerContext) -> Dict[str, Any]:
    ev = gather(ctx)
    targets = {k for k, _, _ in TARGETS}
    selected = [t for t in (ctx.intake.get("sovereignty") or {}).get("targets") or [] if t in targets]
    cloud, conf, local = _cloud(ctx, ev), _confidential(ctx, ev), _local(ctx, ev)
    controls = cloud + conf + local
    group_controls = {"cloud": cloud, "cloud_confidential": cloud + conf, "local": local}
    groups = []
    for key, title, desc in TARGETS:
        groups.append({"key": key, "title": title, "description": desc, "score": score(group_controls[key]),
                       "counts": counts([c for c in controls if c["group"] == key]), "selected": key in selected})
    focus = selected or [k for k, _, _ in TARGETS]
    focus_controls = [c for c in controls if c["group"] in focus or (c["group"] == "cloud" and "cloud_confidential" in focus)]
    actions = _actions(controls, focus)
    best = {g["key"]: g["score"] for g in groups}
    lines = []
    for key in focus:
        title = next(t for k, t, _ in TARGETS if k == key)
        c = counts(group_controls[key])
        lines.append(f"**{title}**: readiness {best[key] if best[key] is not None else 'n/a'} / 100 "
                     f"({c['gap']} gaps, {c['partial']} partial, {c['manual']} decisions to take)")
    region_rows = sorted(({"region": loc or "(none)", "country": REGION_COUNTRY.get(loc, "-"), "resources": n,
                           "insideBoundary": {True: "yes", False: "no", None: "n/a (global)"}[
                               location_inside(loc, ev["allowed"] or None, ev["countries"])]}
                          for loc, n in ev["regions"].items()), key=lambda r: -r["resources"])
    summary = (f"Boundary: {ev['boundary']}. " + "; ".join(lines) + ". "
               + (f"{ev['outside']} regional resources are outside the boundary. " if ev["outside"] else "")
               + "The actions below are ordered by phase and dependency.")
    return {
        "key": KEY, "title": TITLE, "summary": summary, "score": score(focus_controls),
        "status": "assessed" if ev["locKnown"] else "partial",
        "groups": groups, "controls": controls, "actions": actions,
        "extra": {
            "boundary": {"name": ev["boundary"], "countries": sorted(ev["countries"]) if ev["countries"] else "any",
                         "approvedRegions": sorted(ev["allowed"]) or "derived from the boundary"},
            "regions": region_rows[:30],
            "outOfBoundary": [{"type": t, "region": loc, "resources": n}
                              for (t, loc), n in sorted(ev["outsideByType"].items(), key=lambda kv: -kv[1])[:30]],
            "portability": [{k: v for k, v in r.items() if k != "portable"} for r in portability(ev["types"])[:30]],
        },
        "notes": [
            "The result supports evidence for sovereignty requirements; it does not certify compliance with any "
            "regulation or the EU Data Boundary.",
            "Resource Graph, Azure Policy and Azure Resource Manager metadata are themselves processed outside the EU "
            "Data Boundary; keep the assessment output local.",
            "The confidential-computing score includes the Sovereign Public Cloud requirements it builds on.",
            "Data Guardian, External Key Management and support contracts are not visible in Azure Resource Manager; "
            "confirm them with Microsoft.",
        ],
        "references": _ref("sovereign", "eudb", "slz", "policy", "acc", "private", "local"),
    }
