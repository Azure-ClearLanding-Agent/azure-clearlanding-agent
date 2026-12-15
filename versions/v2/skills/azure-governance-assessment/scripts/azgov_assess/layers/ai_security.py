"""AI security layer: the AI estate, its guardrails and an AI risk register.

Controls come from the Azure review checklists' AI content - the AI Landing Zone checklist (the review-checklists
Excel `ai_lz_checklist.en.xlsx`) and the Azure OpenAI / Azure Machine Learning Well-Architected service guides - and
are checked against Resource Graph evidence, AzGovViz Model Deployment Insights and the governance findings. Each
control maps to the OWASP Top 10 for LLM Applications (2025) and MITRE ATLAS; the risk register rates every OWASP risk
from the exposure found and the data classification given in the questionnaire.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import LayerContext, counts, score

KEY = "ai_security"
TITLE = "AI security risks"
CHECKLISTS = ["ai_lz", "azureopenai_sg", "azuremachinelearning_sg"]

PROBES = {
    "ai_accounts": (
        "resources | where type =~ 'microsoft.cognitiveservices/accounts' | project id, name, kind, "
        "location=tolower(location), sku=tostring(sku.name), publicNetworkAccess=tostring(properties.publicNetworkAccess), "
        "defaultAction=tostring(properties.networkAcls.defaultAction), "
        "privateEndpoints=array_length(properties.privateEndpointConnections), "
        "disableLocalAuth=tobool(properties.disableLocalAuth), keySource=tostring(properties.encryption.keySource), "
        "identity=tostring(identity.type), restrictOutbound=tobool(properties.restrictOutboundNetworkAccess), "
        "subscriptionId"),
    "ai_workspaces": (
        "resources | where type =~ 'microsoft.machinelearningservices/workspaces' | project id, name, kind, "
        "publicNetworkAccess=tostring(properties.publicNetworkAccess), "
        "isolation=tostring(properties.managedNetwork.isolationMode), hbi=tobool(properties.hbiWorkspace), "
        "cmk=isnotempty(tostring(properties.encryption.keyVaultProperties.keyIdentifier)), subscriptionId"),
    "ai_search": (
        "resources | where type =~ 'microsoft.search/searchservices' | project id, name, "
        "publicNetworkAccess=tostring(properties.publicNetworkAccess), disableLocalAuth=tobool(properties.disableLocalAuth), "
        "privateEndpoints=array_length(properties.privateEndpointConnections), "
        "cmk=tostring(properties.encryptionWithCmk.enforcement), subscriptionId"),
    "ai_endpoints": (
        "resources | where type in~ ('microsoft.machinelearningservices/workspaces/onlineendpoints',"
        "'microsoft.machinelearningservices/workspaces/serverlessendpoints') | project id, name, type=tolower(type), "
        "authMode=tostring(properties.authMode), publicNetworkAccess=tostring(properties.publicNetworkAccess), "
        "subscriptionId"),
    "ai_related": ("resources | where type in~ ('microsoft.apimanagement/service','microsoft.purview/accounts',"
                   "'microsoft.botservice/botservices') | summarize n=count() by type=tolower(type)"),
    "ai_policyStates": (
        "policyresources | where type =~ 'microsoft.policyinsights/policystates' "
        "| extend rt=tolower(tostring(properties.resourceType)) "
        "| where rt in ('microsoft.cognitiveservices/accounts','microsoft.machinelearningservices/workspaces',"
        "'microsoft.search/searchservices') | summarize policies=dcount(tostring(properties.policyDefinitionId)), "
        "nonCompliant=countif(tostring(properties.complianceState) =~ 'NonCompliant'), evaluations=count() by type=rt"),
}

OWASP = {
    "LLM01": "Prompt Injection", "LLM02": "Sensitive Information Disclosure", "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning", "LLM05": "Improper Output Handling", "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage", "LLM08": "Vector and Embedding Weaknesses", "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}
ATLAS = {
    "AML.T0051": "LLM Prompt Injection", "AML.T0054": "LLM Jailbreak", "AML.T0057": "LLM Data Leakage",
    "AML.T0024": "Exfiltration via AI Inference API", "AML.T0040": "AI Model Inference API Access",
    "AML.T0010": "AI Supply Chain Compromise", "AML.T0020": "Poison Training Data",
    "AML.T0029": "Denial of AI Service", "AML.T0034": "Cost Harvesting", "AML.T0012": "Valid Accounts",
    "AML.T0048": "External Harms",
}
FAMILIES = [
    ("access", "Identity and access", "Who and what can call the models: keyless Entra ID authentication, managed "
                                      "identities, least privilege."),
    ("network", "Network isolation and exfiltration", "Private endpoints, restricted outbound traffic, a gateway in "
                                                      "front of the models."),
    ("data", "Data protection and residency", "Customer-managed keys, where prompts are processed, RAG data stores, "
                                              "classification."),
    ("threat", "Threat protection and monitoring", "Defender for AI, logging, alerting and incident response."),
    ("responsible", "Responsible AI and content safety", "Content filters, Prompt Shields, groundedness, human "
                                                         "oversight, red teaming."),
    ("governance", "AI governance and lifecycle", "Inventory and risk classification, approved models, policy "
                                                  "guardrails."),
]
REF = {
    "ailz": ("Azure AI Landing Zone checklist (Azure/review-checklists)",
             "https://github.com/Azure/review-checklists/blob/main/checklists/ai_lz_checklist.en.json"),
    "aoai_sec": ("Azure OpenAI security baseline", "https://learn.microsoft.com/security/benchmark/azure/baselines/"
                 "azure-openai-security-baseline"),
    "keyless": ("Disable local authentication in Azure AI services", "https://learn.microsoft.com/azure/ai-services/"
                "disable-local-auth"),
    "network": ("Configure virtual networks for Azure AI services", "https://learn.microsoft.com/azure/ai-services/"
                "cognitive-services-virtual-networks"),
    "outbound": ("Data loss prevention for Azure AI services", "https://learn.microsoft.com/azure/ai-services/"
                 "cognitive-services-data-loss-prevention"),
    "cmk": ("Customer-managed keys for Azure OpenAI", "https://learn.microsoft.com/azure/foundry-classic/openai/"
            "encrypt-data-at-rest"),
    "defender": ("AI threat protection in Microsoft Defender for Cloud", "https://learn.microsoft.com/azure/"
                 "defender-for-cloud/ai-threat-protection"),
    "gateway": ("AI gateway capabilities in Azure API Management", "https://learn.microsoft.com/azure/api-management/"
                "genai-gateway-capabilities"),
    "residency": ("Deployment types for Foundry Models", "https://learn.microsoft.com/azure/foundry/foundry-models/"
                  "concepts/deployment-types"),
    "content": ("Content filtering for Foundry Models", "https://learn.microsoft.com/azure/foundry-classic/"
                "foundry-models/concepts/content-filter"),
    "shields": ("Prompt Shields in Azure AI Content Safety", "https://learn.microsoft.com/azure/ai-services/"
                "content-safety/concepts/jailbreak-detection"),
    "search": ("Security in Azure AI Search", "https://learn.microsoft.com/azure/search/search-security-built-in"),
    "mlnet": ("Managed network isolation for Azure Machine Learning", "https://learn.microsoft.com/azure/"
              "machine-learning/how-to-managed-network"),
    "endpoints": ("Network isolation with managed online endpoints", "https://learn.microsoft.com/azure/"
                  "machine-learning/concept-secure-online-endpoint"),
    "endpoint_auth": ("Authenticate clients for online endpoints", "https://learn.microsoft.com/azure/"
                      "machine-learning/how-to-authenticate-online-endpoint"),
    "serverless": ("Deploy models as serverless API deployments", "https://learn.microsoft.com/azure/"
                   "machine-learning/how-to-deploy-models-serverless"),
    "redteam": ("Planning red teaming for large language models", "https://learn.microsoft.com/azure/foundry/"
                "openai/concepts/red-teaming"),
    "owasp": ("OWASP Top 10 for LLM Applications 2025", "https://genai.owasp.org/llm-top-10/"),
    "atlas": ("MITRE ATLAS", "https://atlas.mitre.org/"),
    "purview": ("Microsoft Purview data security for AI", "https://learn.microsoft.com/purview/ai-microsoft-purview"),
    "monitor": ("Monitor Azure OpenAI", "https://learn.microsoft.com/azure/foundry-classic/openai/how-to/"
                "monitor-openai"),
}
GENERATIVE_KINDS = {"openai", "aiservices"}


FIELD_LABELS = {"disableLocalAuth": "local authentication", "identity": "managed identity",
                "restrictOutbound": "outbound network restriction", "keySource": "encryption key source"}


def _ref(*keys: str) -> List[Dict[str, str]]:
    return [{"title": REF[k][0], "url": REF[k][1]} for k in keys if k in REF]


def _share(part: int, total: int) -> str:
    return f"{part} of {total}" + (f" ({100 * part / total:.0f}%)" if total else "")


def _ratio_status(good: int, total: int) -> str:
    if not total:
        return "not_applicable"
    return "met" if good == total else ("partial" if good else "gap")


def _items(ctx: LayerContext, ids: Sequence[str]) -> List[Dict[str, str]]:
    """Checklist references ({checklist, guid, id}) for AI Landing Zone item ids, using the evaluated checklist when
    present (its guid) and the id alone otherwise."""
    found = {i.get("id"): i for _, i in ctx.checklist_items("ai_lz")}
    return [{"checklist": "ai_lz", "id": i, "guid": (found.get(i) or {}).get("guid") or ""} for i in ids]


def _checklist_status(ctx: LayerContext, ids: Sequence[str]) -> Optional[str]:
    """Worst automated verdict among the given AI Landing Zone items (None when none was evaluated by a query)."""
    rank = {"non_compliant": 0, "partial": 1, "compliant": 2}
    verdicts = [i.get("status") for _, i in ctx.checklist_items("ai_lz") if i.get("id") in ids and i.get("status") in rank]
    if not verdicts:
        return None
    worst = min(verdicts, key=lambda s: rank[s])
    return {"non_compliant": "gap", "partial": "partial", "compliant": "met"}[worst]


def _with_checklist(ctx: LayerContext, ids: Sequence[str], status: str, evidence: str) -> Tuple[str, str]:
    """Add the AI Landing Zone query verdicts to the evidence. The status stays with the Resource Graph evidence,
    which is specific to the control (the checklist queries also cover other resource types, e.g. AI Search);
    the checklist decides only when that evidence is missing."""
    rows = [i for _, i in ctx.checklist_items("ai_lz") if i.get("id") in ids
            and i.get("status") in ("compliant", "partial", "non_compliant")]
    if not rows:
        return status, evidence
    parts = [f"{i['id']}: {(i.get('counts') or {}).get('nonCompliant', 0)} non-compliant, "
             f"{(i.get('counts') or {}).get('compliant', 0)} compliant" for i in rows]
    evidence += " AI Landing Zone queries - " + "; ".join(parts) + "."
    if status == "unknown":
        status = _checklist_status(ctx, ids) or status
    return status, evidence


def gather(ctx: LayerContext) -> Dict[str, Any]:
    accounts = ctx.inv("ai_accounts")
    deployments = None
    rows = ctx.table("ModelDeploymentInsights")
    if rows is not None:
        deployments = [{"sku": r.get("DeploymentSku") or "", "model": r.get("ModelName") or "",
                        "account": r.get("AccountName") or "", "kind": r.get("AccountKind") or "",
                        "throttled": int(float(r.get("Requests429") or 0) or 0)}
                       for r in rows if r.get("DeploymentName")]
    related = {r.get("type"): int(r.get("n") or 0) for r in ctx.inv("ai_related") or []}
    gen = [a for a in accounts or [] if (a.get("kind") or "").lower() in GENERATIVE_KINDS]
    # the Defender 'AI' plan covers AI services (accounts without a known subscription - placeholders of an import of
    # the AzGovViz HTML report - cannot be matched to a plan)
    subs_with_ai = {a.get("subscriptionId") for a in accounts or [] if a.get("subscriptionId")}
    plans = ctx.inv("defenderPlans")
    if not plans and ctx.table("MDfCCoverage"):
        plans = [{"subscriptionId": r.get("subscriptionId"), "plan": r.get("plan"), "tier": r.get("pricingTier")}
                 for r in ctx.table("MDfCCoverage") or []]
    defender = None
    if plans is not None and accounts is not None:
        on = {p.get("subscriptionId") for p in plans if (p.get("plan") or "").lower() == "ai"
              and (p.get("tier") or "").lower() == "standard" and not p.get("deprecated")}
        defender = (len(on & subs_with_ai), len(subs_with_ai))
    return {"accounts": accounts, "generative": gen, "workspaces": ctx.inv("ai_workspaces"),
            "search": ctx.inv("ai_search"), "endpoints": _endpoints(ctx), "related": related,
            "relatedKnown": ctx.inv("ai_related") is not None,
            "deployments": deployments, "defender": defender, "policyStates": ctx.inv("ai_policyStates"),
            "estateKnown": accounts is not None}


ENDPOINT_TYPES = ("microsoft.machinelearningservices/workspaces/onlineendpoints",
                  "microsoft.machinelearningservices/workspaces/serverlessendpoints")


def _endpoints(ctx: LayerContext) -> Optional[List[Dict[str, Any]]]:
    """Managed online and serverless API endpoints of Foundry hubs / ML workspaces, each with whether it is private
    and keyless. A serverless endpoint has no network setting of its own: it follows its workspace. None = unknown."""
    rows = ctx.inv("ai_endpoints")
    if rows is None:  # no endpoints without a workspace, or when the resource types are absent from the inventory
        types = (ctx.inventory or {}).get("typeCountMap")
        none = ctx.inv("ai_workspaces") == [] or (types and not any(types.get(t) for t in ENDPOINT_TYPES))
        return [] if none else None
    workspaces = {(w.get("id") or "").lower(): (w.get("publicNetworkAccess") or "").lower()
                  for w in ctx.inv("ai_workspaces") or []}
    out = []
    for r in rows:
        rid = (r.get("id") or "").lower()
        serverless = "/serverlessendpoints/" in rid
        access = (r.get("publicNetworkAccess") or "").lower()
        if serverless:
            access = workspaces.get(rid.split("/serverlessendpoints/")[0], "")
        auth = r.get("authMode") or ""
        out.append({"name": r.get("name"), "type": "serverless API" if serverless else "online",
                    "authMode": auth or "not reported", "publicNetworkAccess": access or "not reported",
                    "private": access == "disabled", "keyless": bool(auth) and auth.lower() != "key"})
    return out


def _control(cid: str, family: str, title: str, requirement: str, status: str, severity: str, evidence: str,
             action: str, effort: str, phase: str, owasp: Sequence[str], atlas: Sequence[str], refs: Sequence[str],
             items: Sequence[Dict[str, str]] = (), findings: Sequence[str] = (), nist: Sequence[str] = (),
             ai_act: Sequence[str] = (), table: Optional[Dict[str, Any]] = None,
             depends: Sequence[str] = ()) -> Dict[str, Any]:
    fw: Dict[str, Any] = {"owasp_llm": list(owasp), "mitre_atlas": list(atlas)}
    if nist:
        fw["nist_ai_rmf"] = list(nist)
    if ai_act:
        fw["eu_ai_act"] = list(ai_act)
    out = {"id": cid, "group": family, "title": title, "requirement": requirement, "status": status,
           "severity": severity, "evidence": evidence, "action": action, "effort": effort, "phase": phase,
           "workstream": "ai_security", "frameworks": fw, "references": _ref(*refs),
           "relatedChecklistItems": list(items), "relatedFindings": list(findings), "dependsOn": list(depends)}
    if table and table.get("rows"):
        out["evidenceTable"] = table
    return out


def _accounts_table(accounts: List[Dict[str, Any]], columns: Sequence[Tuple[str, str]]) -> Dict[str, Any]:
    return {"columns": ["Account", "Kind"] + [c[1] for c in columns],
            "rows": [[a.get("name"), a.get("kind")] + [a.get(c[0]) for c in columns] for a in accounts[:25]],
            "total": len(accounts)}


def _workload_controls(ctx: LayerContext, ev: Dict[str, Any]) -> List[Dict[str, Any]]:
    acc = ev["accounts"]
    sensitive = ctx.intake.get("dataClassification") in ("confidential", "highly_confidential")
    out = []

    def by(pred, *fields: str) -> Tuple[str, str, int]:
        if acc is None:
            return "unknown", "AI accounts could not be read.", 0
        if acc and fields and not ctx.known("ai_accounts", *fields):
            return "unknown", (f"The AI accounts' {' / '.join(FIELD_LABELS.get(f, f) for f in fields)} setting is not "
                               "part of the AzGovViz export - verify with tenant access."), 0
        good = [a for a in acc if pred(a)]
        return _ratio_status(len(good), len(acc)), _share(len(good), len(acc)), len(good)
    st, share, _ = by(lambda a: a.get("disableLocalAuth"), "disableLocalAuth")
    st, evid = _with_checklist(ctx, ["AI.102"], st, f"{share} AI accounts have local (key) authentication disabled."
                               if st != "unknown" else share)
    out.append(_control(
        "AIS-01", "access", "Keyless authentication to AI endpoints",
        "Clients authenticate with Microsoft Entra ID (managed identities); API keys (local authentication) are "
        "disabled on every Azure OpenAI / AI Services account.", st, "high", evid,
        "Move clients to Entra ID tokens with managed identities and the 'Cognitive Services OpenAI User' role, then "
        "disable local authentication (assign the built-in policy that requires it).", "medium", "now",
        ["LLM02", "LLM10"], ["AML.T0012", "AML.T0040"], ["keyless"], _items(ctx, ["AI.101", "AI.102", "AI.62", "AI.95"]),
        nist=["MANAGE"], table=_accounts_table(acc or [], [("disableLocalAuth", "Local auth disabled")])
        if ctx.known("ai_accounts", "disableLocalAuth") else None))
    st, share, _ = by(lambda a: "assigned" in (a.get("identity") or "").lower(), "identity")
    out.append(_control(
        "AIS-02", "access", "Managed identities for AI services",
        "AI accounts use a managed identity to reach storage, search and key vaults, so no secrets are stored.", st,
        "medium", f"{share} AI accounts have a managed identity." if st != "unknown" else share,
        "Enable a system- or user-assigned managed identity on the AI accounts and grant it least-privilege roles on "
        "the data stores it reads.", "low", "now", ["LLM02"], ["AML.T0012"], ["aoai_sec"],
        _items(ctx, ["AI.62", "AI.99"])))
    st, share, _ = by(lambda a: (a.get("publicNetworkAccess") or "").lower() == "disabled"
                      or (a.get("defaultAction") or "").lower() == "deny" or int(a.get("privateEndpoints") or 0) > 0)
    evid = (f"{share} AI accounts restrict network access (public access disabled, default deny or private "
            "endpoint)." if acc is not None else share)
    if acc and not ctx.known("ai_accounts", "defaultAction"):
        # AzGovViz-only run: public access (Model Deployment Insights) and private endpoints are known, the network
        # rules are not - an account that is neither disabled nor private may still allow selected networks only
        private = [a for a in acc if (a.get("publicNetworkAccess") or "").lower() == "disabled"
                   or int(a.get("privateEndpoints") or 0) > 0]
        st = "met" if len(private) == len(acc) else "unknown"
        evid = (f"{_share(len(private), len(acc))} AI accounts have public network access disabled or a private "
                "endpoint." + ("" if st == "met" else " Network rules (selected networks) are not part of the AzGovViz "
                               "export, so whether the others accept internet traffic is not known - verify."))
    st, evid = _with_checklist(ctx, ["AI.77"], st, evid)
    out.append(_control(
        "AIS-03", "network", "AI endpoints not exposed to the internet",
        "Azure OpenAI / AI Services accounts accept traffic only from approved networks or private endpoints.",
        st, "high", evid,
        "Add private endpoints (or selected-network rules) to every AI account and disable public network access; "
        "publish them through the AI gateway.", "medium", "next", ["LLM02", "LLM10"], ["AML.T0040", "AML.T0024"],
        ["network"], _items(ctx, ["AI.103", "AI.104", "AI.77", "AI.56"]), nist=["MANAGE"],
        table=_accounts_table(acc or [], [("publicNetworkAccess", "Public access"), ("privateEndpoints",
                                                                                     "Private endpoints")])))
    st, share, _ = by(lambda a: a.get("restrictOutbound"), "restrictOutbound")
    out.append(_control(
        "AIS-04", "network", "Outbound traffic from AI services restricted",
        "AI services can only reach approved destinations (data loss prevention), so connectors cannot exfiltrate "
        "data.", st, "medium", f"{share} AI accounts restrict outbound network access." if st != "unknown" else share,
        "Enable restrictOutboundNetworkAccess with an allowed FQDN list on the AI accounts.", "low", "next",
        ["LLM02", "LLM06"], ["AML.T0024", "AML.T0057"], ["outbound"], _items(ctx, ["AI.106", "AI.107"])))
    apim = ev["related"].get("microsoft.apimanagement/service", 0)
    gen = ev["generative"]
    throttled = sum(d["throttled"] for d in ev["deployments"] or [])
    if acc is None or not ev["relatedKnown"]:
        st = "unknown"
    else:
        st = "not_applicable" if not gen else ("partial" if apim else "gap")
    out.append(_control(
        "AIS-05", "network", "AI gateway in front of the model endpoints",
        "Model endpoints are published through an AI gateway (API Management) that enforces token quotas, rate limits, "
        "keyless authentication and logging.", st, "high",
        (f"{apim} API Management instance(s) and {len(gen)} generative AI account(s); confirm that the gateway "
         "fronts every model endpoint." if apim else f"No API Management instance in front of the {len(gen)} "
                                                       "generative AI account(s).")
        + (f" {throttled:,} throttled (HTTP 429) requests in the AzGovViz metrics window." if throttled else ""),
        "Publish the model endpoints through API Management's AI gateway (token limits per consumer, semantic caching, "
        "managed-identity authentication to the backends) and block direct access.", "medium", "next",
        ["LLM10", "LLM06"], ["AML.T0029", "AML.T0034"], ["gateway"], _items(ctx, ["AI.109", "AI.50", "AI.94"]),
        nist=["MANAGE"], depends=["AIS-03"]))
    st, share, _ = by(lambda a: (a.get("keySource") or "").lower() == "microsoft.keyvault", "keySource")
    out.append(_control(
        "AIS-06", "data", "Customer-managed keys for AI data at rest",
        "Fine-tuning data, uploaded files and stored completions are encrypted with customer-managed keys when the data "
        "classification requires it.", st if sensitive or st in ("met", "unknown", "not_applicable") else "partial"
        if st == "gap" else st, "high" if sensitive else "low",
        f"{share} AI accounts use customer-managed keys." if st != "unknown" else share,
        "Configure customer-managed keys (Key Vault Premium or Managed HSM) on the AI accounts that hold sensitive data "
        "and enforce it with Azure Policy.", "medium", "later", ["LLM02"], ["AML.T0057"], ["cmk"],
        _items(ctx, ["AI.49", "AI.92"])))
    dep = ev["deployments"]
    boundary = (ctx.intake.get("sovereignty") or {}).get("boundary")
    if dep is None:
        st, evid, rows = "unknown", "Model deployments need AzGovViz 6.7.4+ (Model Deployment Insights).", []
    else:
        glob = [d for d in dep if re.match(r"(?i)^(global|developer)", d["sku"])]
        st = "not_applicable" if not dep else ("met" if not glob else ("partial" if len(glob) < len(dep) else "gap"))
        evid = (f"{len(glob)} of {len(dep)} model deployments are Global or Developer deployments (prompts may be "
                "processed in any Azure region)." if dep else "No model deployments found.")
        if glob and boundary == "none":
            st, evid = "met", evid + " The questionnaire sets no geographic boundary for data processing."
        mix = Counter(d["sku"] or "(unknown)" for d in dep)
        rows = [[k, v] for k, v in mix.most_common()]
    regs = set(ctx.intake.get("regulations") or [])
    out.append(_control(
        "AIS-07", "data", "Prompts processed where the data may go",
        "Deployment types match the residency requirement: Standard (regional) or Data Zone deployments when data must "
        "stay in a geography; Global only for data that may leave it.", st,
        "high" if regs & {"gdpr", "eu_ai_act"} or "sovereignty" in ctx.intake.get("layers", []) else "medium", evid,
        "Use Data Zone or Standard deployments for workloads with personal or confidential data and restrict Global "
        "deployment types with a custom policy.", "medium", "next", ["LLM02"], ["AML.T0057"], ["residency"],
        _items(ctx, ["AI.70"]), ai_act=["Art. 10"] if "eu_ai_act" in regs else [],
        table={"columns": ["Deployment type", "Deployments"], "rows": rows}))
    srch = ev["search"]
    if srch is None:
        st, evid = "unknown", "AI Search services could not be read."
    else:
        good = [s for s in srch if ((s.get("publicNetworkAccess") or "").lower() == "disabled"
                                    or int(s.get("privateEndpoints") or 0) > 0) and s.get("disableLocalAuth")]
        st = _ratio_status(len(good), len(srch))
        evid = (f"{_share(len(good), len(srch))} AI Search services are private and keyless." if srch else
                "No AI Search services found.")
    out.append(_control(
        "AIS-08", "data", "Retrieval (RAG) data stores locked down",
        "Search indexes and vector stores used for retrieval-augmented generation are private, keyless and "
        "permission-trimmed, because embeddings of sensitive data are sensitive too.", st, "high", evid,
        "Disable public access and API keys on AI Search, use private endpoints and Entra ID roles, and apply "
        "document-level security filters to indexes with mixed sensitivity.", "medium", "next", ["LLM08", "LLM02"],
        ["AML.T0057"], ["search"], _items(ctx, ["AI.64", "AI.73", "AI.75", "AI.76"])))
    ws = ev["workspaces"]
    if ws is None:
        st, evid = "unknown", "Azure AI Foundry / Machine Learning workspaces could not be read."
    else:
        good = [w for w in ws if (w.get("isolation") or "").lower() in ("allowonlyapprovedoutbound",)
                and (w.get("publicNetworkAccess") or "").lower() == "disabled"]
        st = _ratio_status(len(good), len(ws))
        evid = (f"{_share(len(good), len(ws))} AI Foundry hubs / ML workspaces use a managed network that allows only "
                "approved outbound traffic and have public access disabled." if ws else "No AI Foundry hubs or ML "
                                                                                        "workspaces found.")
    out.append(_control(
        "AIS-09", "network", "AI Foundry hubs and ML workspaces isolated",
        "AI Foundry hubs and Azure Machine Learning workspaces use managed network isolation (approved outbound only) "
        "and private endpoints, so models and training data cannot be pulled from or pushed to untrusted sources.",
        st, "medium", evid, "Switch the workspaces to managed network isolation 'Allow only approved outbound', add "
                            "private endpoints and disable public network access.", "medium", "next",
        ["LLM03", "LLM04"], ["AML.T0010", "AML.T0020"], ["mlnet"], _items(ctx, ["AI.105", "AI.108", "AI.110"])))
    eps = ev["endpoints"]
    if eps is None:
        st, evid = "unknown", "Foundry / Machine Learning model endpoints could not be read."
    else:
        good = [e for e in eps if e["private"] and e["keyless"]]
        st = _ratio_status(len(good), len(eps))
        evid = (f"{_share(len(good), len(eps))} Foundry / ML model endpoints (managed online and serverless API) are "
                f"private and keyless (key authentication: {sum(1 for e in eps if not e['keyless'])}, public network "
                f"access: {sum(1 for e in eps if not e['private'])})." if eps else
                "No managed online or serverless API endpoints found.")
    out.append(_control(
        "AIS-25", "network", "Foundry and ML model endpoints private and keyless",
        "Managed online endpoints and serverless API endpoints of AI Foundry hubs and Machine Learning workspaces "
        "accept traffic only from private networks (a serverless endpoint follows its workspace) and authenticate "
        "callers with Microsoft Entra ID tokens instead of keys.", st, "high", evid,
        "Disable public network access on the online endpoints and on the workspaces that host serverless endpoints "
        "(private endpoints instead) and switch online endpoints to Microsoft Entra token authentication. Serverless "
        "API endpoints use keys: keep them in Key Vault behind the AI gateway, or redeploy those models as Foundry "
        "Models deployments, which accept Entra ID.", "medium", "next",
        ["LLM02", "LLM10"], ["AML.T0040", "AML.T0024"], ["endpoints", "endpoint_auth", "serverless"],
        nist=["MANAGE"], depends=["AIS-09"],
        table={"columns": ["Endpoint", "Type", "Authentication", "Public access"],
               "rows": [[e["name"], e["type"], e["authMode"], e["publicNetworkAccess"]] for e in (eps or [])[:25]],
               "total": len(eps or [])}))
    return out


def _finding_status(ctx: LayerContext, fid: str) -> Tuple[str, str]:
    f = ctx.finding(fid)
    if not f:
        return "unknown", f"{fid} not evaluated"
    st = {"pass": "met", "warn": "partial", "fail": "gap"}.get(f.get("status"), "unknown")
    return st, f"{fid}: {f.get('summary') or f.get('title')}"


GUARDRAIL_SETS = re.compile(r"(?i)enforce-guardrails-(openai|cognitiveservices|machinelearning|search|apim)|"
                            r"guardrails for (azure )?(open ?ai|cognitive|ai services|machine learning|ai search)")
APPROVED_MODEL_POLICIES = ("12e5dd16-d201-47ff-849b-8454061c293d", "19539b54-c61e-4196-9a38-67598701be90")


def _assignments_matching(ctx: LayerContext, pred) -> Optional[List[Dict[str, str]]]:
    rows = ctx.table("PolicyAssignments")
    if rows is None:
        return None
    seen, out = set(), []
    for r in rows:
        key = r.get("PolicyAssignmentId")
        if key and key not in seen and pred(r):
            seen.add(key)
            out.append(r)
    return out


def _operating_controls(ctx: LayerContext, ev: Dict[str, Any], has_ai: bool) -> List[Dict[str, Any]]:
    """Identity, threat protection, responsible AI and governance controls (mostly process evidence)."""
    out = []
    regs = set(ctx.intake.get("regulations") or [])
    act = "eu_ai_act" in regs
    sensitive = ctx.intake.get("dataClassification") in ("confidential", "highly_confidential")
    use_cases = ((ctx.intake.get("ai") or {}).get("useCases") or "").strip()

    def na(status: str) -> str:
        return status if has_ai else "not_applicable"

    st, evid = _finding_status(ctx, "IAM-008")
    out.append(_control(
        "AIS-10", "access", "Just-in-time privileged access to AI resources",
        "Administrators of AI resources (who can change deployments, content filters, keys and network rules) have no "
        "standing access: Privileged Identity Management, MFA and Conditional Access apply.", na(st), "high", evid,
        "Make Owner, Contributor and Cognitive Services Contributor assignments on AI subscriptions PIM-eligible with "
        "approval, and review them quarterly.", "medium", "now", ["LLM06", "LLM02"], ["AML.T0012"], ["aoai_sec"],
        _items(ctx, ["AI.96", "AI.97", "AI.98", "AI.100"]), findings=["IAM-008"], nist=["GOVERN"]))
    purview = ev["related"].get("microsoft.purview/accounts", 0)
    out.append(_control(
        "AIS-11", "data", "Data used by AI classified and protected",
        "Data that AI applications ground on, fine-tune with or return is classified and labelled, and sensitive data "
        "is masked or excluded (data security posture management for AI).", na("manual"),
        "high" if sensitive else "medium",
        (f"{purview} Microsoft Purview account(s) in the tenant; " if purview else "No Microsoft Purview account in "
         "Azure; ") + "classification and DLP for AI data (Purview DSPM for AI, sensitivity labels) are configured "
                      "outside Azure Resource Manager - confirm in a workshop.",
        "Classify the data sources used by AI with Microsoft Purview, apply sensitivity labels and DLP policies, and "
        "keep real sensitive data out of non-production AI environments.", "medium", "next", ["LLM02", "LLM08"],
        ["AML.T0057"], ["purview"], _items(ctx, ["AI.59", "AI.60", "AI.63", "AI.67", "AI.72"]), nist=["MAP"],
        ai_act=["Art. 10"] if act else []))
    d = ev["defender"]
    if d is None:
        st, evid = "unknown", "Defender for Cloud plans could not be read."
    else:
        st = _ratio_status(d[0], d[1])
        evid = (f"Defender for AI services is on in {_share(d[0], d[1])} subscriptions that host AI resources."
                if d[1] else "No subscription hosts AI resources.")
    out.append(_control(
        "AIS-12", "threat", "Threat protection for AI workloads",
        "Microsoft Defender for AI services is enabled where AI runs, so prompt injection, jailbreak, sensitive-data "
        "leakage and credential-theft attempts raise alerts in the SOC.", st, "high", evid,
        "Enable the Defender for Cloud 'AI services' plan on every subscription with AI resources (enforce with "
        "policy) and turn on user-prompt evidence for investigations.", "low", "now", ["LLM01", "LLM02", "LLM10"],
        ["AML.T0051", "AML.T0054", "AML.T0057"], ["defender"], _items(ctx, ["AI.34", "AI.51", "AI.68"]),
        findings=["SEC-003"], nist=["MEASURE"], ai_act=["Art. 15"] if act else []))
    st = _checklist_status(ctx, ["AI.131"])
    out.append(_control(
        "AIS-13", "threat", "AI activity logged and alerted on",
        "Diagnostic logs (requests, audit) of AI services flow to the central Log Analytics workspace, with alerts on "
        "abuse, key regeneration, throttling and token usage.", na(st or "manual"), "medium",
        "Alert rules found by the AI Landing Zone query (AI.131)." if st else
        "Diagnostic settings of individual AI resources are not in Resource Graph - confirm in a workshop.",
        "Deploy diagnostic settings for AI services by policy (category group 'audit' and 'allLogs'), log prompts "
        "and completions at the AI gateway where allowed, and create alert rules for abuse and quota exhaustion.",
        "low", "next", ["LLM10", "LLM02"], ["AML.T0029", "AML.T0034"], ["monitor"],
        _items(ctx, ["AI.54", "AI.86", "AI.130", "AI.131", "AI.132"]), nist=["MANAGE"],
        ai_act=["Art. 12", "Art. 26"] if act else []))
    out.append(_control(
        "AIS-14", "threat", "AI incident response",
        "The incident response plan covers AI-specific incidents (jailbreaks, harmful output, data leakage through "
        "prompts, model abuse) with owners, playbooks and the steps to disable a model deployment quickly.",
        na("manual"), "medium", "Process evidence - confirm in a workshop.",
        "Extend the incident response plan and SOC playbooks with AI scenarios, including how to switch off or roll "
        "back a model deployment and how to report serious incidents.", "low", "next", ["LLM01", "LLM09"],
        ["AML.T0048"], ["defender"], _items(ctx, ["AI.47"]), nist=["MANAGE"],
        ai_act=["Art. 26", "Art. 73"] if act else []))
    out.append(_control(
        "AIS-15", "threat", "AI threat modelling and red teaming",
        "AI applications are threat-modelled and red-teamed before release and after significant changes, including "
        "tests for prompt injection, jailbreaks and sensitive-data leakage.", na("manual"), "high",
        "Process evidence - confirm in a workshop.",
        "Threat-model each AI application (STRIDE plus the OWASP LLM Top 10), red-team it before go-live (for example "
        "with PyRIT or the AI Red Teaming Agent) and track the findings.", "medium", "next",
        ["LLM01", "LLM02", "LLM07"], ["AML.T0051", "AML.T0054"], ["redteam"],
        _items(ctx, ["AI.38", "AI.40", "AI.41", "AI.45", "AI.48", "AI.91"]), nist=["MEASURE"],
        ai_act=["Art. 9", "Art. 15"] if act else []))
    out.append(_control(
        "AIS-16", "responsible", "Content filtering baseline",
        "Every model deployment uses an approved content-filter configuration (hate, sexual, violence, self-harm, "
        "protected material) that is not weaker than the organisation's baseline.", na("manual"), "high",
        "Content-filter (RAI) policies are deployment settings that the AzGovViz deployment insights do not list - "
        "confirm in AI Foundry.",
        "Define a baseline content-filter configuration, apply it to all deployments and require approval for any "
        "deployment that relaxes it.", "low", "now", ["LLM01", "LLM05", "LLM09"], ["AML.T0048", "AML.T0054"],
        ["content"], _items(ctx, ["AI.52", "AI.61", "AI.173", "AI.177"]), nist=["MANAGE"],
        ai_act=["Art. 15"] if act else []))
    st = _checklist_status(ctx, ["AI.93"])
    out.append(_control(
        "AIS-17", "responsible", "Prompt Shields and groundedness detection",
        "User prompts and grounding documents are screened for direct and indirect prompt injection (Prompt Shields), "
        "and answers of retrieval applications are checked for groundedness.", na(st or "manual"), "high",
        "Result of the AI Landing Zone query for jailbreak detection (AI.93)." if st else
        "Prompt Shields are content-filter settings - confirm in AI Foundry.",
        "Enable Prompt Shields for user prompts and documents on every generative deployment and groundedness "
        "detection where answers are generated from retrieved data.", "low", "now", ["LLM01", "LLM09"],
        ["AML.T0051", "AML.T0054"], ["shields"], _items(ctx, ["AI.93", "AI.175"]), nist=["MANAGE"],
        ai_act=["Art. 15"] if act else []))
    out.append(_control(
        "AIS-18", "responsible", "System prompts free of secrets and enforced controls",
        "System prompts (metaprompts) follow the safety-message guidance, hold no credentials or internal data and are "
        "not the only place where access rules are enforced.", na("manual"), "medium",
        "Application design evidence - confirm with the application teams.",
        "Review the system prompts of every AI application, move secrets and authorisation rules out of them, and "
        "apply the metaprompt safety templates.", "low", "next", ["LLM07", "LLM01"], ["AML.T0051"], ["content"],
        _items(ctx, ["AI.171"]), nist=["MANAGE"]))
    bots = ev["related"].get("microsoft.botservice/botservices", 0)
    out.append(_control(
        "AIS-19", "responsible", "Agents and tools run with least privilege",
        "AI agents, plug-ins and tool calls run with their own least-privilege identity, in isolated execution "
        "environments, and model output is validated before it reaches other systems or users.", na("manual"),
        "high" if bots else "medium",
        (f"{bots} Azure Bot Service resource(s) found; " if bots else "") + "agent permissions and output handling are "
                                                                             "application design - confirm with the "
                                                                             "application teams.",
        "Give each agent a dedicated identity with minimal permissions, require human approval for high-impact "
        "actions, run generated code in isolated sessions and encode or validate model output.", "medium", "next",
        ["LLM06", "LLM05"], ["AML.T0048"], ["aoai_sec"], _items(ctx, ["AI.89", "AI.111", "AI.112"]),
        nist=["MANAGE"], ai_act=["Art. 14"] if act else []))
    out.append(_control(
        "AIS-20", "responsible", "Evaluation and human oversight",
        "AI applications are evaluated against a golden dataset for groundedness, relevance and safety before each "
        "release, users can report bad answers, and a human reviews decisions with legal or similar effect.",
        na("manual"), "medium", "Process evidence - confirm in a workshop.",
        "Set up evaluations in AI Foundry for each release, collect user feedback, and define where a human must "
        "review the output.", "medium", "later", ["LLM09"], ["AML.T0048"], ["redteam"],
        _items(ctx, ["AI.53", "AI.147", "AI.151", "AI.172"]), nist=["MEASURE"],
        ai_act=["Art. 14", "Art. 26"] if act else []))
    n_acc = len(ev["accounts"] or [])
    n_dep = len(ev["deployments"] or [])
    out.append(_control(
        "AIS-21", "governance", "AI system inventory and risk classification",
        "Every AI system is registered with an owner, purpose, data used and risk class (for the EU AI Act: "
        "prohibited, high-risk, transparency obligations, minimal), and the register is reviewed regularly.",
        "manual", "high" if act else "medium",
        f"Technical inventory from this assessment: {n_acc} AI service accounts, "
        f"{len(ev['workspaces'] or [])} AI Foundry hubs / ML workspaces, {n_dep} model deployments. "
        + ("Use cases given in the questionnaire: " + use_cases[:300] if use_cases else
           "No AI use cases were given in the questionnaire."),
        "Create an AI use-case register from this inventory (owner, purpose, data classification, users, risk class) "
        "and make registration a precondition for deploying a model.", "low", "now",
        ["LLM03", "LLM09"], [], ["ailz"], _items(ctx, ["AI.42", "AI.38"]), nist=["GOVERN", "MAP"],
        ai_act=["Art. 6", "Art. 26"] if act else []))
    models = Counter(f"{d['model']}" for d in ev["deployments"] or [] if d["model"])
    found = _assignments_matching(ctx, lambda r: any(g in (r.get("PolicyId") or "").lower()
                                                     for g in APPROVED_MODEL_POLICIES))
    st = "partial" if found else "manual"
    out.append(_control(
        "AIS-22", "governance", "Approved models and model supply chain",
        "Only approved models (from approved registries and publishers, with tracked versions and retirement dates) "
        "can be deployed; third-party models and libraries are vetted.", na(st), "medium",
        (f"Models deployed: {', '.join(f'{m} ({n})' for m, n in models.most_common(8))}. " if models else "")
        + ("An approved-registry-models policy is assigned." if found else
           "No approved-models policy assignment was found."),
        "Publish the list of approved models, restrict deployments with the 'approved registry models' policies, track "
        "model retirement dates and patch the AI libraries in the applications.", "low", "next",
        ["LLM03", "LLM04"], ["AML.T0010", "AML.T0020"], ["ailz"], _items(ctx, ["AI.36", "AI.117", "AI.176", "AI.90"]),
        nist=["GOVERN", "MANAGE"]))
    ps = ev["policyStates"]
    guard = _assignments_matching(ctx, lambda r: bool(GUARDRAIL_SETS.search(
        " ".join(r.get(k) or "" for k in ("PolicyNameClear", "PolicyAssignmentDisplayName", "PolicyId")))))
    if ps is None:
        st, evid = "unknown", "Policy compliance states for AI resources could not be read."
    else:
        pol = sum(int(r.get("policies") or 0) for r in ps)
        nc = sum(int(r.get("nonCompliant") or 0) for r in ps)
        st = "gap" if not pol else ("partial" if nc or not guard else "met")
        evid = (f"{pol} policy definitions evaluate AI resources; {nc} non-compliant evaluations. "
                + (f"AI guardrail initiative(s) assigned: {len(guard)}." if guard else
                   "No AI guardrail initiative (for example the ALZ 'Enforce recommended guardrails for Azure "
                   "OpenAI') is assigned."))
    out.append(_control(
        "AIS-23", "governance", "Policy guardrails for AI services",
        "Azure Policy enforces the AI baseline at management-group level (keyless authentication, private access, "
        "approved regions and SKUs, diagnostic settings) so new AI resources are compliant by default.",
        st if has_ai or st == "unknown" else ("partial" if st == "met" else "manual"), "high", evid,
        "Assign the ALZ AI guardrail initiatives (Azure OpenAI, AI services, Machine Learning, AI Search) at the "
        "landing-zones management group, starting in audit mode, then deny.", "medium", "now",
        ["LLM02", "LLM10"], ["AML.T0040"], ["ailz"], _items(ctx, ["AI.55", "AI.123", "AI.124", "AI.125", "AI.126"]),
        nist=["GOVERN"]))
    out.append(_control(
        "AIS-24", "governance", "AI literacy and acceptable use",
        "Staff who build, operate or use AI have been trained on secure and responsible AI use, and an acceptable-use "
        "policy for AI (including public AI services) is in force.", "manual", "medium" if act else "low",
        "Process evidence - confirm in a workshop.",
        "Publish an AI acceptable-use policy and run AI security and literacy training for builders, operators and "
        "users.", "low", "later", ["LLM02", "LLM09"], [], ["ailz"], _items(ctx, ["AI.46", "AI.71"]),
        nist=["GOVERN"], ai_act=["Art. 4"] if act else []))
    return out


# --- risk register and result -------------------------------------------------------------------------------------------
LEVELS = ["Low", "Medium", "High", "Critical"]
LIKELIHOOD = ["Low", "Medium", "High"]
OWASP_ATLAS = {"LLM01": ["AML.T0051", "AML.T0054"], "LLM02": ["AML.T0057", "AML.T0024"], "LLM03": ["AML.T0010"],
               "LLM04": ["AML.T0020"], "LLM05": ["AML.T0048"], "LLM06": ["AML.T0048"], "LLM07": ["AML.T0051"],
               "LLM08": ["AML.T0057"], "LLM09": ["AML.T0048"], "LLM10": ["AML.T0029", "AML.T0034"]}
IMPACT = {"public": 1, "internal": 2, "confidential": 3, "highly_confidential": 3}


def _exposure(ev: Dict[str, Any]) -> Dict[str, bool]:
    gen = ev["generative"]

    def is_open(a: Dict[str, Any]) -> bool:
        return not ((a.get("publicNetworkAccess") or "").lower() == "disabled" or
                    (a.get("defaultAction") or "").lower() == "deny" or int(a.get("privateEndpoints") or 0) > 0)
    search = ev["search"] or []
    eps = ev["endpoints"] or []
    return {"gen": bool(gen), "public": any(is_open(a) for a in gen) or any(not e["private"] for e in eps),
            "keys": any(not a.get("disableLocalAuth") for a in gen) or any(not e["keyless"] for e in eps),
            "gateway": bool(ev["related"].get("microsoft.apimanagement/service")), "rag": bool(search),
            "ragPublic": any((s.get("publicNetworkAccess") or "").lower() != "disabled" for s in search),
            "ml": bool(ev["workspaces"]) or bool(eps),
            "agents": bool(ev["related"].get("microsoft.botservice/botservices"))}


def _likelihood(risk: str, x: Dict[str, bool]) -> int:
    """1 low, 2 medium, 3 high - from the exposure the evidence shows."""
    if not (x["gen"] or x["ml"] or x["rag"]):
        return 1
    base = {
        "LLM01": 3 if x["public"] else 2, "LLM02": 3 if x["public"] or x["keys"] else 2,
        "LLM03": 2, "LLM04": 2 if x["ml"] or x["rag"] else 1, "LLM05": 2 if x["gen"] else 1,
        "LLM06": 3 if x["agents"] else (2 if x["gen"] else 1), "LLM07": 2 if x["gen"] else 1,
        "LLM08": (3 if x["ragPublic"] else 2) if x["rag"] else 1, "LLM09": 2 if x["gen"] else 1,
        "LLM10": (3 if x["public"] and not x["gateway"] else 2) if x["gen"] else 1}
    return base[risk]


def _level(product: int) -> str:
    """3x3 matrix: 1-2 Low, 3-4 Medium, 6 High, 9 Critical."""
    return "Critical" if product >= 9 else ("High" if product >= 6 else ("Medium" if product >= 3 else "Low"))


def risk_register(controls: List[Dict[str, Any]], ev: Dict[str, Any], classification: str,
                  frameworks: Sequence[str]) -> List[Dict[str, Any]]:
    """One row per OWASP LLM risk: likelihood from exposure, impact from data classification, residual risk from
    the share of mapped controls that are met."""
    x = _exposure(ev)
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    rows = []
    for risk, name in OWASP.items():
        mapped = [c for c in controls if risk in (c.get("frameworks") or {}).get("owasp_llm", [])
                  and c["status"] != "not_applicable"]
        lik = _likelihood(risk, x)
        imp = 2 if risk in ("LLM09", "LLM10") else IMPACT.get(classification, 2)
        inherent = _level(lik * imp)
        weight = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        total = sum(weight.get(c["severity"], 2) for c in mapped)
        credit = sum(weight.get(c["severity"], 2) * {"met": 1.0, "partial": 0.5}.get(c["status"], 0) for c in mapped)
        share = credit / total if total else 0  # manual and unknown controls do not count as mitigation yet
        drop = 2 if share >= 0.9 else (1 if share >= 0.5 else 0)
        residual = LEVELS[max(0, LEVELS.index(inherent) - drop)]
        open_ = sorted((c for c in mapped if c["status"] not in ("met",)),
                       key=lambda c: (["gap", "partial", "unknown", "manual"].index(c["status"])
                                      if c["status"] in ("gap", "partial", "unknown", "manual") else 4,
                                      sev_rank.get(c["severity"], 2), c["id"]))
        label = f"{risk} {name}"
        if "mitre_atlas" in frameworks:
            label += f" (ATLAS {', '.join(OWASP_ATLAS[risk])})"
        rows.append({"risk": label, "likelihood": LIKELIHOOD[lik - 1], "impact": LIKELIHOOD[imp - 1],
                     "inherentRisk": inherent, "openControls": [c["id"] for c in open_] or "none",
                     "residualRisk": residual,
                     "treatment": open_[0]["action"] if open_ else "Keep the controls under review."})
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    rows.sort(key=lambda r: (order[r["residualRisk"]], order[r["inherentRisk"]], r["risk"]))
    return rows


PHASE_ORDER = {"now": 0, "next": 1, "later": 2}
STATUS_ORDER = {"gap": 0, "partial": 1, "unknown": 2, "manual": 3}


def _actions(controls: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """'What you need to do' per control family: phase, then status (gaps first), then severity."""
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    out = []
    for fam, _, _ in FAMILIES:
        todo = [c for c in controls if c["group"] == fam and c["status"] in STATUS_ORDER]
        todo.sort(key=lambda c: (PHASE_ORDER.get(c["phase"], 1), STATUS_ORDER[c["status"]],
                                 sev_rank.get(c["severity"], 2), c["id"]))
        for i, c in enumerate(todo, 1):
            verb = {"unknown": "Confirm the evidence for: ", "manual": "Assess and decide: "}.get(c["status"], "")
            out.append({"order": i, "group": fam, "title": verb + c["title"], "detail": c["action"],
                        "controls": [c["id"]], "phase": c["phase"], "effort": c["effort"]})
    return out


def _filter_frameworks(controls: List[Dict[str, Any]], selected: Sequence[str]) -> None:
    """Keep the framework mappings the questionnaire asked for (the OWASP LLM Top 10 is always kept: the risk
    register is built on it)."""
    keep = set(selected) | {"owasp_llm"}
    for c in controls:
        c["frameworks"] = {k: v for k, v in (c.get("frameworks") or {}).items() if k in keep and v}


def evaluate(ctx: LayerContext) -> Dict[str, Any]:
    ev = gather(ctx)
    has_ai = bool(ev["accounts"] or ev["workspaces"])
    controls = _workload_controls(ctx, ev) + _operating_controls(ctx, ev, has_ai)
    controls.sort(key=lambda c: c["id"])
    ai_opts = ctx.intake.get("ai") or {}
    frameworks = list(ai_opts.get("frameworks") or ["owasp_llm", "mitre_atlas"])
    if "eu_ai_act" in (ctx.intake.get("regulations") or []) and "eu_ai_act" not in frameworks:
        frameworks.append("eu_ai_act")
    _filter_frameworks(controls, frameworks)
    groups = [{"key": k, "title": t, "description": d, "score": score([c for c in controls if c["group"] == k]),
               "counts": counts([c for c in controls if c["group"] == k]), "selected": False}
              for k, t, d in FAMILIES]
    classification = ctx.intake.get("dataClassification") or "confidential"
    register = risk_register(controls, ev, classification, frameworks) if has_ai or ev["search"] else []
    acc = ev["accounts"] or []
    kinds = Counter(a.get("kind") or "?" for a in acc)
    dep = ev["deployments"]
    estate = {
        "aiServiceAccounts": len(acc) if ev["estateKnown"] else "not readable",
        "byKind": ", ".join(f"{k} {n}" for k, n in kinds.most_common()) or "-",
        "modelDeployments": len(dep) if dep is not None else "not collected (AzGovViz 6.7.4+)",
        "deploymentTypes": ", ".join(f"{k} {n}" for k, n in Counter(d["sku"] or "?" for d in dep or []).most_common())
                           or "-",
        "models": ", ".join(f"{m} {n}" for m, n in Counter(d["model"] for d in dep or [] if d["model"]).most_common(10))
                  or "-",
        "aiSearchServices": len(ev["search"]) if ev["search"] is not None else "not readable",
        "foundryHubsAndMlWorkspaces": len(ev["workspaces"]) if ev["workspaces"] is not None else "not readable",
        "modelEndpoints": len(ev["endpoints"]) if ev["endpoints"] is not None else "not readable",
        "apiManagementInstances": ev["related"].get("microsoft.apimanagement/service", 0),
        "purviewAccounts": ev["related"].get("microsoft.purview/accounts", 0),
        "botServices": ev["related"].get("microsoft.botservice/botservices", 0),
        "subscriptionsWithAiServices": len({a.get("subscriptionId") for a in acc}),
    }
    c = counts(controls)
    high = [r for r in register if r["residualRisk"] in ("Critical", "High")]
    if not ev["estateKnown"]:
        summary = ("The AI estate could not be read (Resource Graph probes failed), so the workload controls are "
                   "unknown; the process controls are listed for review.")
    elif not has_ai:
        summary = ("No Azure OpenAI, AI Services or Machine Learning resources were found. The governance controls "
                   "below prepare the tenant for the first AI workload; the workload controls apply once AI is "
                   "deployed.")
    else:
        summary = (f"{len(acc)} AI service accounts ({estate['byKind']}), {estate['foundryHubsAndMlWorkspaces']} AI "
                   f"Foundry hubs / ML workspaces and {estate['modelDeployments']} model deployments. "
                   f"{c['gap']} control gaps, {c['partial']} partially met, {c['manual']} to assess in workshops. "
                   + (f"{len(high)} of the ten OWASP LLM risks remain high or critical with the controls found "
                      f"(top: {', '.join(r['risk'].split(' (')[0] for r in high[:3])})." if high else
                      "No OWASP LLM risk remains high with the controls found."))
    notes = [
        "Controls follow the AI Landing Zone checklist (Azure/review-checklists, the AI Landing Zone Excel workbook) "
        "and the Azure OpenAI and Azure Machine Learning Well-Architected service guides; item IDs are shown per "
        "control.",
        "The risk register rates each OWASP Top 10 for LLM Applications (2025) risk: likelihood from the exposure "
        "found (public endpoints, keys, gateway, agents, retrieval stores), impact from the data classification in "
        "the questionnaire, residual risk from the share of mapped controls that are met.",
        "Content-filter policies (including Prompt Shields) are not read by this version, and system prompts, agent "
        "permissions and AI processes are not visible in Azure Resource Manager; they are marked for manual review.",
    ]
    if "eu_ai_act" in frameworks:
        notes.append("EU AI Act article references indicate where a control supports an obligation; the risk class "
                     "of each AI system decides which obligations apply.")
    return {
        "key": KEY, "title": TITLE, "summary": summary, "score": score(controls),
        "status": "assessed" if ev["estateKnown"] else "partial",
        "groups": groups, "controls": controls, "actions": _actions(controls),
        "extra": {"estate": estate, "riskRegister": register},
        "frameworks": frameworks, "notes": notes,
        "references": _ref("ailz", "owasp", "atlas", "aoai_sec"),
    }
