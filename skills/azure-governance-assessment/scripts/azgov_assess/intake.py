"""Intake questionnaire: what the assessment must cover and which deliverables it produces.

Asked at the start of an assessment (Copilot asks the user; `azgov-assess questionnaire` prints the questions,
`azgov-assess intake --set key=value` records the answers). The normalised answers (`intake.json`, copied into the
run folder) decide which review checklists are evaluated, which layers are added (sovereignty, AI security,
migration), which documents are written in which formats, and the day rates of the remediation plan's estimate.
"""

from __future__ import annotations

import copy
import json
import re
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import util

SCHEMA = "azgov-assess/intake@1"

SECTORS = OrderedDict([
    ("public_sector", "Public sector / government"), ("financial_services", "Financial services"),
    ("healthcare", "Healthcare / life sciences"), ("energy_utilities", "Energy and utilities"),
    ("telecom", "Telecommunications"), ("manufacturing", "Manufacturing"), ("retail", "Retail and consumer goods"),
    ("technology", "Technology / ISV"), ("other", "Other"),
])

REGULATIONS = OrderedDict([
    ("gdpr", "GDPR - EU General Data Protection Regulation"),
    ("nis2", "NIS2 - EU Network and Information Security Directive"),
    ("dora", "DORA - EU Digital Operational Resilience Act (financial entities)"),
    ("eu_ai_act", "EU AI Act"),
    ("eu_data_act", "EU Data Act (cloud switching and data portability)"),
    ("eucs", "EUCS - EU cybersecurity certification scheme for cloud services"),
    ("bsi_c5", "BSI C5 (Germany)"),
    ("secnumcloud", "SecNumCloud (France, ANSSI)"),
    ("ens", "ENS - Esquema Nacional de Seguridad (Spain)"),
    ("iso27001", "ISO/IEC 27001"),
    ("iso42001", "ISO/IEC 42001 (AI management systems)"),
    ("soc2", "SOC 2"),
    ("pci_dss", "PCI DSS"),
    ("hipaa", "HIPAA (US healthcare)"),
    ("nist_csf", "NIST Cybersecurity Framework 2.0"),
])

CLASSIFICATIONS = OrderedDict([
    ("public", "Public"), ("internal", "Internal"), ("confidential", "Confidential"),
    ("highly_confidential", "Highly confidential / secret"),
])

LAYERS = OrderedDict([
    ("sovereignty", "Sovereignty readiness - what to do to become sovereign"),
    ("ai_security", "AI security risks (AI Landing Zone checklist + Azure OpenAI / ML service guides)"),
    ("migration", "Migration readiness (Azure Migrate and Dr Migrate checklists)"),
])

SOVEREIGNTY_TARGETS = OrderedDict([
    ("cloud", "Sovereign Public Cloud (Azure regions inside the boundary, sovereignty guardrails)"),
    ("cloud_confidential", "Sovereign Public Cloud with confidential computing (encryption in use)"),
    ("local", "Sovereign Private Cloud on Azure Local (own or partner datacentre, connected or disconnected)"),
])

BOUNDARIES = OrderedDict([
    ("eu_data_boundary", "EU Data Boundary (EU and EFTA countries)"),
    ("eea", "European Economic Area"),
    ("country", "Specific countries only"),
    ("none", "No geographic restriction"),
])

CONNECTIVITY = OrderedDict([
    ("connected", "Connected to Azure"), ("intermittent", "Intermittently connected"),
    ("disconnected", "Disconnected (air-gapped)"),
])

AI_FRAMEWORKS = OrderedDict([
    ("owasp_llm", "OWASP Top 10 for LLM Applications (2025)"), ("mitre_atlas", "MITRE ATLAS"),
    ("nist_ai_rmf", "NIST AI Risk Management Framework"), ("eu_ai_act", "EU AI Act"),
    ("iso42001", "ISO/IEC 42001"),
])

MIGRATION_TOOLS = OrderedDict([("azure_migrate", "Azure Migrate"), ("dr_migrate", "Dr Migrate")])
MIGRATION_SOURCES = OrderedDict([
    ("vmware", "VMware vSphere"), ("hyperv", "Hyper-V"), ("physical", "Physical servers / other hypervisors"),
    ("aws", "AWS"), ("gcp", "Google Cloud"), ("other", "Other"),
])

FORMATS = OrderedDict([("docx", "Word (.docx)"), ("pdf", "PDF"), ("html", "Interactive HTML")])
DOCUMENTS = OrderedDict([
    ("report", "Assessment report"),
    ("plan", "Remediation project plan with partner time and cost estimate"),
    ("questionnaire", "This questionnaire with the answers"),
])
AUDIENCES = OrderedDict([("executive", "Executives"), ("technical", "Technical teams"), ("both", "Both")])

ROLES = OrderedDict([
    ("pm", "Project manager"), ("architect", "Cloud architect"), ("security", "Security engineer"),
    ("engineer", "Cloud / platform engineer"), ("network", "Network engineer"), ("data_ai", "Data and AI engineer"),
])
DEFAULT_DAY_RATES = {"pm": 1000, "architect": 1400, "security": 1300, "engineer": 1100, "network": 1150,
                     "data_ai": 1250}

# Checklist groups offered in the questionnaire (layer checklists are added automatically when the layer is on).
CHECKLIST_GROUPS = OrderedDict([
    ("Core governance (recommended)", ["alz", "waf", "aprl"]),
    ("AI workloads", ["ai_lz", "azureopenai_sg", "azuremachinelearning_sg"]),
    ("Migration", ["azure_migrate", "dr_migrate"]),
    ("Security and identity", ["identity", "keyvault", "datasecurity"]),
    ("Workloads", ["aks", "avd", "appsvc", "apim", "azure_storage", "network_appdelivery", "afd", "acr", "sap", "avs",
                   "servicebus", "servicefabric", "multitenancy"]),
    ("Hybrid and resilience", ["hci", "azure_arc", "resiliency", "cost", "fullwaf"]),
])

DEFAULTS: Dict[str, Any] = {
    "schema": SCHEMA,
    "organization": {"name": "", "sector": "", "countries": []},
    "regulations": ["gdpr"],
    "regulationsOther": "",
    "dataClassification": "confidential",
    "layers": list(LAYERS),
    "sovereignty": {"targets": ["cloud"], "boundary": "eu_data_boundary", "countries": [], "allowedRegions": [],
                    "connectivity": "connected"},
    "ai": {"frameworks": ["owasp_llm", "mitre_atlas"], "useCases": ""},
    "migration": {"tools": ["azure_migrate", "dr_migrate"], "sources": [], "serverCount": None, "targetDate": ""},
    "checklists": ["alz", "waf", "aprl"],
    "output": {"formats": ["docx", "pdf", "html"], "documents": list(DOCUMENTS), "audience": "both"},
    "plan": {"enabled": True, "currency": "EUR", "dayRates": dict(DEFAULT_DAY_RATES), "contingencyPct": 15,
             "startDate": "", "partner": ""},
    "answeredBy": "",
    "answeredAt": "",
    "source": "defaults",
}

# (id, section, prompt, type, options, condition) - type: text | single | multi | list | number | date | rates
QUESTIONS: List[Dict[str, Any]] = [
    {"id": "organization.name", "section": "Organisation", "type": "text",
     "prompt": "Organisation name to show on the documents"},
    {"id": "organization.sector", "section": "Organisation", "type": "single", "options": SECTORS,
     "prompt": "Sector"},
    {"id": "organization.countries", "section": "Organisation", "type": "list",
     "prompt": "Countries the organisation operates in or must keep data in (ISO codes, e.g. DE, FR)"},
    {"id": "regulations", "section": "Regulations", "type": "multi", "options": REGULATIONS,
     "prompt": "Which regulations and frameworks apply to the Azure estate?"},
    {"id": "regulationsOther", "section": "Regulations", "type": "text",
     "prompt": "Other regulations, sector rules or internal policies (free text)"},
    {"id": "dataClassification", "section": "Regulations", "type": "single", "options": CLASSIFICATIONS,
     "prompt": "Highest classification of data hosted (or planned) in Azure"},
    {"id": "layers", "section": "Scope", "type": "multi", "options": LAYERS,
     "prompt": "Which assessment layers should be added to the governance assessment?"},
    {"id": "sovereignty.targets", "section": "Sovereignty", "type": "multi", "options": SOVEREIGNTY_TARGETS,
     "when": "sovereignty", "prompt": "Which sovereign target(s) should the plan lead to?"},
    {"id": "sovereignty.boundary", "section": "Sovereignty", "type": "single", "options": BOUNDARIES,
     "when": "sovereignty", "prompt": "Within which geographic boundary must data be stored and processed?"},
    {"id": "sovereignty.countries", "section": "Sovereignty", "type": "list", "when": "sovereignty",
     "prompt": "For 'specific countries': which countries (ISO codes)? Empty = the organisation's countries"},
    {"id": "sovereignty.allowedRegions", "section": "Sovereignty", "type": "list", "when": "sovereignty",
     "prompt": "Approved Azure regions if already decided (e.g. germanywestcentral, swedencentral); empty = derive"},
    {"id": "sovereignty.connectivity", "section": "Sovereignty", "type": "single", "options": CONNECTIVITY,
     "when": "sovereignty", "prompt": "For Azure Local: how must the private cloud be connected?"},
    {"id": "ai.frameworks", "section": "AI security", "type": "multi", "options": AI_FRAMEWORKS,
     "when": "ai_security", "prompt": "Which AI risk frameworks should the AI risk register use?"},
    {"id": "ai.useCases", "section": "AI security", "type": "text", "when": "ai_security",
     "prompt": "AI use cases in production or planned (free text)"},
    {"id": "migration.tools", "section": "Migration", "type": "multi", "options": MIGRATION_TOOLS,
     "when": "migration", "prompt": "Which migration tools are (or will be) used?"},
    {"id": "migration.sources", "section": "Migration", "type": "multi", "options": MIGRATION_SOURCES,
     "when": "migration", "prompt": "Which source environments are in scope?"},
    {"id": "migration.serverCount", "section": "Migration", "type": "number", "when": "migration",
     "prompt": "Approximate number of servers to migrate"},
    {"id": "migration.targetDate", "section": "Migration", "type": "date", "when": "migration",
     "prompt": "Target date for the migration (YYYY-MM-DD), if any"},
    {"id": "checklists", "section": "Checklists", "type": "multi", "options": "checklists",
     "prompt": "Which Azure review checklists should be evaluated? (layer checklists are added automatically)"},
    {"id": "output.formats", "section": "Output", "type": "multi", "options": FORMATS,
     "prompt": "In which formats should the documents be produced?"},
    {"id": "output.documents", "section": "Output", "type": "multi", "options": DOCUMENTS,
     "prompt": "Which documents should be produced?"},
    {"id": "output.audience", "section": "Output", "type": "single", "options": AUDIENCES,
     "prompt": "Primary audience of the report"},
    {"id": "plan.currency", "section": "Estimate", "type": "text", "when": "plan",
     "prompt": "Currency of the partner cost estimate (ISO code)"},
    {"id": "plan.dayRates", "section": "Estimate", "type": "rates", "options": ROLES, "when": "plan",
     "prompt": "Partner day rates per role (role=rate, comma separated)"},
    {"id": "plan.contingencyPct", "section": "Estimate", "type": "number", "when": "plan",
     "prompt": "Contingency added to the estimate (percent)"},
    {"id": "plan.startDate", "section": "Estimate", "type": "date", "when": "plan",
     "prompt": "Planned project start (YYYY-MM-DD); empty = relative weeks only"},
    {"id": "plan.partner", "section": "Estimate", "type": "text", "when": "plan",
     "prompt": "Delivery partner name (optional)"},
]


def checklist_options() -> "OrderedDict[str, str]":
    from .checklists import CATALOG
    out: "OrderedDict[str, str]" = OrderedDict()
    for keys in CHECKLIST_GROUPS.values():
        for key in keys:
            if key in CATALOG:
                out[key] = CATALOG[key]["title"]
    return out


def options_for(question: Dict[str, Any]) -> "OrderedDict[str, str]":
    opts = question.get("options")
    if opts == "checklists":
        return checklist_options()
    return opts or OrderedDict()


def defaults() -> Dict[str, Any]:
    return copy.deepcopy(DEFAULTS)


# ----------------------------------------------------------------------------------------------
# Reading / writing answers
# ----------------------------------------------------------------------------------------------
def get(data: Dict[str, Any], dotted: str) -> Any:
    cur: Any = data
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _put(data: Dict[str, Any], dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    cur = data
    for part in parts[:-1]:
        if not isinstance(cur.get(part), dict):
            cur[part] = {}
        cur = cur[part]
    cur[parts[-1]] = value


def _split(value: str) -> List[str]:
    return [v.strip() for v in re.split(r"[,;]", value or "") if v.strip()]


def parse_value(question_type: str, value: str) -> Any:
    """`--set` text -> typed value ('none' or '' clears a list)."""
    text = (value or "").strip()
    if question_type in ("multi", "list"):
        return [] if text.lower() in ("", "none", "-") else _split(text)
    if question_type == "number":
        if text == "":
            return None
        try:
            return int(text) if re.fullmatch(r"-?\d+", text) else float(text)
        except ValueError:
            return text  # reported by validate()
    if question_type == "rates":
        rates: Dict[str, Any] = {}
        for pair in _split(text):
            role, _, rate = pair.partition("=")
            rates[role.strip()] = parse_value("number", rate)
        return rates
    if question_type == "bool":
        return util.truthy(text)
    return text


QUESTION_BY_ID = {q["id"]: q for q in QUESTIONS}
EXTRA_KEYS = {"answeredBy": "text", "answeredAt": "text", "plan.enabled": "bool"}
WHEN_TEXT = {"sovereignty": "only if the sovereignty layer is selected",
             "ai_security": "only if the AI security layer is selected",
             "migration": "only if the migration layer is selected",
             "plan": "only if the remediation plan is requested"}


def set_answer(data: Dict[str, Any], dotted: str, value: str) -> None:
    qtype = QUESTION_BY_ID.get(dotted, {}).get("type") or EXTRA_KEYS.get(dotted)
    if qtype is None:
        raise ValueError(f"unknown question '{dotted}' (see `azgov-assess questionnaire`)")
    parsed = parse_value(qtype, value)
    if qtype == "rates":  # merge, so `plan.dayRates=architect=1500` keeps the other roles
        merged = dict(get(data, dotted) or {})
        merged.update(parsed)
        parsed = merged
    _put(data, dotted, parsed)


def load(path: Path) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig")), []
    except FileNotFoundError:
        return None, [f"{path} not found"]
    except ValueError as exc:
        return None, [f"{path} is not valid JSON: {exc}"]


# ----------------------------------------------------------------------------------------------
# Validation and normalisation
# ----------------------------------------------------------------------------------------------
def _norm_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = _split(value)
    if not isinstance(value, list):
        return []
    out: List[str] = []
    for v in value:
        s = str(v).strip()
        if s and s not in out:
            out.append(s)
    return out


def validate(raw: Any) -> List[str]:
    """Problems that would make the answers ambiguous (unknown options, wrong types). Missing answers are fine."""
    if not isinstance(raw, dict):
        return ["the intake must be a JSON object"]
    problems: List[str] = []
    if raw.get("schema") not in (None, SCHEMA):
        problems.append(f"schema must be '{SCHEMA}'")
    from .checklists import CATALOG
    for q in QUESTIONS:
        value = get(raw, q["id"])
        if value is None or value == "" or value == []:
            continue
        opts = options_for(q)
        if q["type"] == "multi":
            for v in _norm_list(value):
                if v.lower() not in opts and not (q["id"] == "checklists" and re.fullmatch(r"[a-z0-9_]+", v.lower())):
                    problems.append(f"{q['id']}: unknown option '{v}' (choose from {', '.join(opts)})")
        elif q["type"] == "single":
            if str(value).lower() not in opts:
                problems.append(f"{q['id']}: unknown option '{value}' (choose from {', '.join(opts)})")
        elif q["type"] == "number":
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value < 0:
                problems.append(f"{q['id']} must be a non-negative number")
        elif q["type"] == "date":
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(value)):
                problems.append(f"{q['id']} must be a date YYYY-MM-DD")
        elif q["type"] == "rates":
            if not isinstance(value, dict):
                problems.append(f"{q['id']} must be an object role -> day rate")
                continue
            for role, rate in value.items():
                if role not in ROLES:
                    problems.append(f"{q['id']}: unknown role '{role}' (roles: {', '.join(ROLES)})")
                elif not isinstance(rate, (int, float)) or isinstance(rate, bool) or rate < 0:
                    problems.append(f"{q['id']}.{role} must be a non-negative number")
    for key in ("organization.countries", "sovereignty.countries"):
        for c in _norm_list(get(raw, key)):
            if not re.fullmatch(r"[A-Za-z]{2}", c):
                problems.append(f"{key}: '{c}' is not a two-letter ISO country code")
    for r in _norm_list(get(raw, "sovereignty.allowedRegions")):
        if not re.fullmatch(r"[a-z0-9]+", r.lower()):
            problems.append(f"sovereignty.allowedRegions: '{r}' is not an Azure region name (e.g. westeurope)")
    unknown_cl = [c for c in _norm_list(raw.get("checklists")) if c.lower() not in CATALOG]
    if unknown_cl:
        problems.append("checklists not in the catalogue (they are fetched from Azure/review-checklists by key and "
                        f"fail later if the file does not exist): {', '.join(unknown_cl)}")
    currency = get(raw, "plan.currency")
    if currency and not re.fullmatch(r"[A-Za-z]{3}", str(currency)):
        problems.append("plan.currency must be a three-letter ISO currency code (e.g. EUR)")
    return problems


def normalize(raw: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Every key present, options lower-cased and de-duplicated, derived values filled in. Unknown options are
    dropped (validate() reports them)."""
    out = defaults()
    raw = raw if isinstance(raw, dict) else {}
    for q in QUESTIONS:
        value = get(raw, q["id"])
        if value is None:
            continue
        opts = options_for(q)
        if q["type"] == "multi":
            vals = [v.lower() for v in _norm_list(value)]
            if q["id"] == "checklists":
                vals = [v for v in vals if re.fullmatch(r"[a-z0-9_]+", v)]
            else:
                vals = [v for v in vals if v in opts]
            _put(out, q["id"], vals)
        elif q["type"] == "single":
            v = str(value).strip().lower()
            if v in opts or v == "":
                _put(out, q["id"], v)
        elif q["type"] == "list":
            vals = _norm_list(value)
            if q["id"].endswith("countries"):
                vals = [v.upper() for v in vals if re.fullmatch(r"[A-Za-z]{2}", v)]
            elif q["id"].endswith("allowedRegions"):
                vals = [v.lower().replace(" ", "") for v in vals]
            _put(out, q["id"], vals)
        elif q["type"] == "number":
            if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
                _put(out, q["id"], value)
        elif q["type"] == "rates":
            if isinstance(value, dict):
                rates = dict(DEFAULT_DAY_RATES)
                rates.update({k: v for k, v in value.items() if k in ROLES and isinstance(v, (int, float))
                              and not isinstance(v, bool) and v >= 0})
                _put(out, q["id"], rates)
        else:
            _put(out, q["id"], str(value).strip())
    for key in ("answeredBy", "answeredAt"):
        if isinstance(raw.get(key), str):
            out[key] = raw[key]
    out["source"] = "questionnaire" if raw else "defaults"
    out["layers"] = [k for k in LAYERS if k in out["layers"]]
    out["plan"]["currency"] = (out["plan"]["currency"] or "EUR").upper()
    out["plan"]["enabled"] = "plan" in out["output"]["documents"]
    if isinstance(get(raw, "plan.enabled"), bool):
        out["plan"]["enabled"] = raw["plan"]["enabled"]
    if not out["sovereignty"]["countries"]:
        out["sovereignty"]["countries"] = list(out["organization"]["countries"])
    if not out["output"]["formats"]:
        out["output"]["formats"] = ["docx"]
    if not out["output"]["documents"]:
        out["output"]["documents"] = ["report"]
    from .layers import required_checklists
    for key in required_checklists(out["layers"]):
        if key not in out["checklists"]:
            out["checklists"].append(key)
    if "migration" in out["layers"] and "dr_migrate" not in out["migration"]["tools"]:
        out["checklists"] = [c for c in out["checklists"] if c != "dr_migrate"]
    return out


def for_run(run_dir: Path, run_data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The normalised answers of a run folder. A run of plugin 1.x has none: it is treated as it was produced (no
    layers, no plan, PDF + HTML) unless new answers are given with `report --intake`."""
    raw = util.read_json(Path(run_dir) / "intake.json", None)
    if raw is None:
        run_data = run_data if run_data is not None else (util.read_json(Path(run_dir) / "run.json", {}) or {})
        if str((run_data.get("tool") or {}).get("version") or "").startswith("1."):
            raw = {"layers": [], "output": {"formats": ["pdf", "html"], "documents": ["report"]},
                   "checklists": (run_data.get("options") or {}).get("checklists") or ["alz", "waf", "aprl"]}
    return normalize(raw)


def visible(question: Dict[str, Any], data: Dict[str, Any]) -> bool:
    """Whether a conditional question applies to these answers (layer or plan switched on)."""
    when = question.get("when")
    if not when:
        return True
    if when == "plan":
        documents = get(data, "output.documents")
        return "plan" in (DEFAULTS["output"]["documents"] if documents is None else documents)
    layers = get(data, "layers")
    return when in (DEFAULTS["layers"] if layers is None else layers)


# ----------------------------------------------------------------------------------------------
# Presentation
# ----------------------------------------------------------------------------------------------
def default_text(q: Dict[str, Any]) -> str:
    value = get(DEFAULTS, q["id"])
    if value in (None, "", []):
        return "none"
    if isinstance(value, dict):
        return ", ".join(f"{k}={v}" for k, v in value.items())
    if isinstance(value, list):
        return ",".join(str(v) for v in value)
    return str(value)


def questions_markdown() -> str:
    """The questionnaire for the chat: sections, option keys and defaults (answer with `--set id=value`)."""
    lines = ["# Assessment questionnaire", "",
             "Answer what applies; anything left out keeps its default. Record the answers with",
             "`azgov-assess intake --out intake.json --set <id>=<value> ...` (lists comma separated).", ""]
    section = None
    for q in QUESTIONS:
        if q["section"] != section:
            section = q["section"]
            lines += [f"## {section}", ""]
        cond = f" _({WHEN_TEXT[q['when']]})_" if q.get("when") else ""
        lines.append(f"- **{q['prompt']}**{cond}  ")
        lines.append(f"  id `{q['id']}` · {q['type']} · default `{default_text(q)}`")
        for key, label in options_for(q).items():
            lines.append(f"  - `{key}` {label}")
    return "\n".join(lines) + "\n"


def questions_json() -> List[Dict[str, Any]]:
    return [{**{k: v for k, v in q.items() if k != "options"},
             "options": [{"key": k, "label": v} for k, v in options_for(q).items()],
             "default": get(DEFAULTS, q["id"])} for q in QUESTIONS]


def label(question_id: str, key: str) -> str:
    q = QUESTION_BY_ID.get(question_id)
    return options_for(q).get(key, key) if q else key


def answer_text(question: Dict[str, Any], data: Dict[str, Any]) -> str:
    """Human-readable answer for documents."""
    value = get(data, question["id"])
    if value in (None, "", []):
        return "-"
    opts = options_for(question)
    if isinstance(value, list):
        return "; ".join(opts.get(v, v) for v in value)
    if isinstance(value, dict):
        return ", ".join(f"{ROLES.get(k, k)} {v:,}" if isinstance(v, (int, float)) else f"{k} {v}"
                         for k, v in value.items())
    return opts.get(str(value), str(value))


def summary_rows(data: Dict[str, Any]) -> List[Tuple[str, str]]:
    """(question, answer) pairs of the questions that apply to these answers."""
    return [(q["prompt"], answer_text(q, data)) for q in QUESTIONS if visible(q, data)]
