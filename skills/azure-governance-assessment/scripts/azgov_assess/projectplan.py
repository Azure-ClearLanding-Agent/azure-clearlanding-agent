"""Remediation project plan: work packages, schedule and a partner time and cost estimate.

Built deterministically from the failing findings, the failing review-checklist items and the layer gaps, so the same
evidence always gives the same plan. The effort model is deliberately simple and is printed with the plan (method
appendix): it is an indicative, pre-discovery estimate for a partner to refine, not a quote.
"""

from __future__ import annotations

import datetime as _dt
import math
import re
from collections import OrderedDict, defaultdict
from typing import Any, Dict, List, Optional, Tuple

from . import intake as intake_mod
from . import scoring, util

SCHEMA = "azgov-assess/plan@1"

# workstream -> title and how its implementation days split across partner roles
WORKSTREAMS: "OrderedDict[str, Dict[str, Any]]" = OrderedDict([
    ("pmo", {"title": "Project management and design authority", "roles": {"pm": 1.0}}),
    ("identity", {"title": "Identity and privileged access",
                  "roles": {"security": 0.5, "architect": 0.2, "engineer": 0.3}}),
    ("resource_org", {"title": "Resource organisation", "roles": {"architect": 0.4, "engineer": 0.6}}),
    ("governance", {"title": "Governance and Azure Policy", "roles": {"architect": 0.4, "engineer": 0.6}}),
    ("security", {"title": "Security posture", "roles": {"security": 0.6, "engineer": 0.4}}),
    ("network", {"title": "Network and connectivity", "roles": {"network": 0.7, "architect": 0.3}}),
    ("management", {"title": "Management and monitoring", "roles": {"engineer": 0.7, "architect": 0.3}}),
    ("resiliency", {"title": "Reliability and resiliency", "roles": {"engineer": 0.6, "architect": 0.4}}),
    ("cost", {"title": "Cost management (FinOps)", "roles": {"engineer": 0.6, "architect": 0.4}}),
    ("performance", {"title": "Performance efficiency", "roles": {"engineer": 0.7, "architect": 0.3}}),
    ("sovereignty", {"title": "Sovereignty", "roles": {"architect": 0.4, "security": 0.3, "engineer": 0.3}}),
    ("ai_security", {"title": "AI security", "roles": {"data_ai": 0.4, "security": 0.4, "engineer": 0.2}}),
    ("migration", {"title": "Migration readiness", "roles": {"architect": 0.3, "engineer": 0.5, "pm": 0.2}}),
])

PHASES: "OrderedDict[str, Dict[str, Any]]" = OrderedDict([
    ("now", {"title": "Phase 1 - Now (0-30 days)", "short": "Now", "start": 1, "end": 4}),
    ("next", {"title": "Phase 2 - Next (30-90 days)", "short": "Next", "start": 5, "end": 13}),
    ("later", {"title": "Phase 3 - Later (90-180 days)", "short": "Later", "start": 14, "end": 26}),
])

DELIVERABLES = {
    "identity": ["Least-privilege RBAC model with group-based, PIM-eligible privileged roles",
                 "Access review schedule and break-glass procedure"],
    "resource_org": ["Management-group hierarchy and subscription placement aligned to the landing-zone design",
                     "Naming and tagging standard with enforcement"],
    "governance": ["Azure Policy assignments (audit first, then enforce) with an exemptions register",
                   "Policy-as-code repository and compliance reporting"],
    "security": ["Defender for Cloud plans, security contacts and secure-score improvement backlog",
                 "Hardened configuration for exposed resources"],
    "network": ["Hub-and-spoke or Virtual WAN connectivity design and segmentation rules",
                "Private access to PaaS services and controlled internet egress"],
    "management": ["Central logging, activity-log export and alerting baseline",
                   "Backup and resource-lock standards"],
    "resiliency": ["Zone-redundant / replicated configuration for critical workloads", "Tested recovery runbooks"],
    "cost": ["Budgets and cost alerts per subscription", "Clean-up of idle and orphaned resources"],
    "performance": ["Right-sizing and scaling configuration for the affected workloads"],
    "sovereignty": ["Sovereignty target architecture: boundary, approved regions, key custody and operator access",
                    "Sovereignty guardrails assigned and enforced; remediation of out-of-boundary resources"],
    "ai_security": ["AI security baseline: network isolation, keyless authentication, Defender for AI",
                    "AI risk register and responsible-AI controls owned by the business"],
    "migration": ["Azure Migrate discovery, assessments and business case", "Wave plan and landing-zone readiness sign-off"],
    "pmo": ["Project plan, RAID log and weekly status reporting", "Re-assessment report at the end of each phase"],
}

ASSUMPTIONS = [
    "Effort is partner effort in person-days of {hours} hours; customer effort (decisions, approvals, application "
    "owners, change boards) is not included.",
    "Estimates are indicative and derived from the assessment evidence before detailed discovery; expect a range of "
    "about -15% / +25% until the work packages are scoped with the customer.",
    "Work is delivered remotely in an existing Azure tenant with infrastructure as code; changes go through the "
    "customer's change process.",
    "Day rates: {rates} ({currency}); contingency {contingency}% for unknowns.",
    "The phases follow the report's roadmap: Now (0-30 days), Next (30-90 days), Later (90-180 days); a work package "
    "that does not fit its window continues into the next one.",
]

EXCLUSIONS = [
    "Azure consumption, licences (for example Microsoft Entra ID P2, Defender for Cloud plans, Azure Local, Dr Migrate) "
    "and hardware.",
    "Application changes, re-platforming and the migration of workloads themselves (only readiness and planning).",
    "Legal and regulatory interpretation; the plan supports evidence for regulatory requirements, it does not "
    "certify compliance.",
    "Operation of the environment after handover (managed services).",
]

RISKS = [
    ("Decisions on target architecture (boundary, regions, key custody) take longer than planned",
     "Schedule a design-authority meeting in week 1 and record decisions in the RAID log."),
    ("Policy enforcement breaks existing deployments",
     "Assign in audit mode first, review non-compliance with workload owners, then enforce with exemptions."),
    ("Privileged-access changes lock out administrators",
     "Keep two break-glass accounts, test PIM activation before removing standing access."),
    ("Insufficient customer availability (application owners, security, network teams)",
     "Agree named contacts and weekly time commitments at kick-off."),
    ("Evidence was collected with read-only access at one point in time",
     "Re-run the assessment at the start of each phase and re-baseline the plan."),
]

BASE_DAYS = {"low": 1.0, "medium": 3.0, "high": 8.0}
CHECKLIST_DAYS = {"high": 1.0, "medium": 0.75, "low": 0.5}
OVERHEAD = 0.2           # design, documentation, testing and handover on top of implementation
ECONOMY_AFTER = 10       # similar tasks in one work package beyond this count cost less
ECONOMY_FACTOR = 0.6
DAYS_PER_WEEK = 7.5      # ~1.5 people per work package
WORKSTREAM_ALIASES = {"ai": "ai_security", "aisecurity": "ai_security", "monitoring": "management",
                      "operations": "management", "landing_zone": "governance", "policy": "governance",
                      "data": "security", "keys": "security", "encryption": "security", "connectivity": "network",
                      "resource_organization": "resource_org", "reliability": "resiliency", "finops": "cost"}


def _half(x: float) -> float:
    return math.ceil(x * 2 - 1e-9) / 2


def _scope_multiplier(n: Any, step: float, cap: float) -> float:
    try:
        n = int(n or 1)
    except (TypeError, ValueError):
        n = 1
    return min(cap, 1 + step * math.log2(max(n, 1)))


def _phase_for_finding(f: Dict[str, Any]) -> str:
    sev, effort = f.get("severity") or "medium", f.get("effort") or "medium"
    if sev == "critical" or (sev == "high" and effort == "low"):
        return "now"
    if sev in ("high", "medium"):
        return "next"
    return "later"


def _roadmap_phases(ai: Optional[Dict[str, Any]]) -> Dict[str, str]:
    """finding id -> phase chosen by the AI roadmap (it sequenced the work with judgement, so it wins)."""
    out: Dict[str, str] = {}
    for ph in (ai or {}).get("roadmap") or []:
        name = (ph.get("phase") or "").lower()
        key = "now" if "now" in name or "0-30" in name else ("next" if "next" in name or "30-90" in name else
                                                            ("later" if "later" in name or "90" in name else None))
        if not key:
            continue
        for item in ph.get("items") or []:
            for fid in item.get("relatedFindings") or []:
                out.setdefault(fid, key)
    return out


def _task(kind: str, ref: str, title: str, severity: str, status: str, days: float, workstream: str, phase: str,
          group: str = "", affected: Optional[int] = None, action: str = "", depends: Optional[List[str]] = None,
          layer: str = "") -> Dict[str, Any]:
    return {"kind": kind, "ref": ref, "title": title, "severity": severity, "status": status, "effortDays": days,
            "workstream": workstream, "phase": phase, "group": group, "affected": affected, "action": action,
            "dependsOn": depends or [], "layer": layer}


def collect_tasks(findings: Dict[str, Any], checklists: Optional[Dict[str, Any]],
                  layers: Dict[str, Dict[str, Any]], ai: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    tasks: List[Dict[str, Any]] = []
    roadmap = _roadmap_phases(ai)
    for f in findings.get("findings") or []:
        if f.get("status") not in ("fail", "warn"):
            continue
        n = (f.get("evidence") or {}).get("total")
        days = BASE_DAYS.get(f.get("effort") or "medium", 3.0) * _scope_multiplier(n, 0.25, 3.0)
        if f["status"] == "warn":
            days *= 0.6
        ws = f.get("domain") if f.get("domain") in WORKSTREAMS else "governance"
        tasks.append(_task("finding", f["id"], f.get("title") or f["id"], f.get("severity") or "medium", f["status"],
                           days, ws, roadmap.get(f["id"]) or _phase_for_finding(f), affected=n,
                           action=f.get("recommendation") or ""))
    seen = set()
    for cl in (checklists or {}).get("checklists", []):
        if cl.get("layer"):
            continue  # planned through its layer's controls
        for item in cl.get("items", []):
            if item.get("status") not in ("non_compliant", "partial") or item.get("guid") in seen:
                continue
            seen.add(item.get("guid"))
            sev = (item.get("severity") or "Medium").lower()
            nc = (item.get("counts") or {}).get("nonCompliant") or 1
            days = CHECKLIST_DAYS.get(sev, 0.75) * _scope_multiplier(nc, 0.2, 2.5)
            if item["status"] == "partial":
                days *= 0.8
            ws = item.get("domain") or scoring.domain_for_checklist_item(cl["key"], item)
            ws = ws if ws in WORKSTREAMS else "governance"
            tasks.append(_task("checklist", f"{cl['key']}/{item.get('id') or (item.get('guid') or '')[:8]}",
                               item.get("text") or "", sev, item["status"], days, ws,
                               "next" if sev == "high" else "later", affected=nc))
    for key, res in layers.items():
        for c in res.get("controls") or []:
            status = c.get("status")
            if status not in ("gap", "partial", "unknown", "manual"):
                continue
            effort = c.get("effort") if c.get("effort") in BASE_DAYS else "medium"
            if isinstance(c.get("effortDays"), (int, float)) and c["effortDays"] > 0:
                days = float(c["effortDays"])
            elif status == "unknown":
                days = 0.5   # confirm the evidence first
            elif status == "manual":
                days = 1.0   # interview / document review and decision
            else:
                days = BASE_DAYS[effort] * (0.6 if status == "partial" else 1.0)
            title = c.get("title") or c.get("id") or ""
            if status == "unknown":
                title = f"Confirm: {title}"
            elif status == "manual":
                title = f"Assess and decide: {title}"
            phase = c.get("phase") if c.get("phase") in PHASES else "next"
            tasks.append(_task("layer", c.get("id") or "", title, (c.get("severity") or "medium").lower(), status,
                               days, key, phase, group=c.get("group") or "", action=c.get("action") or "",
                               depends=list(c.get("dependsOn") or []), layer=key))
    return tasks


def _work_packages(tasks: List[Dict[str, Any]], layers: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    group_titles = {(k, g.get("key")): g.get("title") for k, res in layers.items() for g in res.get("groups") or []}
    buckets: "OrderedDict[Tuple[str, str, str], List[Dict[str, Any]]]" = OrderedDict()
    # sovereignty targets are separate programmes (an Azure Local build is not a policy change), the other layers'
    # groups are risk categories or phases that belong in one work package per phase
    for t in sorted(tasks, key=lambda t: (list(WORKSTREAMS).index(t["workstream"]), list(PHASES).index(t["phase"]),
                                          t["group"] if t["workstream"] == "sovereignty" else "")):
        group = t["group"] if t["workstream"] == "sovereignty" else ""
        buckets.setdefault((t["workstream"], group, t["phase"]), []).append(t)
    wps = []
    counters: Dict[str, int] = defaultdict(int)
    for (ws, group, phase), items in buckets.items():
        items.sort(key=lambda t: (scoring.SEVERITY_ORDER.get(t["severity"], 9), {"fail": 0, "gap": 0}.get(t["status"], 1),
                                  -t["effortDays"], t["ref"]))
        ordered = sorted(items, key=lambda t: -t["effortDays"])
        impl = sum(t["effortDays"] * (1 if i < ECONOMY_AFTER else ECONOMY_FACTOR) for i, t in enumerate(ordered))
        days = _half(impl * (1 + OVERHEAD))
        counters[ws] += 1
        prefix = {"resource_org": "ORG", "ai_security": "AIS", "resiliency": "RES", "performance": "PRF"}.get(
            ws, ws[:3].upper())
        wp_id = f"WP-{prefix}-{counters[ws]:02d}"
        title = WORKSTREAMS[ws]["title"]
        if group:
            title += f": {group_titles.get((ws, group)) or group}"
        high = sum(1 for t in items if t["severity"] in ("critical", "high"))
        top = "; ".join(t["title"] for t in items[:3])
        wps.append({
            "id": wp_id, "workstream": ws, "workstreamTitle": WORKSTREAMS[ws]["title"], "group": group,
            "title": f"{title} - {PHASES[phase]['short']}", "phase": phase,
            "objective": (f"Close {len(items)} gap{'s' if len(items) != 1 else ''}"
                          + (f" ({high} high or critical)" if high else "") + f": {top}"
                          + ("; ..." if len(items) > 3 else ".")),
            "tasks": [{**t, "effortDays": round(t["effortDays"], 2)} for t in items],
            "implementationDays": round(impl, 2), "days": days,
            "deliverables": list(DELIVERABLES.get(ws, [])),
            "acceptance": _acceptance(items),
            "dependsOn": [],
        })
    return wps


def _acceptance(items: List[Dict[str, Any]]) -> List[str]:
    findings = [t["ref"] for t in items if t["kind"] == "finding"]
    controls = [t["ref"] for t in items if t["kind"] == "layer" and t["status"] in ("gap", "partial")]
    decided = [t["ref"] for t in items if t["kind"] == "layer" and t["status"] in ("manual", "unknown")]
    cl = [t for t in items if t["kind"] == "checklist"]
    out = []
    if findings:
        out.append(f"Findings {', '.join(findings[:12])}{' ...' if len(findings) > 12 else ''} pass in a re-assessment "
                   "(`azgov-assess run --baseline <this run>`).")
    if controls:
        out.append(f"Layer controls {', '.join(controls[:12])}{' ...' if len(controls) > 12 else ''} are met.")
    if decided:
        out.append(f"Decisions and evidence recorded for {', '.join(decided[:12])}{' ...' if len(decided) > 12 else ''}.")
    if cl:
        out.append(f"{len(cl)} review-checklist item(s) compliant or formally accepted as exceptions.")
    return out


def _dependencies(wps: List[Dict[str, Any]], tasks_by_ref: Dict[str, str]) -> None:
    by_key = {(w["workstream"], w["group"], w["phase"]): w["id"] for w in wps}
    order = list(PHASES)

    def earlier(ws: str, group: str, phase: str) -> Optional[str]:
        for p in reversed(order[:order.index(phase)]):
            if (ws, group, p) in by_key:
                return by_key[(ws, group, p)]
        return None
    for w in wps:
        deps: List[str] = []
        prev = earlier(w["workstream"], w["group"], w["phase"])
        if prev:
            deps.append(prev)
        # foundations first: hierarchy before policy at scale, landing zone before migration and sovereign build-out
        foundations = {"governance": ["resource_org"], "migration": ["identity", "network", "governance"],
                       "sovereignty": ["governance"], "ai_security": ["identity", "network"]}.get(w["workstream"], [])
        idx = order.index(w["phase"])
        for fws in foundations:
            same_phase = (w["workstream"], fws) == ("governance", "resource_org")  # otherwise earlier phases only
            for p in order[:idx + (1 if same_phase else 0)]:
                dep = by_key.get((fws, "", p))
                if dep:
                    deps.append(dep)
        if w["workstream"] == "sovereignty" and w["group"] == "cloud_confidential":
            for p in order[:order.index(w["phase"]) + 1]:
                dep = by_key.get(("sovereignty", "cloud", p))
                if dep:
                    deps.append(dep)
        for t in w["tasks"]:
            for ref in t.get("dependsOn") or []:
                dep = tasks_by_ref.get(ref)
                if dep and dep != w["id"]:
                    deps.append(dep)
        w["dependsOn"] = [d for d in dict.fromkeys(deps) if d != w["id"]]


def _schedule(wps: List[Dict[str, Any]]) -> int:
    by_id = {w["id"]: w for w in wps}
    done: Dict[str, int] = {}

    def finish(w: Dict[str, Any], stack: Tuple[str, ...] = ()) -> int:
        if w["id"] in done:
            return done[w["id"]]
        start = PHASES[w["phase"]]["start"]
        for d in w["dependsOn"]:
            if d in by_id and d not in stack:
                start = max(start, finish(by_id[d], stack + (w["id"],)) + 1)
        weeks = max(1, math.ceil(w["days"] / DAYS_PER_WEEK))
        w.update({"startWeek": start, "durationWeeks": weeks, "endWeek": start + weeks - 1,
                  "overrunsPhase": start + weeks - 1 > PHASES[w["phase"]]["end"]})
        done[w["id"]] = w["endWeek"]
        return w["endWeek"]
    return max((finish(w) for w in wps), default=0)


def _monday(day: _dt.date) -> _dt.date:
    return day - _dt.timedelta(days=day.weekday())


def week_date(start: Optional[_dt.date], week: int, end: bool = False) -> Optional[str]:
    """Monday of a plan week (or its Friday with end=True) when the plan has a start date."""
    if not start:
        return None
    return (start + _dt.timedelta(weeks=week - 1, days=4 if end else 0)).isoformat()


def build(findings: Dict[str, Any], checklists: Optional[Dict[str, Any]], layers: Dict[str, Dict[str, Any]],
          intake: Dict[str, Any], ai: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    plan_cfg = intake.get("plan") or {}
    rates = dict(intake_mod.DEFAULT_DAY_RATES)
    rates.update(plan_cfg.get("dayRates") or {})
    currency = plan_cfg.get("currency") or "EUR"
    contingency = float(plan_cfg.get("contingencyPct") if plan_cfg.get("contingencyPct") is not None else 15)
    start: Optional[_dt.date] = None
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", plan_cfg.get("startDate") or ""):
        try:
            start = _monday(_dt.date.fromisoformat(plan_cfg["startDate"]))
        except ValueError:
            start = None

    tasks = collect_tasks(findings, checklists, layers, ai)
    wps = _work_packages(tasks, layers)
    impl_total = sum(w["implementationDays"] for w in wps)
    # project management, design authority and the re-assessment at the end of every phase that has work
    for phase in PHASES:
        phase_impl = sum(w["implementationDays"] for w in wps if w["phase"] == phase)
        if not phase_impl:
            continue
        pm_days = _half(max(2.0, 0.12 * phase_impl) + (2.0 if phase == "now" else 0.0))
        da_days = _half(max(1.0, 0.05 * phase_impl))
        wps.append({
            "id": f"WP-PMO-{list(PHASES).index(phase) + 1:02d}", "workstream": "pmo",
            "workstreamTitle": WORKSTREAMS["pmo"]["title"], "group": "",
            "title": f"{WORKSTREAMS['pmo']['title']} - {PHASES[phase]['short']}", "phase": phase,
            "objective": ("Kick-off, design authority decisions, " if phase == "now" else "Design authority, ")
                         + "status reporting, risk management and a re-assessment at the end of the phase.",
            "tasks": [_task("pmo", "PMO", "Project management and reporting", "medium", "plan", pm_days, "pmo", phase),
                      _task("pmo", "DA", "Design authority (architecture decisions)", "medium", "plan", da_days, "pmo",
                            phase),
                      _task("pmo", "REASSESS", "Re-assessment with azgov-assess and plan re-baseline", "medium", "plan",
                            1.0, "pmo", phase)],
            "implementationDays": 0.0, "days": _half(pm_days + da_days + 1.0), "roleOverride":
                {"pm": pm_days, "architect": da_days, "engineer": 1.0},
            "deliverables": list(DELIVERABLES["pmo"]), "acceptance": ["Phase report accepted by the customer sponsor."],
            "dependsOn": [],
        })
    tasks_by_ref = {t["ref"]: w["id"] for w in wps for t in w["tasks"] if t["kind"] == "layer"}
    _dependencies(wps, tasks_by_ref)
    duration = _schedule(wps)
    for w in wps:
        if w["workstream"] == "pmo":  # runs alongside the whole phase
            w["startWeek"] = PHASES[w["phase"]]["start"]
            phase_ends = [x["endWeek"] for x in wps if x["phase"] == w["phase"] and x["workstream"] != "pmo"]
            w["endWeek"] = max([PHASES[w["phase"]]["end"]] + phase_ends)
            w["durationWeeks"] = w["endWeek"] - w["startWeek"] + 1
            w["overrunsPhase"] = False
        split = w.pop("roleOverride", None) or {r: w["days"] * share
                                                for r, share in WORKSTREAMS[w["workstream"]]["roles"].items()}
        w["roles"] = {r: round(d, 1) for r, d in split.items() if d}
        w["cost"] = round(sum(d * float(rates.get(r, 0)) for r, d in split.items()))
        w["startDate"], w["endDate"] = week_date(start, w["startWeek"]), week_date(start, w["endWeek"], end=True)
    duration = max([duration] + [w["endWeek"] for w in wps])
    wps.sort(key=lambda w: (list(PHASES).index(w["phase"]), w["workstream"] != "pmo",
                            list(WORKSTREAMS).index(w["workstream"]), w["id"]))

    role_days: Dict[str, float] = defaultdict(float)
    for w in wps:
        for r, d in w["roles"].items():
            role_days[r] += d
    roles = [{"key": r, "title": intake_mod.ROLES.get(r, r), "rate": rates.get(r, 0), "days": round(role_days[r], 1),
              "cost": round(role_days[r] * float(rates.get(r, 0)))} for r in intake_mod.ROLES if role_days.get(r)]
    days = round(sum(w["days"] for w in wps), 1)
    cost = sum(w["cost"] for w in wps)
    cont = round(cost * contingency / 100)
    phases = []
    for key, meta in PHASES.items():
        sel = [w for w in wps if w["phase"] == key]
        if sel:
            phases.append({"key": key, "title": meta["title"], "short": meta["short"], "workPackages": len(sel),
                           "days": round(sum(w["days"] for w in sel), 1), "cost": sum(w["cost"] for w in sel),
                           "startWeek": min(w["startWeek"] for w in sel), "endWeek": max(w["endWeek"] for w in sel)})
    workstreams = []
    for key, meta in WORKSTREAMS.items():
        sel = [w for w in wps if w["workstream"] == key]
        if sel:
            workstreams.append({"key": key, "title": meta["title"], "workPackages": [w["id"] for w in sel],
                                "days": round(sum(w["days"] for w in sel), 1), "cost": sum(w["cost"] for w in sel)})
    milestones = [{"title": "Kick-off and design authority", "week": 1}]
    for ph in phases:
        milestones.append({"title": f"End of {ph['short'].lower()} phase - re-assessment", "week": ph["endWeek"]})
    for m in milestones:
        m["date"] = week_date(start, m["week"], end=m["week"] != 1)
    rate_text = ", ".join(f"{intake_mod.ROLES.get(r, r)} {rates[r]:,}" for r in intake_mod.ROLES if r in rates)
    return {
        "schema": SCHEMA, "generatedAt": util.iso(),
        "currency": currency, "dayRates": rates, "contingencyPct": contingency, "hoursPerDay": 8,
        "startDate": start.isoformat() if start else None, "partner": plan_cfg.get("partner") or "",
        "workPackages": wps, "phases": phases, "workstreams": workstreams, "roles": roles,
        "totals": {"days": days, "cost": cost, "contingency": cont, "costWithContingency": cost + cont,
                   "daysWithContingency": round(days * (1 + contingency / 100), 1),
                   "rangeLow": round((cost + cont) * 0.85), "rangeHigh": round((cost + cont) * 1.25),
                   "tasks": sum(len(w["tasks"]) for w in wps if w["workstream"] != "pmo")},
        "durationWeeks": duration, "milestones": milestones,
        "assumptions": [a.format(hours=8, rates=rate_text, currency=currency, contingency=f"{contingency:g}")
                        for a in ASSUMPTIONS],
        "exclusions": list(EXCLUSIONS),
        "risks": [{"risk": r, "mitigation": m} for r, m in RISKS],
        "method": {
            "findingDays": BASE_DAYS, "checklistDays": CHECKLIST_DAYS, "overheadPct": int(OVERHEAD * 100),
            "economyAfter": ECONOMY_AFTER, "economyFactor": ECONOMY_FACTOR, "daysPerWeek": DAYS_PER_WEEK,
            "text": [
                "Findings: low / medium / high effort = 1 / 3 / 8 days, scaled by the number of affected objects "
                "(1 + 0.25 x log2 n, at most 3x); warnings count 60%.",
                "Checklist items: High / Medium / Low severity = 1 / 0.75 / 0.5 days, scaled by non-compliant resources "
                "(1 + 0.2 x log2 n, at most 2.5x); partially compliant items count 80%.",
                "Layer controls: low / medium / high effort = 1 / 3 / 8 days (partial 60%); 'confirm' tasks for "
                "missing evidence 0.5 day; 'assess and decide' tasks for manual controls 1 day.",
                f"Within a work package tasks beyond the {ECONOMY_AFTER} largest count {int(ECONOMY_FACTOR * 100)}% "
                f"(shared design and automation); {int(OVERHEAD * 100)}% is added for design, documentation, testing "
                "and handover.",
                "Project management: 12% of the implementation days per phase (at least 2 days, plus 2 days of kick-off), "
                "design authority 5% (at least 1 day), one re-assessment day per phase.",
                f"Duration: about {DAYS_PER_WEEK:g} partner days per week per work package (1.5 people); a work package "
                "starts when the work packages it depends on are finished.",
            ],
        },
    }
