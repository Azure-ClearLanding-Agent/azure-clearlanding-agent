"""Word (.docx) deliverables: the assessment report, the remediation project plan and the questionnaire.

Same evidence as the HTML/PDF report (the data is loaded through report.Report), laid out as editable consulting
documents: a cover page, a contents field Word refreshes on opening, numbered headings and tables.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import TOOL_NAME, __version__
from . import intake as intake_mod
from . import scoring, util
from .docx import Cell, Document, R

ACCENT = "17457F"
CHIP = {  # (fill, text) - text colour chosen for contrast on the fill
    "critical": ("8E1B1B", "FFFFFF"), "high": ("C62828", "FFFFFF"), "medium": ("F6B26B", "1F2937"),
    "low": ("FFE08A", "1F2937"), "info": ("E5E7EB", "374151"),
    "fail": ("C62828", "FFFFFF"), "warn": ("F6B26B", "1F2937"), "pass": ("2E7D32", "FFFFFF"),
    "not_assessed": ("E5E7EB", "374151"),
    "gap": ("C62828", "FFFFFF"), "partial": ("F6B26B", "1F2937"), "met": ("2E7D32", "FFFFFF"),
    "unknown": ("E5E7EB", "374151"), "manual": ("DCE7F5", "1F2937"), "not_applicable": ("F3F4F6", "4B5563"),
    "non_compliant": ("C62828", "FFFFFF"), "compliant": ("2E7D32", "FFFFFF"), "no_data": ("F3F4F6", "4B5563"),
    "error": ("F6B26B", "1F2937"), "needs_access": ("FFFFFF", "4B5563"),
}
STATUS_TEXT = {"fail": "Fail", "warn": "Warning", "pass": "Pass", "info": "Info", "not_assessed": "Not assessed",
               "gap": "Gap", "partial": "Partially met", "met": "Met", "unknown": "No evidence",
               "manual": "Manual review", "not_applicable": "Not applicable", "non_compliant": "Non-compliant",
               "compliant": "Compliant", "no_data": "No resources", "error": "Query error",
               "needs_access": "Needs tenant access"}
PHASE_FILL = {"now": "C62828", "next": "E8833A", "later": "2A78D6"}
PHASE_TEXT = {"now": "Now", "next": "Next", "later": "Later"}


def chip(key: str, text: Optional[str] = None) -> R:
    fill, color = CHIP.get(key, CHIP["info"])
    return R(f" {text or STATUS_TEXT.get(key) or key.replace('_', ' ').title()} ", bold=True, color=color, fill=fill,
             size=8)


def sev(key: str) -> R:
    key = (key or "info").lower()
    return chip(key, key.title())


def score_fill(score: Optional[float]) -> str:
    if score is None:
        return "9CA3AF"
    return "2E7D32" if score >= 75 else ("B26B00" if score >= 50 else "C62828")


def fmt_score(score: Optional[float]) -> str:
    return "–" if score is None else ("100" if score >= 99.95 else f"{score:.1f}")


def money(value: Any, currency: str = "") -> str:
    try:
        return f"{currency} {int(round(float(value))):,}".strip()
    except (TypeError, ValueError):
        return "–"


def _clip(text: Any, n: int = 400) -> str:
    s = "" if text is None else str(text)
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


def _label(tenant: Dict[str, Any], name: str) -> str:
    return util.slug((tenant.get("defaultDomain") or name).split(".")[0], 30)


# ----------------------------------------------------------------------------------------------
# Entry points
# ----------------------------------------------------------------------------------------------
def write_documents(run_dir: Path, documents: Iterable[str], target_dir: Optional[Path] = None,
                    stem: Optional[str] = None) -> Dict[str, Path]:
    """Write the requested Word documents of a run ({"docx": report, "plan": ..., "questionnaire": ...})."""
    from .report import Report
    rep = Report(run_dir)
    documents = list(documents)
    out_dir = target_dir or run_dir / "report"
    label = _label(rep.tenant, rep.tenant_name)
    stamp = rep.assessed_at.strftime("%Y%m%d")
    produced: Dict[str, Path] = {}
    if "report" in documents:
        name = (stem or f"Azure-Governance-Assessment_{label}_{stamp}") + ".docx"
        produced["docx"] = build_report(rep).save(out_dir / name)
    if "plan" in documents and rep.plan and rep.plan.get("workPackages"):
        produced["plan"] = build_plan(rep).save(out_dir / f"Remediation-Project-Plan_{label}_{stamp}.docx")
    if "questionnaire" in documents:
        produced["questionnaire"] = write_questionnaire(
            out_dir / f"Assessment-Questionnaire_{label}_{stamp}.docx",
            rep.intake if rep.intake_answered else None, rep.tenant_name)
    return produced


def write_questionnaire(path: Path, data: Optional[Dict[str, Any]] = None, tenant_name: str = "") -> Path:
    return build_questionnaire(data, tenant_name).save(path)


def _document(rep: Any, title: str) -> Document:
    org = rep.intake["organization"].get("name") or rep.tenant_name
    return Document(title=f"{title} - {rep.tenant_name}", subject=title, author=TOOL_NAME,
                    keywords=("Azure", "governance", "assessment"), accent=ACCENT,
                    header_text=f"{title} · {org}", footer_text=f"Confidential · {rep.date()}",
                    created=rep.assessed_at)


def _cover_lines(rep: Any) -> List[Tuple[str, str]]:
    src = rep.f.get("sources") or {}
    evidence = []
    if rep.coverage:
        evidence.append(f"AzGovViz {(src.get('azgovviz') or {}).get('version') or ''} export, no tenant access")
    elif (src.get("azgovviz") or {}).get("available"):
        evidence.append(f"AzGovViz {(src.get('azgovviz') or {}).get('version') or ''}".strip())
    if (src.get("inventory") or {}).get("available") and not rep.coverage:
        evidence.append("Azure Resource Graph")
    if (src.get("checklists") or {}).get("available"):
        evidence.append("Azure review checklists")
    lines = []
    if rep.intake["organization"].get("name"):
        lines.append(("Prepared for", rep.intake["organization"]["name"]))
    lines += [("Tenant", f"{rep.tenant_name}"),
              ("Tenant ID", " · ".join(v for v in (rep.tenant.get("defaultDomain"), rep.tenant.get("tenantId")) if v)),
              ("Scope", (rep.f.get("scope") or {}).get("description") or "Tenant root management group"),
              ("Assessed", rep.date()),
              ("Evidence", " · ".join(evidence) or "n/a")]
    return lines


# ----------------------------------------------------------------------------------------------
# Assessment report
# ----------------------------------------------------------------------------------------------
def build_report(rep: Any) -> Document:
    doc = _document(rep, "Azure Governance Assessment")
    ov = rep.scores.get("overall") or {}
    rating = ov.get("rating") or {}
    doc.cover("Azure Governance Assessment", rep.tenant_name, _cover_lines(rep),
              badge=(f"{fmt_score(ov.get('score'))} / 100", f"{rating.get('name', 'Not assessed')} · stage "
                     f"{rating.get('level') or '–'} of 5", score_fill(ov.get("score"))),
              note=("Assessed from an AzGovViz export without access to the tenant: scores cover that evidence only "
                    "(see Evidence coverage). " if rep.coverage else
                    "Read-only assessment: evidence was collected with read permissions only. ")
                   + "Verify findings before acting. Not an official Microsoft attestation. Confidential - contains "
                     "tenant configuration data.")
    doc.toc()
    _report_summary(doc, rep)
    _report_scope(doc, rep)
    _report_scores(doc, rep)
    _report_risks(doc, rep)
    _report_roadmap(doc, rep)
    for res in rep.layers.values():
        _layer(doc, rep, res)
    if rep.plan and rep.plan.get("workPackages"):
        _plan_summary(doc, rep)
    _report_findings(doc, rep)
    _report_checklists(doc, rep)
    _report_environment(doc, rep)
    _report_method(doc, rep)
    return doc


def _report_summary(doc: Document, rep: Any) -> None:
    doc.heading("Executive summary", 1)
    if rep.coverage:
        from .offline import coverage_sentence
        doc.callout(coverage_sentence(rep.coverage) + " Evidence coverage (under Method and sources) lists what is "
                    "missing and how to complete the assessment.", kind="warning", title="AzGovViz-only assessment")
    ov = rep.scores.get("overall") or {}
    gaps = Counter(x["severity"] for x in rep.findings if x["status"] in ("fail", "warn"))
    passes = sum(1 for x in rep.findings if x["status"] == "pass")
    figures = [("Governance maturity score", f"{fmt_score(ov.get('score'))} / 100 - "
                                             f"{(ov.get('rating') or {}).get('name', 'Not assessed')}"),
               ("High or critical gaps", str(gaps.get("critical", 0) + gaps.get("high", 0))),
               ("Medium / low gaps", f"{gaps.get('medium', 0)} / {gaps.get('low', 0)}"),
               ("Controls in place", str(passes))]
    for res in rep.layers.values():
        c = res.get("counts") or {}
        figures.append((res.get("title") or res.get("key"),
                        f"{fmt_score(res.get('score'))} / 100 - {c.get('gap', 0)} gaps, {c.get('partial', 0)} partial"))
    if rep.plan and rep.plan.get("workPackages"):
        t = rep.plan.get("totals") or {}
        figures.append(("Remediation estimate", f"{money(t.get('costWithContingency'), rep.plan.get('currency'))} · "
                                                f"{t.get('days', 0):,.1f} partner days · {rep.plan.get('durationWeeks')} weeks"))
    doc.kv(figures)
    doc.spacer(6)
    if rep.ai and rep.ai.get("executiveSummary"):
        if rep.ai.get("overallAssessment"):
            doc.paragraph(rep.ai["overallAssessment"], bold=True, size=11.5, color=ACCENT, space_after=6)
        doc.markdown(rep.ai["executiveSummary"])
        if rep.ai.get("strengths"):
            doc.heading("Strengths", 2)
            doc.bullets(rep.ai["strengths"])
        doc.paragraph([R(f"Narrative written by the AI analysis step ({rep.ai.get('generatedBy') or 'GitHub Copilot'}) "
                         "from the evidence in this report.", italic=True, color="6B7280", size=8.5)])
    else:
        doc.markdown(rep.generated_summary())


def _report_scope(doc: Document, rep: Any) -> None:
    doc.heading("Assessment scope", 1)
    doc.paragraph("The intake questionnaire decided the checklists, layers and documents of this assessment."
                  if rep.intake_answered else "No questionnaire was answered for this run, so the defaults applied.")
    doc.table(["Question", "Answer"], [[q, a] for q, a in intake_mod.summary_rows(rep.intake) if a != "-"],
              widths=[2, 3], zebra=True)


def _report_scores(doc: Document, rep: Any) -> None:
    doc.heading("Scores by design area", 1)
    doc.paragraph("Each score blends tenant-level governance checks (60%) with Azure review-checklist results (40%), "
                  "weighted by severity. Maturity stages: Initial < 40 ≤ Developing < 60 ≤ Defined < 75 ≤ Managed < 90 "
                  "≤ Optimized.")
    rows = []
    for d in rep.scores.get("domains", []):
        c = d["checks"]
        comment = ((rep.ai or {}).get("domainCommentary") or {}).get(d["key"], "")
        rows.append([Cell([R(d["name"], bold=True)] + ([R("\n" + comment, size=8, color="4B5563")] if comment else [])),
                     Cell(fmt_score(d.get("score")), fill=score_fill(d.get("score")) if d.get("score") is not None else None,
                          color="FFFFFF" if d.get("score") is not None else None, bold=True, align="center"),
                     (d.get("rating") or {}).get("name", "Not assessed"),
                     f"{c['fail']} / {c['warn']} / {c['pass']}",
                     f"{c['checklistFailing']} / {c['checklistItems']}" if c["checklistItems"] else "–"])
    doc.table(["Design area", "Score", "Maturity", "Fail / warn / pass", "Checklist items failing"], rows,
              widths=[4, 1, 1.4, 1.4, 1.4], align=["left", "center", "left", "center", "center"])


def _report_risks(doc: Document, rep: Any) -> None:
    doc.heading("Top risks", 1)
    if rep.ai and rep.ai.get("keyRisks"):
        doc.paragraph("Prioritised by the AI analysis step from the evidence in this report.", italic=True,
                      color="6B7280")
        for r in rep.ai["keyRisks"]:
            dom = scoring.DOMAINS.get(r.get("domain") or "", {}).get("name", "")
            doc.heading(r.get("title") or "", 3)
            doc.paragraph([sev(r.get("severity") or "medium"), R(f"  {dom}", color="6B7280", size=9)])
            doc.kv([("Why it matters", r.get("why") or ""), ("Evidence", r.get("evidence") or ""),
                    ("Do this", r.get("recommendation") or ""),
                    ("Related findings", ", ".join(r.get("relatedFindings") or []) or "–")])
        return
    doc.paragraph("The highest-severity failing findings (run the plugin's AI analysis step for business-risk "
                  "prioritisation).", italic=True, color="6B7280")
    for fid in (rep.f.get("summary") or {}).get("topRisks", [])[:6]:
        x = rep.by_id.get(fid)
        if not x:
            continue
        doc.heading(f"{x['title']} ({fid})", 3)
        doc.paragraph([sev(x["severity"]), R("  "), chip(x["status"])])
        doc.kv([("Finding", x.get("summary") or ""), ("Why it matters", x.get("details") or ""),
                ("Do this", x.get("recommendation") or "")])


def _report_roadmap(doc: Document, rep: Any) -> None:
    doc.heading("Remediation roadmap", 1)
    if rep.ai and rep.ai.get("roadmap"):
        phases = rep.ai["roadmap"]
        doc.paragraph("Sequenced by the AI analysis step.", italic=True, color="6B7280")
    else:
        fails = [x for x in rep.findings if x["status"] in ("fail", "warn")]
        phases = []
        for name, sel in (("Now (0-30 days)", ("critical", "high")), ("Next (30-90 days)", ("medium",)),
                          ("Later (90-180 days)", ("low",))):
            phases.append({"phase": name, "items": [
                {"title": x["title"], "detail": x.get("recommendation", ""), "effort": x.get("effort"),
                 "relatedFindings": [x["id"]]} for x in fails if x["severity"] in sel][:8]})
        doc.paragraph("Derived from finding severity: high first, then medium, then low.", italic=True, color="6B7280")
    for p in phases[:3]:
        doc.heading(p.get("phase") or "", 2)
        items = []
        for it in p.get("items") or []:
            meta = " · ".join(v for v in (f"effort {it['effort']}" if it.get("effort") else "", it.get("owner") or "",
                                          ", ".join(it.get("relatedFindings") or [])) if v)
            items.append([R(it.get("title") or "", bold=True)] + ([R(" - " + it["detail"])] if it.get("detail") else [])
                         + ([R(f"  ({meta})", color="6B7280", size=8.5)] if meta else []))
        if items:
            doc.bullets(items, numbered=True)
        else:
            doc.paragraph("Nothing scheduled.", italic=True, color="6B7280")
    if rep.plan and rep.plan.get("workPackages"):
        doc.paragraph("The remediation project plan turns this roadmap into work packages with effort, schedule and a "
                      "partner cost estimate (separate Word document; summary in the chapter "
                      "\"Remediation project plan\").", italic=True, color="6B7280")


def _layer(doc: Document, rep: Any, res: Dict[str, Any]) -> None:
    from .report import LAYER_INTRO
    key = res.get("key") or ""
    doc.heading(res.get("title") or key, 1, page_break=True)
    doc.paragraph(LAYER_INTRO.get(key, ""), italic=True, color="4B5563")
    c = res.get("counts") or {}
    doc.paragraph([R("Score ", bold=True), R(f"{fmt_score(res.get('score'))} / 100", bold=True,
                                              color=score_fill(res.get("score")), size=13),
                   R(f"   {c.get('met', 0)} met · {c.get('partial', 0)} partial · {c.get('gap', 0)} gaps · "
                     f"{c.get('unknown', 0)} without evidence · {c.get('manual', 0)} manual review", color="4B5563")])
    if res.get("summary"):
        doc.markdown(res["summary"])
    if rep.ai and (rep.ai.get("layerCommentary") or {}).get(key):
        doc.callout(rep.ai["layerCommentary"][key], kind="info",
                    title=f"AI analysis · {rep.ai.get('generatedBy') or 'GitHub Copilot'}")
    groups = res.get("groups") or []
    if groups:
        rows = []
        for g in groups:
            gc = g.get("counts") or {}
            rows.append([Cell([R(g.get("title") or g.get("key") or "", bold=True)]
                              + ([R("  selected", color=ACCENT, bold=True, size=8)] if g.get("selected") else [])),
                         Cell(fmt_score(g.get("score")), fill=score_fill(g.get("score")) if g.get("score") is not None
                              else None, color="FFFFFF" if g.get("score") is not None else None, bold=True,
                              align="center"),
                         gc.get("met", 0), gc.get("partial", 0), gc.get("gap", 0), gc.get("unknown", 0),
                         gc.get("manual", 0)])
        doc.table(["", "Score", "Met", "Partial", "Gap", "No evidence", "Manual"], rows,
                  widths=[4, 1, 0.8, 0.8, 0.8, 1, 0.9], align=["left"] + ["center"] * 6)
    if res.get("actions"):
        doc.heading("What you need to do", 2)
        titles = {g.get("key"): g.get("title") for g in groups}
        by_group: Dict[Any, List[Dict[str, Any]]] = {}
        for a in res["actions"]:
            by_group.setdefault(a.get("group") if a.get("group") in titles else None, []).append(a)
        for gkey, actions in sorted(by_group.items(), key=lambda kv: list(titles).index(kv[0])
                                    if kv[0] in titles else len(titles)):
            if len(by_group) > 1 or gkey is not None:
                doc.paragraph([R(titles.get(gkey) or "All targets", bold=True, color=ACCENT)], keep_with_next=True,
                              space_before=4)
            items = []
            for a in actions:
                meta = " · ".join(v for v in (PHASE_TEXT.get(a.get("phase") or "", a.get("phase") or ""),
                                              f"effort {a['effort']}" if a.get("effort") else "",
                                              ", ".join(a.get("controls") or [])) if v)
                items.append([R(a.get("title") or "", bold=True)] + ([R(" - " + a["detail"])] if a.get("detail") else [])
                             + ([R(f"  ({meta})", color="6B7280", size=8.5)] if meta else []))
            doc.bullets(items, numbered=True)
    order = {"gap": 0, "partial": 1, "unknown": 2, "manual": 3, "met": 4, "not_applicable": 5}
    known = {g.get("key") for g in groups}
    sections = [(g.get("key"), f"Requirements - {g.get('title')}") for g in groups]
    if not groups or any(x.get("group") not in known for x in res.get("controls") or []):
        sections.append((None, "Other requirements" if groups else "Requirements"))
    for gkey, title in sections:
        controls = [x for x in res.get("controls") or []
                    if (x.get("group") == gkey if gkey is not None else x.get("group") not in known)]
        if not controls:
            continue
        controls.sort(key=lambda x: (order.get(x.get("status"), 9),
                                     scoring.SEVERITY_ORDER.get(x.get("severity") or "medium", 9), x.get("id") or ""))
        doc.heading(title, 2)
        rows = []
        for x in controls:
            action = x.get("action") if x.get("status") not in ("met", "not_applicable") else ""
            rows.append([Cell([R(x.get("id") or "", bold=True)], size=7.5),
                         Cell([R(x.get("title") or "", bold=True)]
                              + ([R("\n" + _clip(x["evidence"], 300), size=7.5, color="4B5563")] if x.get("evidence")
                                 else [])),
                         Cell([chip(x.get("status") or "unknown")]), Cell([sev(x.get("severity") or "medium")]),
                         _clip(action, 400)])
        doc.table(["ID", "Requirement and evidence", "Status", "Severity", "Action"], rows,
                  widths=[1.1, 4.2, 1.3, 1.1, 4], font_size=8)
    for name, value in (res.get("extra") or {}).items():
        table = _extra_table(value)
        if table:
            from .report import EXTRA_TITLES, humanize
            doc.heading(EXTRA_TITLES.get(name) or humanize(name), 3)
            cols, rows, note = table
            doc.table(cols, rows, font_size=7.5, widths=_auto_widths(cols, rows))
            if note:
                doc.paragraph(note, italic=True, color="6B7280", size=8)
    if res.get("notes"):
        doc.heading("Notes", 3)
        doc.bullets([_clip(n, 600) for n in res["notes"]])


def _auto_widths(cols: List[str], rows: List[List[Any]]) -> List[float]:
    """Relative column widths: wide enough for the longest word in the column (so 'Likelihood' or 'Medium' never
    breaks mid-word) and for about three lines of its average text."""
    out = []
    for i, c in enumerate(cols):
        cells = [str(r[i]) for r in rows if i < len(r) and r[i] not in (None, "")]
        longest = max([len(w) for t in cells + [c] for w in t.split()] or [4])
        avg = sum(len(t) for t in cells) / len(cells) if cells else 0
        out.append(float(max(5, min(30, max(min(longest, 14) + 2, avg / 2.5)))))  # +2: cell padding
    return out


def _extra_table(value: Any, max_rows: int = 30) -> Optional[Tuple[List[str], List[List[Any]], str]]:
    from .report import _cell, humanize
    if isinstance(value, list) and value and all(isinstance(v, dict) for v in value):
        cols: List[str] = []
        for row in value[:max_rows]:
            cols.extend(k for k in row if k not in cols)
        cols = cols[:7]
        rows = [[_clip(_cell(r.get(c)), 160) if not isinstance(r.get(c), (int, float)) else r.get(c) for c in cols]
                for r in value[:max_rows]]
        note = f"{max_rows} of {len(value):,} rows shown; analysis/layers.json has all." if len(value) > max_rows else ""
        return [humanize(c) for c in cols], rows, note
    if isinstance(value, dict) and value and all(not isinstance(v, (dict, list)) or
                                                 (isinstance(v, list) and all(not isinstance(i, dict) for i in v))
                                                 for v in value.values()):
        return ["Item", "Value"], [[humanize(k), _clip(_cell(v), 300)]
                                   for k, v in value.items()], ""
    return None


def _plan_summary(doc: Document, rep: Any) -> None:
    p = rep.plan
    cur = p.get("currency") or ""
    t = p.get("totals") or {}
    doc.heading("Remediation project plan", 1, page_break=True)
    doc.paragraph(f"{len(p['workPackages'])} work packages close the gaps in this report over about "
                  f"{p.get('durationWeeks')} weeks, with an indicative partner effort of {t.get('days', 0):,.1f} "
                  f"person-days and {money(t.get('costWithContingency'), cur)} including "
                  f"{p.get('contingencyPct', 0):g}% contingency (range {money(t.get('rangeLow'), cur)} - "
                  f"{money(t.get('rangeHigh'), cur)}). The separate document \"Remediation project plan\" has every "
                  "task, deliverable, acceptance criterion and the estimate appendix.")
    if rep.ai and rep.ai.get("planSummary"):
        doc.callout(rep.ai["planSummary"], kind="info", title="AI analysis")
    doc.table(["Phase", "Work packages", "Days", "Cost (before contingency)", "Weeks"],
              [[ph["title"], ph["workPackages"], f"{ph['days']:,.1f}", money(ph["cost"], cur),
                f"{ph['startWeek']}-{ph['endWeek']}"] for ph in p.get("phases") or []],
              widths=[3, 1.2, 1, 1.6, 1], align=["left", "center", "right", "right", "center"])
    doc.table(["ID", "Work package", "Phase", "Weeks", "Days", "Cost"],
              [[w["id"], w["title"], PHASE_TEXT.get(w["phase"], w["phase"]), f"{w['startWeek']}-{w['endWeek']}",
                f"{w['days']:,.1f}", money(w["cost"], cur)] for w in p["workPackages"]],
              widths=[1.2, 5, 0.9, 0.9, 0.8, 1.3], align=["left", "left", "center", "center", "right", "right"],
              font_size=8)


def _report_findings(doc: Document, rep: Any) -> None:
    doc.heading("Findings", 1, page_break=True)
    doc.paragraph("Tenant-level checks computed from AzGovViz output and Azure Resource Graph, grouped by design area. "
                  "Gaps are described with evidence and the recommended fix; passed and informational checks are listed "
                  "in the overview table of each area.")
    domains = {d["key"]: d for d in rep.scores.get("domains", [])}
    for key, meta in scoring.DOMAINS.items():
        items = [x for x in rep.findings if x["domain"] == key]
        if not items:
            continue
        doc.heading(f"{meta['name']} - score {fmt_score((domains.get(key) or {}).get('score'))}", 2)
        doc.table(["ID", "Finding", "Status", "Severity"],
                  [[x["id"], Cell([R(x["title"], bold=True), R("\n" + _clip(x.get("summary"), 300), size=7.5,
                                                               color="4B5563")]),
                    Cell([chip(x["status"])]), Cell([sev(x["severity"])])] for x in items],
                  widths=[1, 6, 1.3, 1.2], font_size=8)
        for x in items:
            if x["status"] not in ("fail", "warn"):
                continue
            doc.heading(f"{x['id']} {x['title']}", 3)
            doc.paragraph([chip(x["status"]), R("  "), sev(x["severity"]),
                           R(f"   effort {x.get('effort', 'medium')} · source {x.get('source', '')}", color="6B7280",
                             size=8.5)])
            doc.kv([("Finding", x.get("summary") or ""), ("Why it matters", x.get("details") or "-"),
                    ("Recommendation", x.get("recommendation") or "-")])
            ev = x.get("evidence") or {}
            if ev.get("rows"):
                shown = ev["rows"][:12]
                doc.table(ev.get("columns") or [], [[_clip(v, 120) if isinstance(v, str) else v for v in r] for r in shown],
                          font_size=7.5, caption=(f"Evidence: {len(shown)} of {ev.get('total', len(shown)):,} rows"
                                                  if ev.get("total", 0) > len(shown) else "Evidence"))
            refs = [R(r.get("title") or "Learn more", link=r.get("url"), color="1F5FAD", underline=True, size=8.5)
                    for r in x.get("references") or [] if str(r.get("url") or "").startswith("https://")]
            if refs:
                runs: List[Any] = [R("References: ", size=8.5, color="6B7280")]
                for i, r in enumerate(refs):
                    runs += ([R(" · ", size=8.5, color="6B7280")] if i else []) + [r]
                doc.paragraph(runs)


def _report_checklists(doc: Document, rep: Any) -> None:
    doc.heading("Azure review checklists", 1, page_break=True)
    cl = rep.cl or {}
    if not cl.get("checklists"):
        doc.paragraph("Checklist evaluation was not run for this assessment.")
        return
    src = cl.get("source") or {}
    doc.paragraph("Recommendations from Azure/review-checklists"
                  + (f" (commit {(src.get('commit') or '')[:7]})" if src.get("commit") else "")
                  + ", evaluated with their Azure Resource Graph queries against this tenant. Items without a query need "
                    "a reviewer; several are answered by tenant evidence from the findings. Checklists that belong to a "
                    "layer are scored in that layer.")
    rows = []
    for c in cl["checklists"]:
        s = c.get("summaryAssisted") or c["summary"]
        sc = s["statusCounts"]
        layer = (rep.layers.get(c.get("layer")) or {}).get("title") if c.get("layer") else ""
        rows.append([Cell([R(c["title"], bold=True)] + ([R(f"\nscored in: {layer}", size=7.5, color="4B5563")]
                                                        if layer else [])),
                     s["items"], s["evaluated"], sc["compliant"], sc["partial"], sc["non_compliant"],
                     sc["manual"], fmt_score(s.get("score"))])
    doc.table(["Checklist", "Items", "Evaluated", "Compliant", "Partial", "Non-compliant", "Manual", "Score %"], rows,
              widths=[4, 0.8, 1, 1, 0.9, 1.2, 0.9, 0.9], align=["left"] + ["center"] * 7, font_size=8)
    failing = []
    for c in cl["checklists"]:
        for i in c.get("items", []):
            st = i.get("assistedStatus") or i.get("status")
            if st in ("non_compliant", "partial"):
                failing.append((c, i, st))
    failing.sort(key=lambda r: (scoring.SEVERITY_ORDER.get((r[1].get("severity") or "").lower(), 9),
                                r[2] != "non_compliant", -((r[1].get("counts") or {}).get("nonCompliant") or 0)))
    if failing:
        doc.heading("Failing and partially compliant items", 2)
        limit = 120
        doc.table(["Item", "Recommendation", "Severity", "Result", "Non-compliant"],
                  [[f"{c['key'].upper()} {i.get('id') or (i.get('guid') or '')[:8]}", _clip(i.get("text"), 260),
                    Cell([sev((i.get("severity") or "medium").lower())]), Cell([chip(st)]),
                    (i.get("counts") or {}).get("nonCompliant", "") or ""] for c, i, st in failing[:limit]],
                  widths=[1.4, 5.5, 1.1, 1.4, 1.1], align=["left", "left", "center", "center", "right"], font_size=7.5)
        if len(failing) > limit:
            doc.paragraph(f"{limit} of {len(failing):,} items shown; the HTML report and checklists/results.json list "
                          "all of them.", italic=True, color="6B7280", size=8)
    corrections = (rep.f.get("sources") or {}).get("checklists", {}).get("corrections") or []
    if corrections:
        doc.heading("Checklist query corrections", 2)
        doc.paragraph("These upstream queries do not test what their item says, so a corrected query ran instead or the "
                      "item was set aside for manual review.")
        doc.table(["Item", "Recommendation", "Action", "Why"],
                  [[f"{'/'.join(k.upper() for k in c.get('checklists') or [])} {c.get('id') or (c.get('guid') or '')[:8]}",
                    _clip(c.get("text"), 200), c.get("action"), _clip(c.get("reason"), 300)] for c in corrections],
                  widths=[1.4, 3.5, 1, 4.5], font_size=7.5)


def _report_environment(doc: Document, rep: Any) -> None:
    doc.heading("Environment", 1, page_break=True)
    subs = rep.f.get("subscriptions") or []
    if subs:
        doc.heading("Subscriptions", 2)
        doc.table(["Subscription", "Management group path", "Resources", "Secure score", "Defender plans",
                   "Budget", "Activity log export"],
                  [[s.get("name"), s.get("mgPath") or "", s.get("resources"),
                    (fmt_score(s.get("secureScore")) + "%") if s.get("secureScore") is not None else "–",
                    s.get("defenderPlansOn"), "yes" if s.get("budget") else ("no" if s.get("budget") is False else "–"),
                    "yes" if s.get("activityLogExport") else ("no" if s.get("activityLogExport") is False else "–")]
                   for s in subs],
                  widths=[2.6, 3, 1, 1, 1, 0.8, 1.1], font_size=7.5)
    hier = rep.f.get("hierarchy")
    if hier:
        doc.heading("Management group hierarchy", 2)
        doc.bullets([_tree_item(hier)])
    inv = rep.f.get("inventorySummary") or {}
    if inv.get("types"):
        doc.heading("Resources by type", 2)
        doc.table(["Resource type", "Resources"], [[re.sub(r"^microsoft\.", "", t["type"]), t["n"]]
                                                   for t in inv["types"][:15]], widths=[5, 1], align=["left", "right"])
    if inv.get("locations"):
        doc.heading("Resources by region", 2)
        doc.table(["Region", "Resources"], [[r["location"], r["n"]] for r in inv["locations"][:15]], widths=[5, 1],
                  align=["left", "right"])


def _tree_item(node: Dict[str, Any]) -> Any:
    kind = "Management group" if node.get("type") == "mg" else "Subscription"
    meta = [f"{node['policyAssignments']} policy" if node.get("policyAssignments") is not None else "",
            f"{node['roleAssignments']} RBAC" if node.get("roleAssignments") is not None else "",
            f"{node['resources']} resources" if node.get("resources") is not None else ""]
    runs = [R(node.get("name") or "", bold=node.get("type") == "mg"),
            R(f"  {kind}{' · ' + ' · '.join(m for m in meta if m) if any(meta) else ''}", color="6B7280", size=8.5)]
    kids = [_tree_item(k) for k in node.get("children") or []]
    return (runs, kids) if kids else runs


def _report_method(doc: Document, rep: Any) -> None:
    doc.heading("Method and sources", 1)
    src = rep.f.get("sources") or {}
    azv = src.get("azgovviz") or {}
    steps = []
    cov = rep.coverage
    if cov:
        imp = cov.get("source") or {}
        steps.append(f"The output of AzGovViz {azv.get('version') or ''}, collected on "
                     f"{(imp.get('collectedAt') or '')[:10] or 'an unknown date'}, was imported ("
                     + {"html": "HTML report only", "zip": "zip of the output folder",
                        "folder": "output folder"}.get(imp.get("format"), "export")
                     + "). No Azure calls were made; the inventory was derived from the AzGovViz tables.")
    elif azv.get("available"):
        steps.append(f"AzGovViz {azv.get('version') or ''} collected the management-group hierarchy, Azure Policy, RBAC, "
                     "Defender for Cloud, network and resource data read-only.")
    if (src.get("inventory") or {}).get("available") and not cov:
        steps.append("Azure Resource Graph provided inventory, Defender for Cloud, Advisor, policy-state and configuration "
                     "evidence, plus the evidence of the sovereignty, AI security and migration layers.")
    if (src.get("checklists") or {}).get("available"):
        keys = ", ".join(c.get("key", "").upper() for c in (rep.cl or {}).get("checklists", []))
        steps.append(f"Azure review checklists ({keys}) were loaded without running their Resource Graph queries (no "
                     "tenant access): items for resource types absent from the export are not applicable, the others "
                     "need tenant access." if cov else
                     f"Azure review checklists ({keys}) were evaluated with their Resource Graph queries; the plugin's "
                     "Azure Migrate and Dr Migrate checklists use the same format.")
    steps += ["Findings are scored by severity (high 3, medium 2, low 1; warnings earn half credit). Design-area scores "
              "blend tenant checks (60%) and checklist results (40%); the overall score is the mean of assessed design "
              "areas.",
              "Layer scores count met requirements 1, partially met 0.5 and gaps 0, weighted by severity; requirements "
              "without evidence or needing manual review are listed but not scored.",
              "The remediation plan and its estimate are derived deterministically from the gaps (see the plan's method "
              "appendix) and are indicative until scoped with the customer."]
    doc.bullets(steps, numbered=True)
    limitations = []
    inv_err = (src.get("inventory") or {}).get("errors") or {}
    if cov:
        limitations.append("No access to the tenant: the evidence is the AzGovViz export only. Areas and checks it does "
                           "not cover are listed under Evidence coverage and are not scored.")
    elif not azv.get("available"):
        limitations.append("AzGovViz did not run or produced no output; platform findings rely on Resource Graph only.")
    if inv_err and not cov:
        limitations.append("Some Resource Graph / ARM probes were unavailable: " + ", ".join(sorted(inv_err)) + ".")
    if rep.ai_problems:
        limitations.append("The AI insights file has validation warnings: " + "; ".join(rep.ai_problems[:5]))
    if rep.ai and (rep.ai.get("notes") or "").strip():
        limitations.append("AI analysis notes: " + rep.ai["notes"].strip())
    limitations.append("AzGovViz shows what the identity that ran it could read; items without a query need human "
                       "review." if cov else
                       "Resource Graph and checklist queries return what the signed-in identity can read; items "
                       "without a query need human review.")
    doc.heading("Limitations", 2)
    doc.bullets(limitations)
    if cov:
        _report_coverage(doc, cov)
    doc.heading("Run details", 2)
    stage = azv.get("stage") or {}
    doc.kv([("Run folder", rep.dir.name), ("Generated", rep.f.get("generatedAt") or ""),
            ("Tool", f"{TOOL_NAME} {__version__} (GitHub Copilot CLI plugin)"),
            ("Signed-in identity", ((stage.get("prepare") or {}).get("account"))
             or ("none - AzGovViz export imported" if cov else "–")),
            ("Token source", (rep.f.get("scope") or {}).get("tokenProvider") or "–")])


def _report_coverage(doc: Document, cov: Dict[str, Any]) -> None:
    doc.heading("Evidence coverage", 2)
    doc.paragraph("This assessment had no access to the tenant. What each area could be assessed from, and what "
                  "needs tenant access:", space_after=4)
    label = {"assessed": "Covered", "partial": "Partly covered", "not_assessed": "Not covered"}
    rows = [[a["area"], chip({"assessed": "pass", "partial": "partial", "not_assessed": "not_assessed"}[a["status"]],
                             label[a["status"]]), ", ".join(a["evidence"]) or "-", "; ".join(a["missing"]) or "-"]
            for a in cov["areas"]]
    doc.table(["Area", "Coverage", "From the AzGovViz export", "Needs tenant access"], rows, widths=[2.2, 1.4, 3, 3.4],
              zebra=True)
    cl = cov.get("checklists") or {}
    notes = []
    if cl.get("items"):
        notes.append(f"Review checklists: {cl.get('needsAccess', 0):,} of {cl.get('items', 0):,} items need tenant "
                     f"access, {cl.get('notApplicable', 0):,} are not applicable (resource type absent), "
                     f"{cl.get('manual', 0):,} need manual review"
                     + (f" ({cl['assistedByFindings']:,} answered by platform findings)." if cl.get("assistedByFindings")
                        else "."))
    notes += [f"{l['title']}: {l['unknown']} of {l['controls']} requirements have no evidence in the export."
              for l in cov.get("layers") or [] if l["unknown"]]
    if notes:
        doc.bullets(notes)
    doc.heading("To complete the assessment", 3)
    doc.bullets(cov.get("toComplete") or [], numbered=True)


# ----------------------------------------------------------------------------------------------
# Remediation project plan
# ----------------------------------------------------------------------------------------------
def build_plan(rep: Any) -> Document:
    p = rep.plan
    cur = p.get("currency") or ""
    t = p.get("totals") or {}
    doc = _document(rep, "Remediation Project Plan")
    ov = rep.scores.get("overall") or {}
    lines = [(k, v) for k, v in _cover_lines(rep) if k in ("Prepared for", "Tenant", "Scope")]
    lines += [("Based on", f"Azure governance assessment of {rep.date()} (score {fmt_score(ov.get('score'))}, "
                           f"{(ov.get('rating') or {}).get('name', 'not assessed')})"),
              ("Delivery partner", p.get("partner") or "to be selected"),
              ("Start", p.get("startDate") or "week 1 = project start"),
              ("Duration", f"{p.get('durationWeeks')} weeks"),
              ("Partner effort", f"{t.get('days', 0):,.1f} person-days")]
    doc.cover("Remediation Project Plan", rep.tenant_name, lines,
              badge=(money(t.get("costWithContingency"), cur), f"indicative estimate incl. {p.get('contingencyPct', 0):g}% "
                                                               "contingency", ACCENT),
              note="Indicative plan and estimate derived from a read-only assessment; to be scoped and confirmed with "
                   "the delivery partner before contracting. Confidential.")
    doc.toc()

    doc.heading("Purpose and scope", 1)
    targets = [intake_mod.label("sovereignty.targets", k) for k in rep.intake["sovereignty"]["targets"]]
    doc.paragraph(f"This plan sequences the remediation of the gaps found in the Azure governance assessment of "
                  f"{rep.tenant_name} ({rep.date()}). It covers the platform findings, the failing Azure review-checklist "
                  "items" + (", and the layers " + ", ".join(res.get("title") or k for k, res in rep.layers.items())
                             if rep.layers else "") + ".")
    scope = [("Regulations and frameworks", "; ".join(intake_mod.label("regulations", r)
                                                       for r in rep.intake["regulations"]) or "-")]
    if "sovereignty" in rep.layers:
        scope.append(("Sovereign target(s)", "; ".join(targets) or "all three evaluated, none selected"))
    scope.append(("Data classification", intake_mod.label("dataClassification", rep.intake["dataClassification"])))
    doc.kv(scope)

    doc.heading("Plan at a glance", 1)
    doc.kv([("Work packages", f"{len(p['workPackages'])} ({t.get('tasks', 0):,} tasks)"),
            ("Partner effort", f"{t.get('days', 0):,.1f} person-days ({t.get('daysWithContingency', 0):,.1f} with "
                               "contingency)"),
            ("Estimate", f"{money(t.get('costWithContingency'), cur)} incl. {p.get('contingencyPct', 0):g}% contingency"),
            ("Indicative range", f"{money(t.get('rangeLow'), cur)} - {money(t.get('rangeHigh'), cur)}"),
            ("Duration", f"{p.get('durationWeeks')} weeks" + (f" from {p['startDate']}" if p.get("startDate") else ""))])
    if rep.ai and rep.ai.get("planSummary"):
        doc.callout(rep.ai["planSummary"], kind="info", title="AI analysis")
    doc.table(["Phase", "Work packages", "Days", "Cost (before contingency)", "Weeks"],
              [[ph["title"], ph["workPackages"], f"{ph['days']:,.1f}", money(ph["cost"], cur),
                f"{ph['startWeek']}-{ph['endWeek']}"] for ph in p.get("phases") or []],
              widths=[3, 1.2, 1, 1.6, 1], align=["left", "center", "right", "right", "center"])

    doc.heading("Approach and phases", 1)
    doc.bullets([[R("Phase 1 - Now (0-30 days): ", bold=True), R("contain the highest risks and take the decisions the "
                                                                    "rest depends on (design authority, target architecture).")],
                 [R("Phase 2 - Next (30-90 days): ", bold=True), R("build the guardrails and platform changes at scale, "
                                                                     "audit first, then enforce.")],
                 [R("Phase 3 - Later (90-180 days): ", bold=True), R("optimise, close the remaining gaps and hand over "
                                                                       "to operations.")]])
    doc.paragraph("Every phase ends with a re-assessment (`azgov-assess run --baseline <previous run>`) that measures "
                  "progress and re-baselines the remaining plan.")
    doc.heading("Milestones", 2)
    doc.table(["Milestone", "Week", "Date"], [[m["title"], m["week"], m.get("date") or "-"] for m in p.get("milestones") or []],
              widths=[4, 1, 1.5], align=["left", "center", "center"])

    doc.heading("Work packages", 1, page_break=True)
    for ph in p.get("phases") or []:
        doc.heading(ph["title"], 2)
        for w in [x for x in p["workPackages"] if x["phase"] == ph["key"]]:
            doc.heading(f"{w['id']} {w['title']}", 3)
            when = f"weeks {w['startWeek']}-{w['endWeek']}" + (f" ({w['startDate']} - {w['endDate']})"
                                                               if w.get("startDate") else "")
            roles = ", ".join(f"{intake_mod.ROLES.get(r, r)} {d:g}" for r, d in w["roles"].items())
            doc.kv([("Workstream", w["workstreamTitle"]), ("Schedule", when + (" - continues past the phase window"
                                                                                if w.get("overrunsPhase") else "")),
                    ("Depends on", ", ".join(w.get("dependsOn") or []) or "-"),
                    ("Effort", f"{w['days']:g} days ({roles})"), ("Cost", money(w["cost"], cur))])
            doc.paragraph([R("Objective: ", bold=True), R(w.get("objective") or "")], space_before=4)
            doc.table(["Ref", "Task", "Severity", "Status", "Days"],
                      [[t_["ref"], _clip(t_["title"], 220), Cell([sev(t_["severity"])]),
                        Cell([chip(t_["status"]) if t_["status"] in CHIP else R(t_["status"])]),
                        f"{t_['effortDays']:g}"] for t_ in w["tasks"][:60]],
                      widths=[1.6, 5.2, 1.1, 1.3, 0.7], align=["left", "left", "center", "center", "right"],
                      font_size=7.5)
            if len(w["tasks"]) > 60:
                doc.paragraph(f"60 of {len(w['tasks'])} tasks shown; analysis/remediation-plan.json lists all.",
                              italic=True, color="6B7280", size=8)
            if w.get("deliverables"):
                doc.paragraph([R("Deliverables", bold=True)], space_before=4)
                doc.bullets(w["deliverables"])
            if w.get("acceptance"):
                doc.paragraph([R("Acceptance criteria", bold=True)], space_before=4)
                doc.bullets(w["acceptance"])

    _gantt(doc, p)

    doc.heading("Roles and responsibilities", 1)
    doc.table(["Role", "Responsibilities", "Provided by"], [
        ["Executive sponsor", "Owns the outcome, approves scope and budget, unblocks decisions.", "Customer"],
        ["Design authority", "Approves target architecture and exceptions (boundary, regions, key custody, policy "
                             "effects).", "Customer + partner architect"],
        ["Project manager", "Plan, RAID log, weekly status, phase gates.", "Partner (customer counterpart)"],
        ["Cloud architect", "Landing-zone, governance, sovereignty and migration design.", "Partner"],
        ["Security engineer", "Identity, privileged access, Defender for Cloud, AI security controls.", "Partner"],
        ["Cloud / network / data and AI engineers", "Implementation as code, testing, documentation.", "Partner"],
        ["Workload and application owners", "Validate impact, approve changes and exemptions, migration waves.",
         "Customer"],
        ["Operations", "Take over run procedures, alerts and backups at handover.", "Customer"],
    ], widths=[2, 5, 2])

    doc.heading("Risks, assumptions and dependencies", 1)
    doc.table(["Risk", "Mitigation"], [[r["risk"], r["mitigation"]] for r in p.get("risks") or []], widths=[1, 1])
    doc.heading("Assumptions", 2)
    doc.bullets(p.get("assumptions") or [])
    doc.heading("Not included", 2)
    doc.bullets(p.get("exclusions") or [])

    doc.heading("Governance and reporting", 1)
    doc.bullets(["Weekly status report and RAID log review (project manager).",
                 "Design-authority meeting every two weeks; decisions recorded with their rationale.",
                 "Phase gate at the end of each phase: re-assessment, acceptance of the work packages, re-baselined plan.",
                 "Changes to scope, schedule or estimate go through change control agreed at kick-off."])

    _estimate_appendix(doc, p)
    doc.heading("Appendix B - Estimation method", 1)
    doc.bullets((p.get("method") or {}).get("text") or [])
    doc.heading("Appendix C - Traceability", 1)
    doc.paragraph("Which work package closes which finding, layer control or checklist item.")
    rows = []
    for w in p["workPackages"]:
        for t_ in w["tasks"]:
            if t_["kind"] != "pmo":
                rows.append([t_["ref"], _clip(t_["title"], 160), t_["kind"], w["id"]])
    doc.table(["Reference", "Gap", "Source", "Work package"], rows, widths=[1.6, 5.6, 1, 1.2], font_size=7.5)
    return doc


def _gantt(doc: Document, p: Dict[str, Any]) -> None:
    weeks = max(1, int(p.get("durationWeeks") or 1))
    doc.section(landscape=True)
    doc.heading("Schedule", 1)
    doc.paragraph("Weeks from the project start" + (f" ({p['startDate']})" if p.get("startDate") else "")
                  + ". Colours: red = Now, orange = Next, blue = Later. A work package starts when the ones it depends on "
                    "are finished.", size=9)
    step = 1 if weeks <= 30 else 2
    cols = list(range(1, weeks + 1, step))
    rows = []
    for w in p["workPackages"]:
        cells: List[Any] = [Cell([R(w["id"], bold=True)], size=7), Cell(_clip(w["title"], 60), size=7)]
        for wk in cols:
            on = w["startWeek"] <= wk + step - 1 and wk <= w["endWeek"]
            cells.append(Cell("", fill=PHASE_FILL.get(w["phase"]) if on else None))
        rows.append(cells)
    doc.table(["WP", "Work package"] + [str(c) for c in cols], rows, widths=[1.3, 5.2] + [0.32] * len(cols),
              font_size=6.5, zebra=False, align=["left", "left"] + ["center"] * len(cols))
    doc.section(landscape=False)


def _estimate_appendix(doc: Document, p: Dict[str, Any]) -> None:
    cur = p.get("currency") or ""
    t = p.get("totals") or {}
    roles = [r for r in intake_mod.ROLES if any(r in w["roles"] for w in p["workPackages"])]
    doc.section(landscape=True)
    doc.heading("Appendix A - Partner time and cost estimate", 1)
    doc.paragraph(f"Indicative partner effort in person-days of {p.get('hoursPerDay', 8)} hours and cost in {cur}, before "
                  "detailed scoping. Customer effort, Azure consumption and licences are not included.")
    doc.heading("A.1 Day rates", 2)
    doc.table(["Role", "Day rate"], [[intake_mod.ROLES.get(r, r), money(p["dayRates"].get(r), cur)]
                                     for r in intake_mod.ROLES if r in p.get("dayRates", {})],
              widths=[3, 1.2], align=["left", "right"])
    doc.heading("A.2 Effort and cost by work package", 2)
    rows = []
    for w in p["workPackages"]:
        rows.append([w["id"], _clip(w["title"], 70), PHASE_TEXT.get(w["phase"], w["phase"])]
                    + [f"{w['roles'].get(r, 0):g}" if w["roles"].get(r) else "" for r in roles]
                    + [f"{w['days']:g}", money(w["cost"], cur)])
    rows.append([Cell("Total", bold=True), "", ""]
                + [Cell(f"{sum(w['roles'].get(r, 0) for w in p['workPackages']):,.1f}", bold=True) for r in roles]
                + [Cell(f"{t.get('days', 0):,.1f}", bold=True), Cell(money(t.get("cost"), cur), bold=True)])
    doc.table(["WP", "Work package", "Phase"] + [intake_mod.ROLES.get(r, r) for r in roles] + ["Days", "Cost"], rows,
              widths=[1.2, 5, 0.9] + [1.1] * len(roles) + [0.9, 1.4],
              align=["left", "left", "center"] + ["right"] * (len(roles) + 2), font_size=7.5)
    doc.heading("A.3 Summary by phase and workstream", 2)
    doc.table(["Phase", "Work packages", "Days", "Cost"],
              [[ph["title"], ph["workPackages"], f"{ph['days']:,.1f}", money(ph["cost"], cur)]
               for ph in p.get("phases") or []], widths=[3, 1.2, 1, 1.4], align=["left", "center", "right", "right"])
    doc.table(["Workstream", "Work packages", "Days", "Cost"],
              [[ws["title"], len(ws["workPackages"]), f"{ws['days']:,.1f}", money(ws["cost"], cur)]
               for ws in p.get("workstreams") or []], widths=[3, 1.2, 1, 1.4], align=["left", "center", "right", "right"])
    doc.heading("A.4 Totals", 2)
    doc.table(["", "Days", "Cost"], [
        ["Partner effort (subtotal)", f"{t.get('days', 0):,.1f}", money(t.get("cost"), cur)],
        [f"Contingency {p.get('contingencyPct', 0):g}%", "", money(t.get("contingency"), cur)],
        [Cell("Total estimate", bold=True), Cell(f"{t.get('daysWithContingency', 0):,.1f}", bold=True),
         Cell(money(t.get("costWithContingency"), cur), bold=True)],
        ["Indicative range (-15% / +25%)", "", f"{money(t.get('rangeLow'), cur)} - {money(t.get('rangeHigh'), cur)}"],
    ], widths=[3, 1, 1.6], align=["left", "right", "right"])
    doc.heading("A.5 Not included", 2)
    doc.bullets(p.get("exclusions") or [])
    doc.section(landscape=False)


# ----------------------------------------------------------------------------------------------
# Questionnaire
# ----------------------------------------------------------------------------------------------
def build_questionnaire(data: Optional[Dict[str, Any]] = None, tenant_name: str = "") -> Document:
    answered = data is not None
    org = (data or {}).get("organization", {}).get("name") or tenant_name
    doc = Document(title="Azure Assessment Questionnaire", subject="Intake questionnaire", author=TOOL_NAME,
                   keywords=("Azure", "assessment", "questionnaire"), accent=ACCENT,
                   header_text="Azure Assessment Questionnaire" + (f" · {org}" if org else ""),
                   footer_text="Confidential")
    doc.heading("Azure Assessment Questionnaire", 1)
    if answered:
        doc.paragraph(f"Answers recorded for {org or 'this assessment'}"
                      + (f" on {data.get('answeredAt', '')[:10]}" if data.get("answeredAt") else "")
                      + ". They decided which checklists were evaluated, which layers were added and which documents "
                        "were produced.")
    else:
        doc.paragraph("Please answer the questions below before the assessment. The answers decide which regulations "
                      "the report addresses, which sovereignty, AI security and migration layers are added, which Azure "
                      "review checklists are evaluated, which documents are delivered in which formats, and the "
                      "parameters of the partner cost estimate. Tick all that apply; leave a question empty to use the "
                      "default shown.")
        doc.kv([("Organisation", ""), ("Contact name and e-mail", ""), ("Microsoft Entra tenant ID or domain", ""),
                ("Date", "")])
    section = None
    number = 0
    for q in intake_mod.QUESTIONS:
        if answered and not intake_mod.visible(q, data):
            continue
        if q["section"] != section:
            section = q["section"]
            doc.heading(section, 2)
        number += 1
        cond = f" ({intake_mod.WHEN_TEXT[q['when']]})" if q.get("when") and not answered else ""
        doc.paragraph([R(f"Q{number}. ", bold=True, color=ACCENT), R(q["prompt"], bold=True),
                       R(cond, italic=True, color="6B7280", size=8.5)], keep_with_next=True, space_before=6)
        value = intake_mod.get(data, q["id"]) if answered else None
        opts = intake_mod.options_for(q)
        if q["type"] in ("single", "multi"):
            if answered:
                chosen = value if isinstance(value, list) else ([value] if value else [])
            else:
                chosen = []
            doc.checkboxes(list(opts.items()), checked=chosen, columns=2 if len(opts) > 6 else 1)
            if not answered:
                doc.paragraph([R(f"Default: {intake_mod.default_text(q)}", italic=True, color="6B7280", size=8)])
        elif q["type"] == "rates":
            rates = value if isinstance(value, dict) else {}
            doc.table(["Role", f"Day rate ({(data or {}).get('plan', {}).get('currency') or 'currency'})"],
                      [[label, f"{rates[k]:,}" if k in rates else ""] for k, label in intake_mod.ROLES.items()],
                      widths=[3, 1.5], align=["left", "right"])
            if not answered:
                doc.paragraph([R("Defaults: " + ", ".join(f"{intake_mod.ROLES[k]} {v:,}"
                                                          for k, v in intake_mod.DEFAULT_DAY_RATES.items()),
                                 italic=True, color="6B7280", size=8)])
        else:
            text = intake_mod.answer_text(q, data) if answered else ""
            if text and text != "-":
                doc.paragraph(text, indent_cm=0.6)
            elif answered:
                doc.paragraph("-", indent_cm=0.6, color="6B7280")
            else:
                doc.answer_lines(2 if q["type"] == "text" else 1)
    if not answered:
        doc.heading("Next steps", 2)
        doc.bullets(["Return the completed questionnaire to the assessment team.",
                     "Grant the assessing identity Reader on the tenant root management group (or the scope to assess).",
                     "The assessment runs read-only; it does not change Azure resources."])
    return doc
