"""Command line interface: `azgov-assess <command>` (see `azgov-assess --help`)."""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import time
import webbrowser
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import TOOL_NAME, __version__, util
from .arg import ArgError, ResourceGraphClient, Scope
from .auth import AuthError, TokenProvider, list_tenants, pwsh_env

STAGES = ["azgovviz", "inventory", "checklists", "analysis", "report"]


# ----------------------------------------------------------------------------------------------
# Run manifest
# ----------------------------------------------------------------------------------------------
class Run:
    def __init__(self, run_dir: Path):
        self.dir = run_dir
        self.path = run_dir / "run.json"
        self.data: Dict[str, Any] = util.read_json(self.path, {}) or {}

    @classmethod
    def create(cls, root: Path, tenant: Dict[str, Any], options: Dict[str, Any], label: Optional[str] = None) -> "Run":
        label = util.slug(label or (tenant.get("defaultDomain") or "").split(".")[0] or (tenant.get("tenantId") or "")[:8],
                          24)
        run_dir = root / f"{label}_{time.strftime('%Y%m%d-%H%M%S')}"
        run_dir.mkdir(parents=True, exist_ok=False)
        run = cls(run_dir)
        run.data = {"schema": "azgov-assess/run@1", "tool": {"name": TOOL_NAME, "version": __version__},
                    "tenant": tenant, "options": options, "startedAt": util.iso(), "stages": {},
                    "host": {"python": platform.python_version(), "platform": platform.platform()}}
        run.save()
        return run

    def save(self) -> None:
        util.write_json(self.path, self.data)

    @property
    def tenant_id(self) -> Optional[str]:
        return (self.data.get("tenant") or {}).get("tenantId")

    def stage(self, name: str) -> Dict[str, Any]:
        return self.data.setdefault("stages", {}).setdefault(name, {})

    def set_stage(self, name: str, status: str, **extra: Any) -> None:
        if status == "running":  # a new attempt: drop the previous attempt's results (score, counts, errors)
            self.data.setdefault("stages", {})[name] = {}
        st = self.stage(name)
        st.update({"status": status, "updatedAt": util.iso(), **extra})
        self.save()


def _resolve_run_dir(value: Optional[str]) -> Path:
    if value:
        p = Path(value).expanduser().resolve()
        if (p / "run.json").exists():
            return p
        raise SystemExit(f"error: {p} is not an assessment run folder (run.json missing)")
    root = Path(os.environ.get("AZGOV_OUTPUT_DIR", "azgov-assessments")).expanduser().resolve()
    runs = sorted((d for d in root.glob("*/run.json")), key=lambda p: p.stat().st_mtime)
    if not runs:
        raise SystemExit(f"error: no run folder given and none found under {root} (use --run-dir)")
    return runs[-1].parent


# ----------------------------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------------------------
def _tenant_metadata(client: ResourceGraphClient, tenant_id: str) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"tenantId": tenant_id}
    try:
        for t in client.arm_get("/tenants", "2022-12-01").get("value", []):
            if t.get("tenantId") == tenant_id:
                meta.update({"displayName": t.get("displayName"), "defaultDomain": t.get("defaultDomain"),
                             "countryCode": t.get("countryCode"), "tenantType": t.get("tenantType")})
    except ArgError as exc:
        util.debug(f"tenant metadata unavailable: {exc}")
    return meta


def _build_scope(args: argparse.Namespace, tenant_id: str, tokens: TokenProvider) -> ResourceGraphClient:
    if getattr(args, "subscriptions", None):
        scope = Scope(subscriptions=args.subscriptions)
        return ResourceGraphClient(tokens, scope)
    explicit_mg = getattr(args, "management_group", None)
    mg = explicit_mg or tenant_id
    client = ResourceGraphClient(tokens, Scope(management_groups=[mg]))
    try:
        client.query("resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | project subscriptionId",
                     max_rows=1)
        return client
    except ArgError as exc:
        if explicit_mg:
            # A typo or missing permission must not silently widen the scope beyond what was asked for.
            if exc.status in (400, 404):
                why = f"management group '{mg}' was not found ({exc.code}) - check the ID"
            elif exc.status in (401, 403):
                why = f"no read access to management group '{mg}' ({exc.code}) - the identity needs Reader on it"
            else:
                why = f"Resource Graph query at management group '{mg}' failed: {exc}"
            raise ArgError(why + "; the scope is not widened beyond the requested management group.",
                           exc.status, exc.code)
        if exc.status in (400, 401, 403, 404):
            util.warn(f"Resource Graph at management group '{mg}' not permitted ({exc.code}); "
                      "falling back to all subscriptions visible to this identity in the tenant")
            return ResourceGraphClient(tokens, Scope())
        raise


def _split_csv(value: Optional[str]) -> List[str]:
    return list(dict.fromkeys(v.strip() for v in (value or "").split(",") if v.strip()))


# ----------------------------------------------------------------------------------------------
# Intake (questionnaire answers) of a run
# ----------------------------------------------------------------------------------------------
def _read_intake_file(path: str) -> Dict[str, Any]:
    from . import intake
    raw, problems = intake.load(Path(path).expanduser())
    if raw is None:
        raise SystemExit("error: " + "; ".join(problems))
    problems = intake.validate(raw)
    if problems:
        raise SystemExit("error: intake answers are not valid:\n  " + "\n  ".join(problems))
    return raw


def _resolve_intake(args: argparse.Namespace, base: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Normalised intake: --intake file (or the run's saved intake), then explicit command-line options win."""
    from . import intake
    raw: Dict[str, Any] = dict(base or {})
    if getattr(args, "intake", None):
        raw = _read_intake_file(args.intake)
    if getattr(args, "checklists", None) is not None:
        raw["checklists"] = args.checklists
    if getattr(args, "layers", None) is not None:
        raw["layers"] = args.layers
    if getattr(args, "formats", None):
        raw.setdefault("output", {})["formats"] = args.formats
    it = intake.normalize(raw)
    if getattr(args, "pdf", True) is False:
        it["output"]["formats"] = [f for f in it["output"]["formats"] if f != "pdf"] or ["html"]
    return it


def _run_intake(run: "Run") -> Dict[str, Any]:
    from . import intake
    return intake.for_run(run.dir, run.data)


def _layer_list_arg(value: str) -> List[str]:
    from .intake import LAYERS
    keys = [] if value.strip().lower() in ("", "none") else _split_csv(value.lower())
    unknown = [k for k in keys if k not in LAYERS]
    if unknown:
        raise argparse.ArgumentTypeError(f"unknown layer(s) {', '.join(unknown)} (choose from {', '.join(LAYERS)})")
    return keys


def _format_list_arg(value: str) -> List[str]:
    from .intake import FORMATS
    keys = _split_csv(value.lower())
    unknown = [k for k in keys if k not in FORMATS]
    if unknown or not keys:
        raise argparse.ArgumentTypeError(f"formats: choose from {', '.join(FORMATS)}")
    return keys


def _json_obj_arg(value: str) -> Dict[str, Any]:
    try:
        data = json.loads(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not valid JSON: {exc}")
    if not isinstance(data, dict):
        raise argparse.ArgumentTypeError("expected a JSON object, e.g. '{\"LargeTenant\": true}'")
    return data


def _resolve_tenant(value: str) -> str:
    """Tenant GUID for a GUID or a tenant domain (AzGovViz, scopes and analyzers need the GUID)."""
    value = value.strip()
    if util.is_guid(value):
        return value.lower()
    if not util.is_tenant(value):
        raise SystemExit(f"error: not a tenant ID (GUID) or tenant domain: {value!r}")
    guid = util.tenant_id_for_domain(value)
    if not guid:
        raise SystemExit(f"error: could not resolve the tenant domain {value!r} to a tenant ID - pass the tenant GUID")
    util.log(f"Tenant {value} = {guid}")
    return guid


def _tenant_arg(value: str) -> str:
    value = value.strip()
    if not util.is_tenant(value):
        raise argparse.ArgumentTypeError(f"not a tenant ID (GUID) or tenant domain: {value!r}")
    return value


def _guid_arg(value: str) -> str:
    value = value.strip()
    if not util.is_guid(value):
        raise argparse.ArgumentTypeError(f"not a subscription ID (GUID): {value!r}")
    return value


def _guid_list_arg(value: str) -> List[str]:
    return [_guid_arg(v) for v in _split_csv(value)]


def _mg_arg(value: str) -> str:
    value = value.strip()
    if not util.is_mg_id(value):
        raise argparse.ArgumentTypeError(f"not a management group ID: {value!r}")
    return value


def _pick_tenant(args: argparse.Namespace) -> str:
    if args.tenant:
        return _resolve_tenant(args.tenant)
    if os.environ.get("AZGOV_TENANT_ID"):
        return _resolve_tenant(os.environ["AZGOV_TENANT_ID"])
    tenants = list_tenants()
    if len(tenants) == 1:
        return next(iter(tenants))
    if not tenants:
        raise SystemExit("error: no tenant visible - sign in first (`azgov-assess login --tenant <id>`) or pass --tenant")
    lines = "\n".join(f"  {t['tenantId']}  {t.get('displayName') or ''} ({len(t['subscriptions'])} subscriptions)"
                      for t in tenants.values())
    raise SystemExit("error: --tenant is required when several tenants are visible:\n" + lines)


# ----------------------------------------------------------------------------------------------
# Stages
# ----------------------------------------------------------------------------------------------
def stage_azgovviz(run: Run, args: argparse.Namespace) -> bool:
    from . import azgovviz
    out = run.dir / "azgovviz"
    run.set_stage("azgovviz", "running", startedAt=util.iso())
    extra = getattr(args, "azgovviz_args", None)
    try:
        result = azgovviz.run(
            run.tenant_id, out, management_group=args.management_group, subscriptions=args.subscriptions,
            login=args.login, device_code=args.device_code, quick=args.quick, consumption=args.consumption,
            consumption_days=args.consumption_days, no_pim=args.no_pim, alz_checker=args.alz_policy_checker,
            scrub_pii=args.scrub_pii, azgovviz_ref=args.azgovviz_ref, azgovviz_path=args.azgovviz_path,
            extra_args=extra, throttle=args.throttle)
        run.set_stage("azgovviz", "ok", **result)
        return True
    except azgovviz.AzGovVizError as exc:
        run.set_stage("azgovviz", "failed", error=str(exc), exitCode=exc.exit_code)
        util.err(f"AzGovViz failed: {exc}")
        if exc.exit_code == azgovviz.EXIT_AUTH:
            raise SystemExit(10)
        return False


def _custom_checklists(run: Run, source: Any, args: argparse.Namespace) -> List[str]:
    """Register the --custom-checklist files and keep a copy in the run folder (checklists/custom/<key>.json)."""
    keys = []
    for path in getattr(args, "custom_checklist", None) or []:
        try:
            key = source.add_custom(path)
        except (OSError, ValueError) as exc:
            util.err(f"custom checklist {path} skipped: {exc}")
            continue
        target = run.dir / "checklists" / "custom" / f"{key}.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(source.custom[key].read_bytes())
        util.ok(f"Custom checklist {path} added as '{key}' (reported, not scored)")
        keys.append(key)
    return keys


def stage_inventory_and_checklists(run: Run, args: argparse.Namespace, tokens: TokenProvider) -> bool:
    from . import checklists as cl
    from . import inventory, layers
    intake = _run_intake(run)
    try:
        client = _build_scope(args, run.tenant_id, tokens)
    except (AuthError, ArgError) as exc:
        for st in ("inventory", "checklists"):
            run.set_stage(st, "failed", error=str(exc))
        util.err(str(exc))
        return False
    tenant = run.data.get("tenant") or {}
    if not tenant.get("displayName"):
        run.data["tenant"] = {**tenant, **{k: v for k, v in _tenant_metadata(client, run.tenant_id).items() if v}}
        run.save()
    run.data["scope"] = {"description": client.scope.describe(run.tenant_id or ""),
                         "managementGroups": client.scope.management_groups,
                         "subscriptions": client.scope.subscriptions, "tokenProvider": tokens.provider_name}
    run.save()

    if not getattr(args, "skip_inventory", False):
        run.set_stage("inventory", "running", startedAt=util.iso())
        util.log(f"Inventory: Resource Graph over {client.scope.describe(run.tenant_id or '')}"
                 + (f" (+ evidence for {', '.join(intake['layers'])})" if intake["layers"] else ""))
        inv = inventory.collect(client, run.tenant_id, args.subscriptions or [],
                                extra_queries=layers.probes(intake["layers"]),
                                extra_arm=layers.arm_probes(intake["layers"]))
        util.write_json(run.dir / "inventory.json", inv)
        failed = len(inv.get("errors") or {})
        run.set_stage("inventory", "ok" if not failed else "partial", durationSec=inv.get("durationSec"),
                      probeErrors=failed, subscriptions=len(inv.get("subscriptions") or []))
        util.ok(f"Inventory collected in {inv.get('durationSec')}s "
                f"({len(inv.get('subscriptions') or [])} subscriptions, {failed} probe(s) unavailable)")
    inv = util.read_json(run.dir / "inventory.json", None)

    keys = list(args.checklists if args.checklists is not None else intake["checklists"])
    if not keys and not getattr(args, "custom_checklist", None):
        run.set_stage("checklists", "skipped")
        return True
    source = cl.ChecklistSource(ref=args.checklists_ref, local_path=args.checklists_path)
    keys += _custom_checklists(run, source, args)
    run.set_stage("checklists", "running", startedAt=util.iso(), checklists=keys)
    source.resolve_commit()
    evaluator = cl.ChecklistEvaluator(client, source, inventory.load_type_counts(inv), workers=args.workers,
                                      raw_dir=run.dir / "checklists" / "raw")
    results = evaluator.evaluate(keys)
    if not results["checklists"]:
        run.set_stage("checklists", "failed", error="none of the requested checklists could be loaded",
                      checklists=keys)
        util.err("review-checklists: none of the requested checklists could be loaded (offline? use --checklists-path)")
        return True  # inventory is still usable
    for c in results["checklists"]:
        util.write_json(run.dir / "checklists" / f"graph_results_{c['key']}.json",
                        cl.official_graph_results(results, c["key"]))
    util.write_json(run.dir / "checklists" / "results.json", cl.strip_private(results))
    summary = {c["key"]: c["summary"]["statusCounts"] for c in results["checklists"]}
    run.set_stage("checklists", "ok", durationSec=results["queries"]["durationSec"],
                  uniqueQueries=results["queries"]["unique"], summary=summary, commit=source.commit)
    for c in results["checklists"]:
        s = c["summary"]
        sc = s["statusCounts"]
        util.ok(f"{c['title']}: {sc['compliant']} compliant, {sc['partial']} partial, {sc['non_compliant']} "
                f"non-compliant, {sc['not_applicable'] + sc['no_data']} n/a, {sc['manual']} manual"
                + (f" - score {s['score']}%" if s.get("score") is not None else ""))
    return True


def stage_analysis(run: Run, baseline: Optional[str] = None) -> Dict[str, Any]:
    try:
        return _stage_analysis(run, baseline)
    except BaseException as exc:  # never leave run.json saying "running" (and showing the previous score)
        run.set_stage("analysis", "failed", error=f"{type(exc).__name__}: {exc}"[:500])
        raise


def _stage_analysis(run: Run, baseline: Optional[str] = None) -> Dict[str, Any]:
    from . import analysis
    run.set_stage("analysis", "running", startedAt=util.iso())
    result = analysis.analyze_run(run.dir, run.data)
    baseline = baseline or run.data.get("baseline")
    if baseline and Path(baseline).expanduser().resolve() == run.dir.resolve():
        util.warn("--baseline points at this run itself - ignored")
        run.data.pop("baseline", None)
        baseline = None
    if baseline:
        base_findings = util.read_json(Path(baseline).expanduser() / "analysis" / "findings.json", None)
        base_tenant = ((base_findings or {}).get("tenant") or {}).get("tenantId")
        if base_findings is None:
            util.warn(f"baseline {baseline} has no analysis/findings.json - run `azgov-assess analyze` on it first")
        elif base_tenant and run.tenant_id and base_tenant.lower() != run.tenant_id.lower():
            util.warn(f"baseline {baseline} is an assessment of another tenant ({base_tenant}) - trend not computed")
            run.data.pop("baseline", None)
            baseline = None
        else:
            result["trend"] = analysis.compare(result, base_findings, str(baseline))
            run.data["baseline"] = str(Path(baseline).expanduser().resolve())
            run.save()
            t = result["trend"]
            delta = t["overall"]["delta"]
            util.ok(f"Trend vs baseline: overall {'n/a' if delta is None else format(delta, '+')} points; "
                    f"{t['improved']} findings improved, {t['regressed']} regressed")
            if not t.get("comparable", True):
                util.warn("evidence differs from the baseline (" + "; ".join(t.get("sourceDiff") or []) +
                          ") - the report marks the trend as indicative")
    assessed_checklists = result.pop("_checklists", None)
    if assessed_checklists:
        util.write_json(run.dir / "analysis" / "checklists.assessed.json", assessed_checklists, indent=None)
    util.write_json(run.dir / "analysis" / "findings.json", result)
    intake = _run_intake(run)
    layer_results = analysis.analyze_layers(run.dir, run.data, result, assessed_checklists, intake)
    util.write_json(run.dir / "analysis" / "layers.json",
                    {"schema": "azgov-assess/layers@1", "generatedAt": util.iso(), "layers": layer_results})
    plan = None
    if intake["plan"]["enabled"]:
        from . import insights, projectplan
        ai = insights.sanitize(insights.load(run.dir / "analysis" / "ai-insights.json")[0])
        plan = projectplan.build(result, assessed_checklists, layer_results, intake, ai)
        util.write_json(run.dir / "analysis" / "remediation-plan.json", plan)
        t = plan["totals"]
        util.ok(f"Remediation plan: {len(plan['workPackages'])} work packages, {t['days']:,} partner days, "
                f"{plan['currency']} {t['costWithContingency']:,} incl. contingency, {plan['durationWeeks']} weeks")
    else:
        (run.dir / "analysis" / "remediation-plan.json").unlink(missing_ok=True)
    from .offline import coverage
    cov = coverage(run.data, util.read_json(run.dir / "inventory.json", None), run.dir / "azgovviz",
                   assessed_checklists, layer_results)
    util.write_text(run.dir / "analysis" / "brief.md",
                    analysis.brief_markdown(result, layers=layer_results, plan=plan, intake=intake, coverage=cov))
    ov = result["scores"]["overall"]
    counts = result["summary"]["failedBySeverity"]
    run.set_stage("analysis", "ok", overallScore=ov["score"], rating=ov["rating"]["name"],
                  findings=len(result["findings"]), failedBySeverity=counts,
                  layers={k: v.get("score") for k, v in layer_results.items()},
                  plan={"workPackages": len(plan["workPackages"]), **plan["totals"]} if plan else None)
    util.ok(f"Analysis: overall {ov['score']} ({ov['rating']['name']}); failing findings "
            f"high={counts.get('high', 0)} medium={counts.get('medium', 0)} low={counts.get('low', 0)}")
    return result


def stage_report(run: Run, open_browser: bool = False, output: Optional[str] = None,
                 formats: Optional[List[str]] = None) -> Dict[str, Path]:
    """Write the deliverables in the intake's formats: Word documents (report, remediation plan, questionnaire),
    the PDF report (printed from the HTML report) and the interactive HTML report."""
    try:
        return _stage_report(run, open_browser, output, formats)
    except BaseException as exc:
        run.set_stage("report", "failed", error=f"{type(exc).__name__}: {exc}"[:500])
        raise


def _report_targets(output: Optional[str]) -> Tuple[Optional[Path], Optional[Path]]:
    """(html, pdf) paths for --output: a .pdf value names the PDF (HTML beside it); other names get .html."""
    if not output:
        return None, None
    out = Path(output).expanduser().resolve()
    suffix = out.suffix.lower()
    if suffix == ".pdf":
        return out.with_suffix(".html"), out
    if suffix == ".docx":
        return out.with_suffix(".html"), None
    if suffix not in (".html", ".htm"):
        out = out.with_name(out.name + ".html")
    return out, None


def _stage_report(run: Run, open_browser: bool, output: Optional[str],
                  formats: Optional[List[str]]) -> Dict[str, Path]:
    from . import report
    run.set_stage("report", "running", startedAt=util.iso())
    intake = _run_intake(run)
    formats = formats or intake["output"]["formats"]
    documents = intake["output"]["documents"]
    html_out, pdf_out = _report_targets(output)
    produced: Dict[str, Path] = {}
    path: Optional[Path] = None
    if "html" in formats or "pdf" in formats:  # the PDF is printed from the HTML report
        path = report.render_run(run.dir, output=html_out)
        produced["html"] = path
        if "pdf" in formats:
            pdf_path = report.build_pdf(run.dir, path, pdf_out)
            if pdf_path:
                produced["pdf"] = pdf_path
            elif not report.find_browser():
                util.warn("PDF not produced: it needs Microsoft Edge, Google Chrome or Chromium. The HTML report prints "
                          "to PDF from any browser (Print > Save as PDF).")
            else:
                util.warn("PDF export failed (the browser produced no file) - the HTML report is complete.")
        elif (pdf_out or path.with_suffix(".pdf")).exists():
            util.warn(f"{(pdf_out or path.with_suffix('.pdf')).name} is from an earlier render and was not updated")
    if "docx" in formats:
        from . import wordreport
        target_dir = (html_out or path).parent if (html_out or path) else None
        produced.update(wordreport.write_documents(run.dir, documents, target_dir,
                                                   stem=(html_out or path).stem if (html_out or path) else None))
    if "html" not in formats and "html" in produced and "pdf" in produced:
        produced.pop("html").unlink(missing_ok=True)  # only the intermediate for the PDF was wanted
    for kind, p in produced.items():
        util.ok(f"{wordreport_label(kind)}: {p}")

    def rel(p: Path) -> str:
        return str(p.relative_to(run.dir)) if p.is_relative_to(run.dir) else str(p)

    insights = (run.dir / "analysis" / "ai-insights.json").exists()
    main = produced.get("docx") or produced.get("pdf") or produced.get("html")
    run.set_stage("report", "ok", path=rel(main) if main else None, files={k: rel(p) for k, p in produced.items()},
                  pdf=rel(produced["pdf"]) if "pdf" in produced else None, aiInsights=insights,
                  bytes=main.stat().st_size if main else 0)
    run.data["finishedAt"] = util.iso()
    run.save()
    if open_browser and main:
        webbrowser.open((produced.get("pdf") or produced.get("docx") or main).as_uri())
    return produced


def wordreport_label(kind: str) -> str:
    return {"html": "HTML report", "pdf": "PDF report", "docx": "Word report", "plan": "Word remediation plan",
            "questionnaire": "Word questionnaire"}.get(kind, kind)


# ----------------------------------------------------------------------------------------------
# Commands
# ----------------------------------------------------------------------------------------------
def cmd_run(args: argparse.Namespace) -> int:
    tenant_id = _pick_tenant(args)
    intake = _resolve_intake(args)
    tokens = TokenProvider(tenant_id, args.auth)
    root = Path(args.output_dir or os.environ.get("AZGOV_OUTPUT_DIR", "azgov-assessments")).expanduser().resolve()
    tenant: Dict[str, Any] = {"tenantId": tenant_id}
    for t in [list_tenants().get(tenant_id)] if args.tenant_lookup else []:
        if t:
            tenant.update({"displayName": t.get("displayName"), "defaultDomain": t.get("defaultDomain")})
    options = {k: v for k, v in vars(args).items() if k not in ("func",) and not callable(v)}
    run = Run.create(root, tenant, options)
    util.write_json(run.dir / "intake.json", intake)
    util.log(f"Assessment run folder: {run.dir}")
    util.log(f"Scope from the questionnaire: checklists {', '.join(intake['checklists']) or 'none'}; layers "
             f"{', '.join(intake['layers']) or 'none'}; documents {', '.join(intake['output']['documents'])} as "
             f"{', '.join(intake['output']['formats'])}")
    started = time.time()

    azgv_ok = False
    if not args.skip_azgovviz:
        azgv_ok = stage_azgovviz(run, args)
    else:
        run.set_stage("azgovviz", "skipped")
    args.checklists = None  # resolved into the run's intake
    arg_ok = stage_inventory_and_checklists(run, args, tokens)
    if not azgv_ok and not arg_ok:
        util.err("Neither AzGovViz nor Resource Graph data could be collected - nothing to analyse.")
        util.err(tokens.login_hint())
        return 2
    result = stage_analysis(run, args.baseline)
    produced = stage_report(run, open_browser=args.open)
    _print_summary(run, result, produced, time.time() - started)
    return 0


def _print_summary(run: Run, result: Dict[str, Any], produced: Dict[str, Path], seconds: float) -> None:
    ov = result["scores"]["overall"]
    layers = (util.read_json(run.dir / "analysis" / "layers.json", {}) or {}).get("layers") or {}
    plan = util.read_json(run.dir / "analysis" / "remediation-plan.json", None)
    print(json.dumps({
        "runDir": str(run.dir),
        "files": {k: str(p) for k, p in produced.items()},
        "report": str(produced["html"]) if "html" in produced else None,
        "pdf": str(produced["pdf"]) if "pdf" in produced else None,
        "docx": str(produced["docx"]) if "docx" in produced else None,
        "findings": str(run.dir / "analysis" / "findings.json"),
        "brief": str(run.dir / "analysis" / "brief.md"),
        "overallScore": ov["score"],
        "maturity": ov["rating"]["name"],
        "failedBySeverity": result["summary"]["failedBySeverity"],
        "layers": {k: {"score": v.get("score"), "gaps": (v.get("counts") or {}).get("gap")} for k, v in layers.items()},
        "plan": {"workPackages": len(plan["workPackages"]), "days": plan["totals"]["days"],
                 "cost": plan["totals"]["costWithContingency"], "currency": plan["currency"],
                 "weeks": plan["durationWeeks"]} if plan else None,
        "durationSec": round(seconds, 1),
        "nextStep": "Write analysis/ai-insights.json (see `azgov-assess insights-template`) then `azgov-assess report`.",
    }, indent=2))


def cmd_import(args: argparse.Namespace) -> int:
    """Assessment without access to the tenant: from an existing AzGovViz export (folder, .zip or HTML report), or from
    a run folder someone else collected with `azgov-assess run`."""
    from . import offline
    started = time.time()
    root = Path(args.output_dir or os.environ.get("AZGOV_OUTPUT_DIR", "azgov-assessments")).expanduser().resolve()
    source = Path(args.path).expanduser()
    collected = offline.find_run(source)
    if collected is not None:
        return _import_run(args, collected, root, started)
    intake = _resolve_intake(args)
    given = (args.tenant or "").strip()
    try:
        with offline.open_export(source) as export:
            label = args.tenant_name or intake["organization"].get("name") or \
                (given if given and not util.is_guid(given) else "") or export.mg[:8] or "azgovviz"
            tenant: Dict[str, Any] = {"tenantId": given.lower() if util.is_guid(given) else ""}
            if given and not util.is_guid(given):
                tenant["defaultDomain"] = given
            if args.tenant_name:
                tenant["displayName"] = args.tenant_name
            options = {k: v for k, v in vars(args).items() if k not in ("func",) and not callable(v)}
            run = Run.create(root, tenant, options, label=f"{label}-azgovviz")
            util.log(f"Assessment run folder: {run.dir}")
            util.log(f"AzGovViz {export.version} export of management group {export.mg} "
                     f"({export.date[:4]}-{export.date[4:6]}-{export.date[6:]}), {export.kind}"
                     + (f"; {export.other_runs} older AzGovViz run(s) in the same place ignored" if export.other_runs
                        else ""))
            info = offline.copy_export(export, run.dir / "azgovviz")
    except offline.ExportError as exc:
        util.err(str(exc))
        return 2
    from .azgovviz import AzGovVizData
    azgv = AzGovVizData(run.dir / "azgovviz")
    if not azgv.available:
        util.err("The export holds no AzGovViz hierarchy data (the base AzGovViz_<version>_<date>_<time>_<group>.csv, or "
                 "the management-group tables of the HTML report) - nothing to analyse.")
        run.set_stage("azgovviz", "failed", error="no hierarchy data in the export", **info)
        return 2
    found = offline.detect_tenant(azgv)
    if found and tenant.get("tenantId") and found != tenant["tenantId"]:
        util.warn(f"--tenant {tenant['tenantId']} differs from the tenant in the export ({found}); using the export's")
    tenant["tenantId"] = found or tenant.get("tenantId") or ""
    if not tenant["tenantId"]:
        util.warn("The export does not show the tenant ID (AzGovViz did not start at the Tenant Root Group); pass "
                  "--tenant <id> to show it in the documents")
    run.data["tenant"] = tenant
    run.data["mode"] = "offline"
    run.data["source"] = info
    when = (info.get("collectedAt") or "")[:10]
    run.data["scope"] = {"description": f"Management group {export.mg} - AzGovViz export of {when or 'unknown date'}, "
                                        "no tenant access",
                         "managementGroups": [export.mg], "subscriptions": [], "tokenProvider": None}
    run.save()
    util.write_json(run.dir / "intake.json", intake)
    run.set_stage("azgovviz", "imported", **info)
    if info.get("rebuiltFromHtml"):
        util.ok(f"Rebuilt {len(info['rebuiltFromHtml'])} AzGovViz tables from the HTML report")
    return _offline_evidence_and_report(args, run, azgv, intake, started)


def _offline_evidence_and_report(args: argparse.Namespace, run: Run, azgv: Any, intake: Dict[str, Any],
                                 started: float) -> int:
    from . import checklists as cl
    from . import inventory, layers, offline
    inv = offline.derive_inventory(azgv, run.tenant_id, list(layers.probes(intake["layers"])))
    util.write_json(run.dir / "inventory.json", inv)
    run.set_stage("inventory", "derived", source="AzGovViz export", probes=len(inv["derived"]),
                  probeErrors=len(inv["errors"]), subscriptions=len(inv.get("subscriptions") or []))
    util.ok(f"Inventory derived from the export: {len(inv['derived'])} probes answered, {len(inv['errors'])} need "
            "tenant access")
    keys = list(intake["checklists"])
    source = cl.ChecklistSource(ref=args.checklists_ref, local_path=args.checklists_path)
    keys += _custom_checklists(run, source, args)
    if keys:
        run.set_stage("checklists", "running", startedAt=util.iso(), checklists=keys)
        source.resolve_commit()
        evaluator = cl.OfflineEvaluator(source, inventory.load_type_counts(inv), run.data["scope"]["description"])
        results = evaluator.evaluate(keys)
        if results["checklists"]:
            util.write_json(run.dir / "checklists" / "results.json", cl.strip_private(results))
            summary = {c["key"]: c["summary"]["statusCounts"] for c in results["checklists"]}
            run.set_stage("checklists", "offline", summary=summary, commit=source.commit)
            for c in results["checklists"]:
                sc = c["summary"]["statusCounts"]
                util.ok(f"{c['title']}: {sc['needs_access']} need tenant access, {sc['not_applicable']} not applicable "
                        f"(resource type absent), {sc['manual']} manual")
        else:
            run.set_stage("checklists", "failed", error="none of the requested checklists could be loaded",
                          checklists=keys)
            util.err("review-checklists: none of the requested checklists could be loaded (offline? use "
                     "--checklists-path)")
    else:
        run.set_stage("checklists", "skipped")
    result = stage_analysis(run, args.baseline)
    produced = stage_report(run, open_browser=args.open)
    _print_summary(run, result, produced, time.time() - started)
    return 0


def _import_run(args: argparse.Namespace, collected: Path, root: Path, started: float) -> int:
    """A run folder (or a zip of one) collected elsewhere, e.g. by the customer with `azgov-assess run`: copy it, apply
    this side's questionnaire answers (--intake / --layers / --formats) and write the analysis and documents."""
    from . import offline
    stamp = time.strftime("%Y%m%d-%H%M%S")
    try:
        tmp_dir = offline.copy_run(collected, root / f"imported_{stamp}")
    except offline.ExportError as exc:
        util.err(str(exc))
        return 2
    tenant = (util.read_json(tmp_dir / "run.json", {}) or {}).get("tenant") or {}
    label = args.tenant_name or (tenant.get("defaultDomain") or "").split(".")[0] or (tenant.get("tenantId") or "")[:8]
    run_dir = root / f"{util.slug(label or 'run', 24)}-imported_{stamp}"
    tmp_dir.rename(run_dir)
    run = Run(run_dir)
    util.log(f"Imported the run folder {collected.name} as {run.dir}")
    base = util.read_json(run.dir / "intake.json", None)
    if args.intake or args.layers is not None or args.formats or args.checklists is not None or base is None:
        before = _run_intake(run)["layers"] if base is not None else None
        intake = _resolve_intake(args, base)
        util.write_json(run.dir / "intake.json", intake)
        missing = [k for k in intake["layers"] if before is not None and k not in before]
        if missing:
            util.warn(f"layers {', '.join(missing)} were not part of the collected run: their evidence was not "
                      "collected, so they show as not assessed")
    run.data["imported"] = {"from": collected.name, "at": util.iso()}
    run.save()
    result = stage_analysis(run, args.baseline)
    produced = stage_report(run, open_browser=args.open)
    _print_summary(run, result, produced, time.time() - started)
    return 0


def cmd_azgovviz(args: argparse.Namespace) -> int:
    run = _open_or_create(args)
    return 0 if stage_azgovviz(run, args) else 1


def cmd_checklists(args: argparse.Namespace) -> int:
    run = _open_or_create(args)
    tokens = TokenProvider(run.tenant_id, args.auth)
    return 0 if stage_inventory_and_checklists(run, args, tokens) else 1


def cmd_analyze(args: argparse.Namespace) -> int:
    run = Run(_resolve_run_dir(args.run_dir))
    stage_analysis(run, args.baseline)
    return 0


def _analysis_stale(run: Run) -> bool:
    """findings.json is missing or older than the evidence (e.g. after `checklists --run-dir`)."""
    findings = run.dir / "analysis" / "findings.json"
    if not findings.exists():
        return True
    built = findings.stat().st_mtime
    inputs = [run.dir / "inventory.json", run.dir / "checklists" / "results.json", *(run.dir / "azgovviz").glob("*.csv")]
    return any(p.exists() and p.stat().st_mtime > built for p in inputs)


def cmd_report(args: argparse.Namespace) -> int:
    run = Run(_resolve_run_dir(args.run_dir))
    reanalyze = args.reanalyze or args.baseline or _analysis_stale(run)
    if args.intake:
        previous = _run_intake(run)
        new = _resolve_intake(args)
        util.write_json(run.dir / "intake.json", new)
        missing = [k for k in new["layers"] if k not in previous["layers"]]
        if missing:
            util.warn(f"layers {', '.join(missing)} were not part of this run: their evidence was not collected, so "
                      "they show as 'not assessed' - run a new assessment to include them")
        reanalyze = True
    elif not (run.dir / "analysis" / "layers.json").exists():
        reanalyze = True  # analysed by an older version: build the layers and the plan
    if reanalyze:
        stage_analysis(run, args.baseline)
    if (run.dir / "analysis" / "ai-insights.json").exists():
        from . import insights
        data, problems = insights.load(run.dir / "analysis" / "ai-insights.json")
        if data is not None:
            problems = insights.validate(data, util.read_json(run.dir / "analysis" / "findings.json", {}),
                                         _layer_keys(run), _control_ids(run))
        for p in problems:
            util.warn(f"ai-insights.json: {p}")
        if not reanalyze and (run.dir / "analysis" / "remediation-plan.json").exists():
            stage_analysis(run, args.baseline)  # the plan follows the AI roadmap's phases
    formats = args.formats
    if formats is None and not args.pdf:
        formats = [f for f in _run_intake(run)["output"]["formats"] if f != "pdf"] or ["html"]
    produced = stage_report(run, open_browser=args.open, output=args.output, formats=formats)
    for key in ("docx", "plan", "questionnaire", "pdf", "html"):
        if key in produced:
            print(str(produced[key]))
    return 0


def _layer_keys(run: Run) -> List[str]:
    return list(((util.read_json(run.dir / "analysis" / "layers.json", {}) or {}).get("layers") or {}).keys())


def _control_ids(run: Run) -> List[str]:
    """Layer control IDs (SOV-CL-01, AIS-07, MIG-A01 ...) - the AI analysis may reference them like findings."""
    layers = (util.read_json(run.dir / "analysis" / "layers.json", {}) or {}).get("layers") or {}
    return [c.get("id") for res in layers.values() for c in res.get("controls") or [] if c.get("id")]


def cmd_insights_template(args: argparse.Namespace) -> int:
    from . import insights
    run = Run(_resolve_run_dir(args.run_dir))
    findings = util.read_json(run.dir / "analysis" / "findings.json", None)
    if findings is None:
        findings = stage_analysis(run)
    target = run.dir / "analysis" / "ai-insights.template.json"
    util.write_json(target, insights.template(findings, _layer_keys(run),
                                              plan=(run.dir / "analysis" / "remediation-plan.json").exists()))
    print(json.dumps({"template": str(target), "writeTo": str(run.dir / "analysis" / "ai-insights.json"),
                      "brief": str(run.dir / "analysis" / "brief.md"),
                      "schema": insights.SCHEMA_DOC}, indent=2))
    return 0


def cmd_validate_insights(args: argparse.Namespace) -> int:
    from . import insights
    run = Run(_resolve_run_dir(args.run_dir))
    data, problems = insights.load(run.dir / "analysis" / "ai-insights.json")
    if data is None and not problems:
        util.err("analysis/ai-insights.json not found")
        return 1
    if data is not None:
        problems = insights.validate(data, util.read_json(run.dir / "analysis" / "findings.json", {}), _layer_keys(run),
                                     _control_ids(run))
    if problems:
        for p in problems:
            util.err(p)
        return 1
    util.ok("ai-insights.json is valid")
    return 0


def cmd_questionnaire(args: argparse.Namespace) -> int:
    from . import intake
    if args.docx:
        from . import wordreport
        data = intake.normalize(_read_intake_file(args.intake)) if args.intake else None
        path = wordreport.write_questionnaire(Path(args.docx).expanduser().resolve(), data)
        util.ok(f"Word questionnaire: {path}")
        print(str(path))
        return 0
    if args.format == "json":
        print(json.dumps({"schema": intake.SCHEMA, "questions": intake.questions_json()}, indent=2))
    else:
        print(intake.questions_markdown())
    return 0


def cmd_intake(args: argparse.Namespace) -> int:
    """Create or update an intake (questionnaire answers) file from --set answers."""
    from . import intake
    target = Path(args.out or args.intake or "intake.json").expanduser().resolve()
    source = args.intake or (str(target) if target.exists() and not args.reset else None)
    raw: Dict[str, Any] = {}
    if source:
        loaded, problems = intake.load(Path(source).expanduser())
        if loaded is None:
            raise SystemExit("error: " + "; ".join(problems))
        raw = loaded
    for pair in args.set or []:
        key, sep, value = pair.partition("=")
        if not sep:
            raise SystemExit(f"error: --set expects id=value, got {pair!r}")
        try:
            intake.set_answer(raw, key.strip(), value)
        except ValueError as exc:
            raise SystemExit(f"error: {exc}")
    raw["schema"] = intake.SCHEMA
    raw["answeredAt"] = util.iso()
    problems = intake.validate(raw)
    if problems:
        for p in problems:
            util.err(p)
        return 1
    util.write_json(target, raw)
    normalized = intake.normalize(raw)
    if args.json:
        print(json.dumps(normalized, indent=2))
    else:
        for q, a in intake.summary_rows(normalized):
            print(f"- {q}: {a}")
        print(f"\nSaved {target}. Use it with: azgov-assess run --tenant <id> --intake {target}")
    return 0


def _open_or_create(args: argparse.Namespace) -> Run:
    if args.run_dir:
        return Run(_resolve_run_dir(args.run_dir))
    tenant_id = _pick_tenant(args)
    root = Path(args.output_dir or os.environ.get("AZGOV_OUTPUT_DIR", "azgov-assessments")).expanduser().resolve()
    return Run.create(root, {"tenantId": tenant_id}, {k: v for k, v in vars(args).items() if not callable(v)})


def cmd_tenants(args: argparse.Namespace) -> int:
    tenants = list_tenants()
    if args.json:
        print(json.dumps(list(tenants.values()), indent=2))
        return 0
    if not tenants:
        print("No tenants visible. Sign in with `az login` or `Connect-AzAccount`.")
        return 1
    for t in sorted(tenants.values(), key=lambda x: (x.get("displayName") or "", x["tenantId"])):
        print(f"{t['tenantId']}  {t.get('displayName') or '(name unknown)'}  {t.get('defaultDomain') or ''}"
              f"  [{', '.join(t['sources'])}]  {len(t['subscriptions'])} subscription(s)")
        for s in t["subscriptions"][: args.max_subs]:
            print(f"    - {s['id']}  {s.get('name')}  {s.get('state') or ''}  {s.get('user') or ''}")
        if len(t["subscriptions"]) > args.max_subs:
            print(f"    ... {len(t['subscriptions']) - args.max_subs} more")
    return 0


def cmd_login(args: argparse.Namespace) -> int:
    pwsh = util.which("pwsh")
    if not pwsh:
        util.err("pwsh not found; install PowerShell 7 (https://aka.ms/powershell)")
        return 3
    script = ("$ErrorActionPreference='Stop'; $WarningPreference='SilentlyContinue'; "
              "Update-AzConfig -LoginExperienceV2 Off -Scope Process | Out-Null; "
              "$p = @{ Tenant = $env:AZGOV_PS_TENANT }; "
              "if ($env:AZGOV_PS_DEVICECODE) { $p.UseDeviceAuthentication = $true }; "
              "$c = Connect-AzAccount @p; if (-not $c.Context.Account) { throw 'Sign-in did not complete.' }; "
              # select the subscription afterwards: Connect-AzAccount -Subscription would discard a successful
              # sign-in when the chosen account cannot see that subscription
              "if ($env:AZGOV_PS_SUBSCRIPTION) { try { $null = Set-AzContext -Subscription $env:AZGOV_PS_SUBSCRIPTION } "
              "catch { Write-Warning \"Signed in, but this account cannot use subscription $env:AZGOV_PS_SUBSCRIPTION\" } }; "
              "\"Signed in: $($c.Context.Account.Id) tenant=$($c.Context.Tenant.Id)\"")
    env = pwsh_env(tenant=args.tenant, subscription=args.subscription, devicecode="1" if args.device_code else "")
    return subprocess.call([pwsh, "-NoLogo", "-NoProfile", "-Command", script], env=env)


def cmd_doctor(args: argparse.Namespace) -> int:
    checks: List[Dict[str, Any]] = []

    def add(name: str, ok: Optional[bool], detail: str, required: bool = True) -> None:
        checks.append({"check": name, "ok": ok, "detail": detail, "required": required})

    add("python", sys.version_info >= (3, 9), platform.python_version())
    pwsh = util.which("pwsh")
    if pwsh:
        script = ("$v=$PSVersionTable.PSVersion.ToString(); $a=(Get-Module -ListAvailable Az.Accounts | Sort-Object Version -Desc | Select-Object -First 1).Version;"
                  "$c=(Get-Module -ListAvailable AzAPICall | Sort-Object Version -Desc | Select-Object -First 1).Version;"
                  "$r=(@(Get-PSRepository -ErrorAction SilentlyContinue) | ForEach-Object { $_.Name }) -join ',';"
                  "\"$v|$a|$c|$r\"")
        proc = util.run([pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], timeout=60)
        parts = (proc.stdout.strip().splitlines() or ["|||"])[-1].split("|") + ["", "", "", ""]
        add("pwsh", parts[0].startswith("7"), f"PowerShell {parts[0]}")
        add("Az.Accounts", bool(parts[1]), parts[1] or "missing (auto-installed on first run)", required=False)
        add("AzAPICall", bool(parts[2]), (parts[2] + " (AzGovViz installs the version it needs)") if parts[2]
            else "missing (auto-installed on first run)", required=False)
        repos = [r for r in parts[3].split(",") if r]
        add("ps-repository", bool(repos),
            ("PowerShell repositories: " + ", ".join(repos)
             + ("" if "PSGallery" in repos else " (PSGallery not registered - modules install from these)"))
            if repos else "no PowerShell repository registered - missing modules cannot be installed; run "
                          "`Register-PSRepository -Default` in pwsh", required=False)
    else:
        add("pwsh", False, "PowerShell 7 not found - required for AzGovViz (https://aka.ms/powershell)")
    add("git", bool(util.which("git")), util.which("git") or "missing (zip download fallback is used)", required=False)
    add("az", bool(util.which("az")), util.which("az") or "missing (Az PowerShell is used for tokens)", required=False)
    try:
        import urllib.request
        urllib.request.urlopen("https://raw.githubusercontent.com/Azure/review-checklists/main/README.md", timeout=15)
        add("github", True, "raw.githubusercontent.com reachable")
    except Exception as exc:
        add("github", False, f"cannot reach GitHub ({exc}); use --checklists-path / --azgovviz-path offline copies")
    if args.tenant:
        args.tenant = _resolve_tenant(args.tenant)
        tokens = TokenProvider(args.tenant, args.auth)
        try:
            tokens.get()
            add("arm-token", True, f"token via {tokens.provider_name}")
            client = ResourceGraphClient(tokens, Scope(management_groups=[args.tenant]))
            # AzGovViz needs Microsoft.Management/managementGroups/read on the target group. A Resource Graph query
            # at management-group scope can succeed without it, so check the group itself.
            try:
                client.arm_get(f"/providers/Microsoft.Management/managementGroups/{args.tenant}", "2021-04-01")
                add("tenant-root-read", True, "Reader on the Tenant Root Group (AzGovViz can assess the whole tenant)")
            except ArgError as exc:
                add("tenant-root-read", False, f"no read access to the Tenant Root Group ({exc.code}): AzGovViz needs "
                    "Reader on the management group it assesses - use an account with Reader at the root, or "
                    "--management-group <id> / --skip-azgovviz", required=False)
            try:
                listed = client.query("resourcecontainers | where type =~ 'microsoft.resources/subscriptions' "
                                      "| project subscriptionId", max_rows=5000).rows
                usable = client.arm_get("/subscriptions", "2022-12-01").get("value", [])
                ok = {s.get("subscriptionId") for s in usable if s.get("state") == "Enabled"}
                add("subscriptions", len(ok) >= len(listed) and bool(ok),
                    f"{len(ok)} subscription(s) readable by this identity; {len(listed)} in the tenant hierarchy"
                    + ("" if len(ok) >= len(listed) else " - the assessment would only cover the readable ones"),
                    required=False)
            except ArgError as exc:
                add("subscriptions", False, f"cannot list subscriptions ({exc.code})", required=False)
        except AuthError as exc:
            add("arm-token", False, str(exc))
        if pwsh:
            script = ("$WarningPreference='SilentlyContinue'; try { $null = Get-AzAccessToken -TenantId $env:AZGOV_PS_TENANT "
                      "-ResourceUrl https://management.azure.com/ -ErrorAction Stop; 'OK' } catch { 'FAIL: ' + $_.Exception.Message }")
            proc = util.run([pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script], timeout=90,
                            env=pwsh_env(tenant=args.tenant))
            out = (proc.stdout or "").strip().splitlines()
            line = out[-1] if out else "FAIL: no output"
            add("azpwsh-context", line.startswith("OK"),
                "Az PowerShell context ready for AzGovViz" if line.startswith("OK")
                else f"{line[:300]} -> run: azgov-assess login --tenant {args.tenant}")
    ok = all(c["ok"] for c in checks if c["required"])
    if args.json:
        print(json.dumps({"ok": ok, "checks": checks}, indent=2))
    else:
        for c in checks:
            mark = "OK  " if c["ok"] else ("FAIL" if c["required"] else "WARN")
            print(f"[{mark}] {c['check']:<17} {c['detail']}")
        print("\nReady." if ok else "\nNot ready - fix the FAIL items above.")
    return 0 if ok else 1


def cmd_list_checklists(args: argparse.Namespace) -> int:
    from . import checklists as cl
    if args.remote:
        for key in cl.ChecklistSource(ref=args.checklists_ref).list_remote():
            print(key)
        return 0
    for key, meta in cl.CATALOG.items():
        default = " (default)" if key in cl.DEFAULT_SET else ""
        print(f"{key:<22} {meta['title']}{default}")
    return 0


# ----------------------------------------------------------------------------------------------
# Parser
# ----------------------------------------------------------------------------------------------
def _add_scope_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--tenant", "-t", type=_tenant_arg, help="Microsoft Entra tenant ID to assess")
    p.add_argument("--management-group", "-m", type=_mg_arg, help="Management group ID (default: tenant root group)")
    p.add_argument("--subscriptions", "-s", type=_guid_list_arg, default=[],
                   help="Comma separated subscription IDs to limit the scope")
    p.add_argument("--auth", choices=["auto", "azcli", "azpwsh", "env"], default="auto",
                   help="Token source for Resource Graph (default: auto)")
    p.add_argument("--output-dir", "-o", help="Root folder for assessment runs (default: ./azgov-assessments)")


def _add_azgovviz_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("AzGovViz")
    g.add_argument("--login", action="store_true", help="Start Connect-AzAccount if no valid Az PowerShell context")
    g.add_argument("--device-code", action="store_true", help="Use device-code sign-in (headless machines)")
    g.add_argument("--quick", action="store_true", help="Faster AzGovViz run (no PIM, fewer details)")
    g.add_argument("--consumption", action="store_true", help="Collect Azure consumption (cost) data")
    g.add_argument("--consumption-days", type=int, default=30)
    g.add_argument("--no-pim", action="store_true",
                   help="Skip PIM eligibility (AzGovViz 6.7.4+ reads it with Reader when the tenant has Entra ID P2)")
    g.add_argument("--alz-policy-checker", action="store_true",
                   help="Run AzGovViz ALZ policy assignments checker (ALZ management group structure)")
    g.add_argument("--scrub-pii", action="store_true", help="Do not show user names/UPNs in role assignments")
    g.add_argument("--azgovviz-ref", default="master", help="Git branch/tag of Azure/Azure-Governance-Visualizer")
    g.add_argument("--azgovviz-path", help="Use an existing local AzGovViz clone")
    g.add_argument("--azgovviz-args", type=_json_obj_arg, help="JSON object with extra AzGovVizParallel.ps1 parameters")
    g.add_argument("--throttle", type=int, default=10, help="AzGovViz ThrottleLimit (parallelism)")


def _add_checklist_args(p: argparse.ArgumentParser) -> None:
    from .checklists import DEFAULT_SET
    g = p.add_argument_group("Azure review checklists")
    g.add_argument("--checklists", "-c", type=_split_csv, default=None,
                   help=f"Checklists to evaluate (default: from --intake, else {','.join(DEFAULT_SET)}; '' to skip). "
                        "Checklists of the enabled layers are added. See `azgov-assess list-checklists`.")
    g.add_argument("--checklists-ref", default="main", help="Git ref of Azure/review-checklists")
    g.add_argument("--checklists-path", help="Local clone of Azure/review-checklists (offline)")
    g.add_argument("--custom-checklist", action="append", default=None, metavar="FILE",
                   help="A checklist of your own in the review-checklists JSON format (for example an ISV's "
                        "requirements), evaluated with the others and reported separately, not scored; repeatable")
    g.add_argument("--workers", type=int, default=4, help="Parallel Resource Graph queries")
    g.add_argument("--skip-inventory", action="store_true", help=argparse.SUPPRESS)


def _add_intake_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("Questionnaire answers (see `azgov-assess questionnaire`)")
    g.add_argument("--intake", help="intake.json with the questionnaire answers (`azgov-assess intake --set ...`)")
    g.add_argument("--layers", type=_layer_list_arg, default=None,
                   help="Layers to add: sovereignty,ai_security,migration or 'none' (default: from --intake, else all)")
    g.add_argument("--formats", type=_format_list_arg, default=None,
                   help="Output formats: docx,pdf,html (default: from --intake, else all three)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="azgov-assess",
                                     description="Azure governance assessment: AzGovViz + Azure review checklists + "
                                                 "sovereignty / AI security / migration layers -> Word, PDF and HTML "
                                                 "report and a remediation project plan.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--verbose", "-v", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("questionnaire", help="Show the intake questionnaire (or write it as a Word form)")
    p.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p.add_argument("--docx", help="Write the questionnaire as a Word document to this path (blank form, or "
                                  "pre-filled with --intake)")
    p.add_argument("--intake", help="Answers to pre-fill the Word questionnaire with")
    p.set_defaults(func=cmd_questionnaire)

    p = sub.add_parser("intake", help="Record questionnaire answers in an intake.json (--set id=value ...)")
    p.add_argument("--set", action="append", metavar="ID=VALUE",
                   help="Answer a question, e.g. regulations=gdpr,nis2 or sovereignty.targets=cloud,local "
                        "(repeatable; lists comma separated; 'none' clears)")
    p.add_argument("--intake", help="Existing answers to start from (default: --out if it exists)")
    p.add_argument("--out", help="Where to write the answers (default: intake.json)")
    p.add_argument("--reset", action="store_true", help="Start from the defaults instead of the existing --out file")
    p.add_argument("--json", action="store_true", help="Print the normalised answers as JSON")
    p.set_defaults(func=cmd_intake)

    p = sub.add_parser("run", help="Full assessment: AzGovViz -> inventory -> checklists -> analysis -> report")
    _add_scope_args(p)
    _add_azgovviz_args(p)
    _add_checklist_args(p)
    _add_intake_args(p)
    p.add_argument("--skip-azgovviz", action="store_true", help="Resource Graph only (no PowerShell needed)")
    p.add_argument("--no-tenant-lookup", dest="tenant_lookup", action="store_false", help=argparse.SUPPRESS)
    p.add_argument("--open", action="store_true", help="Open the PDF (or Word / HTML) report when done")
    p.add_argument("--no-pdf", dest="pdf", action="store_false", help="Skip the PDF export")
    p.add_argument("--baseline", help="Previous run folder to compare against (trend section)")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("import", help="Assess without tenant access: analyse an existing AzGovViz export (output folder, "
                                      ".zip or HTML report) or a run folder collected with `run`")
    p.add_argument("path", help="AzGovViz output folder, a .zip of it, the AzGovViz HTML report, or a run folder / .zip "
                                "of one")
    p.add_argument("--tenant", "-t", type=_tenant_arg, help="Tenant ID or domain, when the export does not show it")
    p.add_argument("--tenant-name", help="Tenant / organisation name for the documents and the run folder")
    p.add_argument("--output-dir", "-o", help="Root folder for assessment runs (default: ./azgov-assessments)")
    _add_checklist_args(p)
    _add_intake_args(p)
    p.add_argument("--open", action="store_true", help="Open the PDF (or Word / HTML) report when done")
    p.add_argument("--no-pdf", dest="pdf", action="store_false", help="Skip the PDF export")
    p.add_argument("--baseline", help="Previous run folder to compare against (trend section)")
    p.set_defaults(func=cmd_import)

    p = sub.add_parser("azgovviz", help="Run only AzGovViz into a (new or existing) run folder")
    _add_scope_args(p)
    _add_azgovviz_args(p)
    p.add_argument("--run-dir")
    p.set_defaults(func=cmd_azgovviz)

    p = sub.add_parser("checklists", help="Run inventory + review-checklist queries into a run folder")
    _add_scope_args(p)
    _add_checklist_args(p)
    p.add_argument("--run-dir")
    p.set_defaults(func=cmd_checklists)

    p = sub.add_parser("analyze", help="(Re)build analysis/findings.json and brief.md for a run folder")
    p.add_argument("--run-dir")
    p.add_argument("--baseline", help="Previous run folder to compare against (trend)")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("report", help="(Re)write the documents: Word, PDF and HTML (merges analysis/ai-insights.json)")
    p.add_argument("--run-dir")
    p.add_argument("--output", help="Output path: name.html / name.pdf / name.docx (the other formats beside it)")
    p.add_argument("--reanalyze", action="store_true", help="Re-run the analysis stage first")
    p.add_argument("--baseline", help="Previous run folder to compare against (implies --reanalyze)")
    p.add_argument("--intake", help="Replace the run's questionnaire answers (output formats, documents, day rates)")
    p.add_argument("--formats", type=_format_list_arg, default=None, help="Override the formats: docx,pdf,html")
    p.add_argument("--no-pdf", dest="pdf", action="store_false", help="Skip the PDF this time")
    p.add_argument("--pdf", dest="pdf", action="store_true", help=argparse.SUPPRESS)  # default; kept for old scripts
    p.add_argument("--open", action="store_true")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("insights-template", help="Write the ai-insights.json template for the AI analysis step")
    p.add_argument("--run-dir")
    p.set_defaults(func=cmd_insights_template)

    p = sub.add_parser("validate-insights", help="Validate analysis/ai-insights.json")
    p.add_argument("--run-dir")
    p.set_defaults(func=cmd_validate_insights)

    p = sub.add_parser("tenants", help="List tenants and subscriptions visible to az CLI / Az PowerShell")
    p.add_argument("--json", action="store_true")
    p.add_argument("--max-subs", type=int, default=10)
    p.set_defaults(func=cmd_tenants)

    p = sub.add_parser("login", help="Interactive Az PowerShell sign-in for a tenant (needed by AzGovViz)")
    p.add_argument("--tenant", "-t", required=True, type=_tenant_arg)
    p.add_argument("--subscription", type=_guid_arg)
    p.add_argument("--device-code", action="store_true")
    p.set_defaults(func=cmd_login)

    p = sub.add_parser("doctor", help="Check prerequisites, connectivity and permissions")
    p.add_argument("--tenant", "-t", type=_tenant_arg)
    p.add_argument("--auth", choices=["auto", "azcli", "azpwsh", "env"], default="auto")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("list-checklists", help="Show available Azure review checklists")
    p.add_argument("--remote", action="store_true", help="List every checklist in the GitHub repository")
    p.add_argument("--checklists-ref", default="main")
    p.set_defaults(func=cmd_list_checklists)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    util.set_verbose(args.verbose)
    try:
        return int(args.func(args) or 0)
    except AuthError as exc:
        util.err(str(exc))
        return 10
    except KeyboardInterrupt:
        util.err("interrupted")
        return 130
