"""AzGovViz-only assessments: a run built from an existing AzGovViz export, without access to the tenant.

A partner often receives the customer's AzGovViz output - the output folder, a zip of it, or only the HTML report -
but no credentials. `azgov-assess import` turns that export into a run folder:

* the AzGovViz CSV files of one AzGovViz run are copied to ``azgovviz/`` (from an HTML report alone they are rebuilt
  from the tables the report embeds, see ``azgovviz_html``);
* ``inventory.json`` is derived from them wherever AzGovViz holds the same data as the Resource Graph probes (resource
  inventory, Defender plans, secure scores, storage settings, AI accounts ...). Probes AzGovViz cannot answer stay
  ``None`` with the reason in ``errors``, so analyzers and layers report them as not assessed instead of guessing;
  ``derived`` records, per probe, the AzGovViz source and the fields it could fill;
* the review checklists are evaluated without queries (``checklists.OfflineEvaluator``).

Nothing is sent to Azure.
"""

from __future__ import annotations

import contextlib
import re
import shutil
import tempfile
import zipfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from . import util
from .azgovviz import KNOWN_SUFFIXES, AzGovVizData, csv_suffix

_NAME = re.compile(r"^AzGovViz_(?P<ver>[^_]+)_(?P<date>\d{8})_(?P<time>\d{6})_(?P<rest>.+)$")
_GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"

NOT_IN_EXPORT = "not part of an AzGovViz export"


class ExportError(RuntimeError):
    """The path holds no usable AzGovViz output."""


@dataclass
class Export:
    """One AzGovViz run found in a folder, a zip or an HTML report."""
    source: Path
    kind: str                                   # folder | zip | html
    version: str
    date: str                                   # yyyymmdd (local time of the machine that ran AzGovViz)
    time: str                                   # hhmmss
    mg: str                                     # management group AzGovViz assessed
    csvs: List[Path] = field(default_factory=list)
    html: Optional[Path] = None
    extras: List[Path] = field(default_factory=list)    # markdown summary, transcript
    other_runs: int = 0                         # further AzGovViz runs found next to the chosen one (ignored)

    @property
    def prefix(self) -> str:
        return f"AzGovViz_{self.version}_{self.date}_{self.time}_{self.mg}"

    @property
    def collected_at(self) -> Optional[str]:
        import datetime as _dt
        try:
            local = _dt.datetime.strptime(self.date + self.time, "%Y%m%d%H%M%S").astimezone()
        except ValueError:
            return None
        return util.iso(local.astimezone(_dt.timezone.utc))


def _split(name: str) -> Optional[Tuple[str, str, str, str]]:
    """'AzGovViz_6.7.4_20261208_133238_<mg>_RoleAssignments.csv' -> (version, date, time, '<mg>_RoleAssignments')."""
    stem = name.rsplit(".", 1)[0]
    m = _NAME.match(stem)
    return (m.group("ver"), m.group("date"), m.group("time"), m.group("rest")) if m else None


def _mg_of(names: List[str]) -> str:
    """The assessed management group: the base CSV (no known suffix) carries it alone."""
    rests = []
    for n in names:
        parts = _split(n)
        if not parts:
            continue
        rest = parts[3]
        if n.endswith(".csv") and csv_suffix(n) is None:
            return rest
        for suffix in sorted(KNOWN_SUFFIXES + ["Log", "DefinitionInsights"], key=len, reverse=True):
            if rest.endswith("_" + suffix):
                rest = rest[: -len(suffix) - 1]
                break
        rests.append(rest)
    return min(rests, key=len) if rests else ""


def _wanted(name: str) -> bool:
    base = Path(name).name
    if not base.startswith("AzGovViz_") or "DefinitionInsights" in base:
        return False
    return base.endswith((".csv", ".html", ".md")) or base.endswith("_Log.txt")


@contextlib.contextmanager
def open_export(path: Path) -> Iterator[Export]:
    """Locate the newest AzGovViz run in a folder (searched recursively), a .zip or an .html file. A zip is extracted
    to a temporary folder (only that run's CSV/HTML/markdown/transcript) that is removed when the block ends."""
    path = path.expanduser().resolve()
    if not path.exists():
        raise ExportError(f"{path} does not exist")
    if path.is_file() and path.suffix.lower() == ".zip":
        with tempfile.TemporaryDirectory(prefix="azgov-import-") as tmp:
            with zipfile.ZipFile(path) as zf:
                members = [m for m in zf.namelist() if not m.endswith("/") and "__MACOSX" not in m and _wanted(m)]
                chosen, others = _choose([Path(m).name for m in members])
                if not chosen:
                    raise ExportError(f"{path.name} contains no AzGovViz output (AzGovViz_*.csv or AzGovViz_*.html)")
                for m in members:
                    if Path(m).name in chosen:
                        with zf.open(m) as src, open(Path(tmp) / Path(m).name, "wb") as dst:  # basename only
                            shutil.copyfileobj(src, dst)
            yield _build(path, "zip", [Path(tmp) / n for n in sorted(chosen)], others)
        return
    if path.is_file():
        if not (path.name.startswith("AzGovViz_") and path.suffix.lower() in (".html", ".htm")):
            raise ExportError(f"{path.name} is not an AzGovViz output file (expected a folder, a .zip or the "
                               "AzGovViz_<version>_<date>_<time>_<management group>.html report)")
        yield _build(path, "html", [path], 0)
        return
    files = [p for p in path.rglob("AzGovViz_*") if p.is_file() and "__MACOSX" not in p.parts and _wanted(p.name)]
    chosen, others = _choose([p.name for p in files])
    if not chosen:
        raise ExportError(f"no AzGovViz output (AzGovViz_*.csv or AzGovViz_*.html) found under {path}")
    picked: Dict[str, Path] = {}
    for p in sorted(files, key=lambda p: p.stat().st_mtime):
        if p.name in chosen:
            picked[p.name] = p  # the newest copy of a file name wins
    yield _build(path, "folder", list(picked.values()), others)


def _choose(names: List[str]) -> Tuple[set, int]:
    """File names of the newest AzGovViz run (by the timestamp in the name), and how many other runs were seen."""
    runs: Dict[Tuple[str, str, str], List[str]] = defaultdict(list)
    for n in names:
        parts = _split(n)
        if parts:
            runs[parts[:3]].append(n)
    if not runs:
        return set(), 0
    with_csv = [k for k, v in runs.items() if any(n.endswith(".csv") for n in v)]
    key = max(with_csv or list(runs), key=lambda k: (k[1], k[2]))
    return set(runs[key]), len(runs) - 1


def _build(source: Path, kind: str, files: List[Path], others: int) -> Export:
    names = [p.name for p in files]
    ver, date, time_, _ = _split(names[0]) or ("", "", "", "")
    mg = _mg_of(names)
    csvs = [p for p in files if p.name.endswith(".csv")]
    htmls = [p for p in files if p.name.lower().endswith((".html", ".htm"))]
    html = min(htmls, key=lambda p: len(p.name)) if htmls else None
    extras = [p for p in files if p.name.endswith((".md", "_Log.txt"))]
    if not csvs and html is None:
        raise ExportError(f"no AzGovViz CSV files or HTML report found in {source}")
    return Export(source=source, kind="html" if not csvs else kind, version=ver, date=date, time=time_, mg=mg,
                  csvs=csvs, html=html, extras=extras, other_runs=others)


def copy_export(export: Export, dest: Path) -> Dict[str, Any]:
    """Copy the AzGovViz files into the run's azgovviz/ folder (CSV files rebuilt from the HTML report when the export
    has none). Returns what was imported, for run.json."""
    dest.mkdir(parents=True, exist_ok=True)
    rebuilt: List[str] = []
    for p in export.csvs + export.extras:
        shutil.copy2(p, dest / p.name)
    if export.html is not None:
        shutil.copy2(export.html, dest / export.html.name)
    if export.html is not None:
        from . import azgovviz_html
        if export.csvs:  # facts only the report shows (hierarchy settings, subscription diagnostic settings)
            azgovviz_html.write_extras(azgovviz_html.Report(export.html), dest)
        else:
            rebuilt = azgovviz_html.rebuild_csvs(export.html, dest, export.prefix)
    log = next((p for p in export.extras if p.name.endswith("_Log.txt")), None)
    if log is not None:  # AzGovViz's transcript holds the console output the analyzers read (least-privilege advice)
        shutil.copy2(log, dest / "azgovviz-console.log")
    util.write_json(dest / "azgovviz-prepare.json", {"azGovVizVersion": export.version, "imported": True})
    return {"format": export.kind, "file": export.source.name, "azGovVizVersion": export.version,
            "managementGroup": export.mg, "collectedAt": export.collected_at,
            "csvFiles": len(export.csvs) or len(rebuilt), "rebuiltFromHtml": rebuilt,
            "html": export.html.name if export.html else None, "otherRunsIgnored": export.other_runs}


# ----------------------------------------------------------------------------------------------
# A run folder collected elsewhere (e.g. by the customer with `azgov-assess run`)
# ----------------------------------------------------------------------------------------------
def _is_run(run_json: Dict[str, Any]) -> bool:
    return str((run_json or {}).get("schema") or "").startswith("azgov-assess/run@")


def find_run(path: Path) -> Optional[Path]:
    """`path` if it is an assessment run folder or a zip holding one (run.json of this tool at any depth), else None."""
    path = path.expanduser().resolve()
    if path.is_dir():
        for candidate in [path / "run.json", *path.glob("*/run.json")]:
            if candidate.exists() and _is_run(util.read_json(candidate, {}) or {}):
                return path
        return None
    if path.is_file() and path.suffix.lower() == ".zip":
        try:
            with zipfile.ZipFile(path) as zf:
                for name in zf.namelist():
                    if Path(name).name == "run.json" and "__MACOSX" not in name:
                        try:
                            import json
                            if _is_run(json.loads(zf.read(name).decode("utf-8"))):
                                return path
                        except (ValueError, UnicodeDecodeError):
                            continue
        except zipfile.BadZipFile:
            return None
    return None


def copy_run(source: Path, dest: Path) -> Path:
    """Copy a collected run (folder or zip) to `dest`, without its old documents (report/ is written again)."""
    source = source.expanduser().resolve()
    if source.is_dir():
        runs = [p.parent for p in source.glob("*/run.json") if _is_run(util.read_json(p, {}) or {})]
        root = source if (source / "run.json").exists() else (max(runs, key=lambda p: p.stat().st_mtime)
                                                               if runs else None)  # several runs: the newest
        if root is None:
            raise ExportError(f"no run.json in {source}")
        shutil.copytree(root, dest, ignore=lambda d, names: ["report"] if Path(d) == root else [])
        return dest
    with zipfile.ZipFile(source) as zf:
        names = [n for n in zf.namelist() if "__MACOSX" not in n]
        run_json = next((n for n in names if Path(n).name == "run.json"), None)
        if run_json is None:
            raise ExportError(f"no run.json in {source.name}")
        prefix = run_json[: -len("run.json")]
        dest.mkdir(parents=True, exist_ok=False)
        for n in names:
            if not n.startswith(prefix) or n.endswith("/"):
                continue
            rel = Path(n[len(prefix):])
            if rel.is_absolute() or ".." in rel.parts or (rel.parts and rel.parts[0] == "report"):
                continue  # never write outside the run folder; old documents are rebuilt
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(n) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
    return dest


# ----------------------------------------------------------------------------------------------
# Tenant
# ----------------------------------------------------------------------------------------------
def detect_tenant(azgv: AzGovVizData) -> Optional[str]:
    """Tenant ID from the export: the Tenant Root Group row of the hierarchy, else AzGovViz's transcript."""
    for r in azgv.table(""):
        if (r.get("mgParentId") or "") == "TenantRoot" and util.is_guid(r.get("mgId") or ""):
            return r["mgId"].lower()
    for p in [azgv.dir / "azgovviz-console.log", *azgv.dir.glob("*_Log.txt")]:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        m = re.search(rf"(?i)tenantId4AzContext\W+({_GUID})", text)
        if m:
            return m.group(1).lower()
    for r in azgv.table("RoleAssignments"):
        if (r.get("MgName") or "") == "Tenant Root Group" and util.is_guid(r.get("MgId") or ""):
            return r["MgId"].lower()
    return None


# ----------------------------------------------------------------------------------------------
# Inventory derived from AzGovViz
# ----------------------------------------------------------------------------------------------
# what each probe needs when AzGovViz cannot answer it (shown in the report's evidence coverage)
MISSING = {
    "resourceGroups": "resource groups without resources and resource-group tags",
    "securityRecommendations": "Defender for Cloud recommendations (assessments)",
    "advisor": "Azure Advisor recommendations (AzGovViz exports Advisor scores only)",
    "policyStates": "per-resource policy compliance states (AzGovViz exports compliance per assignment)",
    "keyVaults": "Key Vault settings (soft delete, purge protection, permission model, network rules)",
    "activityLogAlerts": "activity-log alert rules (Service Health, Resource Health)",
    "nsgOpenInbound": "network security group rules",
    "vms": "virtual machine configuration (size, zones, power state)",
    "backupProtected": "Azure Backup protected items",
    "hierarchySettings": "management-group hierarchy settings",
    "perSubscription": "budgets and activity-log diagnostic settings per subscription",
    "sov_rgLocations": "resource-group regions",
    "sov_keyCustody": "customer-managed key settings of data services",
    "sov_vms": "virtual machine security type (confidential VM, Trusted Launch) and encryption at host",
    "sov_keyVaultSku": "Key Vault SKUs (Standard / Premium)",
    "sov_aksPools": "AKS node pools (sizes and runtimes)",
    "sov_lockbox": "the Customer Lockbox tenant setting",
    "sov_dataBoundary": "the Azure Resource Manager data boundary of the tenant",
    "ai_workspaces": "AI Foundry hub and Machine Learning workspace settings",
    "ai_search": "AI Search service settings",
    "ai_endpoints": "Foundry and Machine Learning model endpoints (online, serverless)",
    "ai_policyStates": "policy compliance of AI resources",
    "mig_replication": "Azure Migrate / Site Recovery replication state",
    "managementGroups": "the management-group hierarchy",
    "subscriptions": "subscriptions",
    "sov_locations": "resource regions",
    "sov_special": "Managed HSM, attestation, Azure Local and Arc resources",
    "sov_policyAssignments": "policy assignments",
    "ai_accounts": "AI accounts",
    "ai_related": "API Management, Purview and bot services",
    "mig_projects": "Azure Migrate projects",
    "mig_estate": "discovery sites, gateways and machines",
}

SPECIAL_TYPES = ("microsoft.keyvault/managedhsms", "microsoft.attestation/attestationproviders",
                 "microsoft.confidentialledger/ledgers", "microsoft.azurestackhci/clusters",
                 "microsoft.hybridcompute/machines", "microsoft.kubernetes/connectedclusters",
                 "microsoft.resourceconnector/appliances", "microsoft.extendedlocation/customlocations",
                 "microsoft.azurestackhci/virtualmachineinstances", "microsoft.containerinstance/containergroups")
AI_RELATED_TYPES = ("microsoft.apimanagement/service", "microsoft.purview/accounts", "microsoft.botservice/botservices")
MIG_PROJECT_TYPES = ("microsoft.migrate/migrateprojects", "microsoft.migrate/assessmentprojects")
MIG_ESTATE_TYPES = ("microsoft.offazure/vmwaresites", "microsoft.offazure/hypervsites", "microsoft.offazure/serversites",
                    "microsoft.offazure/mastersites", "microsoft.offazure/importsites", "microsoft.hybridcompute/machines",
                    "microsoft.network/virtualnetworkgateways", "microsoft.network/expressroutecircuits",
                    "microsoft.network/vpngateways", "microsoft.network/expressroutegateways",
                    "microsoft.compute/virtualmachines")


def _bool(value: Any) -> Optional[bool]:
    s = str(value if value is not None else "").strip().lower()
    if s in ("true", "1", "yes", "enabled"):
        return True
    if s in ("false", "0", "no", "disabled"):
        return False
    return None


def _tagged(value: Any) -> bool:
    s = str(value or "").strip()
    return s not in ("", "@{}", "{}", "[]", "n/a", "none")


def _score(text: Any) -> Optional[Dict[str, float]]:
    """'58.7% (21.72 of 37 points)' -> {percentage 0.587, current 21.72, max 37}."""
    s = str(text or "").strip()
    m = re.match(r"^(\d+(?:\.\d+)?)\s*%?", s)
    if not m or s.lower().startswith(("n/a", "excluded")):
        return None
    out: Dict[str, float] = {"percentage": round(float(m.group(1)) / 100, 4)}
    pts = re.search(r"\((\d+(?:\.\d+)?) of (\d+(?:\.\d+)?) points\)", s)
    if pts:
        out.update({"current": float(pts.group(1)), "max": float(pts.group(2))})
    return out


def _allowed_locations(params: str) -> Optional[List[str]]:
    m = re.search(r"listOfAllowedLocations=([^,]*)", params or "")
    if not m:
        return None
    return [v.strip().lower() for v in m.group(1).split(";") if v.strip()]


def _assignment_scope(row: Dict[str, str]) -> str:
    pid = row.get("PolicyAssignmentId") or ""
    marker = "/providers/microsoft.authorization/policyassignments/"
    low = pid.lower()
    if marker in low:
        return low.split(marker)[0] or "/"
    if row.get("MgId"):
        return f"/providers/microsoft.management/managementgroups/{row['MgId'].lower()}"
    return f"/subscriptions/{(row.get('subscriptionId') or '').lower()}"


def derive_inventory(azgv: AzGovVizData, tenant_id: Optional[str], probe_keys: List[str]) -> Dict[str, Any]:
    """inventory.json for an AzGovViz-only run (same keys as `inventory.collect`; see the module docstring)."""
    from .inventory import type_count_map
    data: Dict[str, Any] = {"schema": "azgov-assess/inventory@1", "generatedAt": util.iso(), "source": "azgovviz",
                            "scope": f"AzGovViz export (AzGovViz {azgv.version() or '?'})", "errors": {},
                            "derived": {}}

    def put(key: str, rows: Any, source: str, fields: Optional[List[str]] = None) -> None:
        data[key] = rows
        data["derived"][key] = {"from": source, **({"fields": fields} if fields is not None else {})}

    def missing(key: str) -> None:
        data[key] = None
        data["errors"][key] = f"{MISSING.get(key, key)}: {NOT_IN_EXPORT}"

    # hierarchy
    base = azgv.table("")
    mgs: Dict[str, Dict[str, str]] = {}
    subs: Dict[str, Dict[str, str]] = {}
    for r in base:
        mg = r.get("mgId")
        if mg and mg not in mgs:
            mgs[mg] = {"name": r.get("mgName") or mg, "parent": r.get("mgParentId") or ""}
        sid = r.get("SubscriptionId")
        if sid and sid not in subs:
            subs[sid] = r

    def chain(mg: str) -> List[Dict[str, str]]:
        out, seen = [], set()
        while mg and mg in mgs and mg not in seen:
            seen.add(mg)
            out.append({"name": mg, "displayName": mgs[mg]["name"]})
            mg = mgs[mg]["parent"]
        return out

    if mgs:
        put("managementGroups", [{"id": f"/providers/Microsoft.Management/managementGroups/{k}", "name": k,
                                  "displayName": v["name"], "parent": "" if v["parent"] == "TenantRoot" else v["parent"],
                                  "chain": chain(v["parent"])} for k, v in mgs.items()], "AzGovViz hierarchy")
    else:
        missing("managementGroups")
    details = {r.get("SubscriptionId"): r for r in azgv.table("SubscriptionDetails") if r.get("SubscriptionId")}
    sub_ids = list(dict.fromkeys(list(subs) + list(details)))
    if sub_ids:
        rows = []
        for sid in sub_ids:
            r, d = subs.get(sid) or {}, details.get(sid) or {}
            rows.append({"subscriptionId": sid, "name": r.get("Subscription") or d.get("Subscription") or sid,
                         "state": r.get("SubscriptionState") or None,
                         "quotaId": r.get("SubscriptionQuotaId") or d.get("QuotaId") or None, "spendingLimit": None,
                         "mgChain": chain(r.get("mgId") or ""), "tags": {}})
        put("subscriptions", rows, "AzGovViz hierarchy / SubscriptionDetails")
    else:
        missing("subscriptions")

    # resources: one row per resource (ResourcesAll, a Resource Graph export), else the counts per subscription, type
    # and region of the HTML report (an import of the report alone)
    from .azgovviz_html import load_extras
    extras = load_extras(azgv.dir)
    res = azgv.table("ResourcesAll") if azgv.has("ResourcesAll") else None
    counts: Optional[List[Tuple[str, str, str, int]]] = None   # (subscriptionId, type, location, n)
    if res is not None:
        counts = [(r.get("subscriptionId") or "", (r.get("type") or "").lower(), (r.get("location") or "").lower(), 1)
                  for r in res]
        counted_from = "AzGovViz ResourcesAll"
    elif extras.get("resourceCounts") is not None:
        counts = [(r.get("subscriptionId") or "", r.get("type") or "", r.get("location") or "", int(r.get("n") or 0))
                  for r in extras["resourceCounts"]]
        counted_from = "AzGovViz HTML report (resource counts)"
    if counts is not None:
        types, locs, by_sub, by_sub_type = Counter(), Counter(), Counter(), Counter()
        for sid, t, loc, n in counts:
            types[t] += n
            locs[loc] += n
            if sid:
                by_sub[sid] += n
                by_sub_type[(sid, t)] += n
        put("typeCounts", [{"type": t, "n": n} for t, n in types.most_common()], counted_from)
        put("locationCounts", [{"location": l, "n": n} for l, n in locs.most_common()], counted_from)
        if by_sub:
            put("subscriptionCounts", [{"subscriptionId": k, "n": n} for k, n in by_sub.items()], counted_from)
            put("subscriptionTypeCounts", [{"subscriptionId": k, "type": t, "n": n} for (k, t), n in by_sub_type.items()],
                counted_from)
        else:
            for key in ("subscriptionCounts", "subscriptionTypeCounts"):
                data[key] = None
                data["errors"][key] = "resources per subscription: not in this AzGovViz report (no ScopeInsights)"
    else:
        for key in ("typeCounts", "locationCounts", "subscriptionCounts", "subscriptionTypeCounts"):
            data[key] = None
            data["errors"][key] = "the AzGovViz export has no resource list (ResourcesAll CSV)"

    if res is not None:
        tag_total, tag_on = Counter(), Counter()
        for r in res:
            t = (r.get("type") or "").lower()
            tag_total[t] += 1
            tag_on[t] += _tagged(r.get("tags"))
        put("tagCoverage", [{"type": t, "total": n, "tagged": tag_on[t]} for t, n in tag_total.most_common()],
            "AzGovViz ResourcesAll")

        def of_type(t: str) -> List[Dict[str, str]]:
            return [r for r in res if (r.get("type") or "").lower() == t]

        put("logAnalytics", [{"id": r.get("id"), "name": r.get("name"), "subscriptionId": r.get("subscriptionId"),
                              "location": (r.get("location") or "").lower(), "retentionDays": None,
                              "sku": r.get("sku_name") or None}
                             for r in of_type("microsoft.operationalinsights/workspaces")],
            "AzGovViz ResourcesAll", ["id", "name", "subscriptionId", "location"])
        orphans = {(r.get("Resource") or "").lower() for r in azgv.table("ResourcesCostOptimizationAndCleanup")} \
            if azgv.has("ResourcesCostOptimizationAndCleanup") else None
        put("publicIps", [{"id": r.get("id"), "name": r.get("name"), "subscriptionId": r.get("subscriptionId"),
                           "location": (r.get("location") or "").lower(), "sku": r.get("sku_name") or None,
                           "attached": None if orphans is None else (r.get("id") or "").lower() not in orphans,
                           "ddos": None} for r in of_type("microsoft.network/publicipaddresses")],
            "AzGovViz ResourcesAll" + (" / ResourcesCostOptimizationAndCleanup" if orphans is not None else ""),
            ["id", "name", "subscriptionId", "location", "sku"] + (["attached"] if orphans is not None else []))
        by_id = {(r.get("id") or "").lower(): r for r in res}
        if orphans is not None:
            disks = [r for r in azgv.table("ResourcesCostOptimizationAndCleanup")
                     if (r.get("type") or "").lower() == "microsoft.compute/disks"]
            put("unattachedDisks", [{"id": d.get("Resource"), "name": (d.get("Resource") or "").rsplit("/", 1)[-1],
                                     "subscriptionId": d.get("subscriptionId"),
                                     "location": (by_id.get((d.get("Resource") or "").lower()) or {}).get("location"),
                                     "sku": (by_id.get((d.get("Resource") or "").lower()) or {}).get("sku_name") or None,
                                     "sizeGb": None} for d in disks],
                "AzGovViz ResourcesCostOptimizationAndCleanup", ["id", "name", "subscriptionId", "location", "sku"])
        else:
            data["unattachedDisks"] = None
            data["errors"]["unattachedDisks"] = "unattached disks: the AzGovViz export has no orphaned-resources CSV"
    else:
        why = ("one row per resource (tags, names) is not part of the AzGovViz HTML report" if counts is not None
               else "the AzGovViz export has no resource list (ResourcesAll CSV)")
        for key in ("tagCoverage", "unattachedDisks"):
            data[key] = None
            data["errors"][key] = why
        if counts is not None:  # workspaces and public IPs by subscription and region, without names
            put("logAnalytics", [{"id": None, "name": None, "subscriptionId": sid, "location": loc, "retentionDays": None,
                                  "sku": None} for sid, t, loc, n in counts
                                 if t == "microsoft.operationalinsights/workspaces" for _ in range(n)],
                counted_from, ["subscriptionId", "location"])
            put("publicIps", [{"id": None, "name": None, "subscriptionId": sid, "location": loc, "sku": None,
                               "attached": None, "ddos": None} for sid, t, loc, n in counts
                              if t == "microsoft.network/publicipaddresses" for _ in range(n)],
                counted_from, ["subscriptionId", "location"])
        else:
            for key in ("logAnalytics", "publicIps"):
                data[key] = None
                data["errors"][key] = why

    # Defender for Cloud
    if azgv.has("MDfCCoverage"):
        put("defenderPlans", [{"subscriptionId": r.get("subscriptionId"), "plan": r.get("plan"),
                               "tier": r.get("pricingTier"), "subPlan": r.get(f"{r.get('plan')}_subPlan") or "",
                               "deprecated": False} for r in azgv.table("MDfCCoverage")], "AzGovViz MDfCCoverage")
    else:
        data["defenderPlans"] = None
        data["errors"]["defenderPlans"] = "Defender for Cloud plans: the AzGovViz export has no MDfCCoverage CSV"
    scores = []
    for sid in sub_ids:
        s = _score((details.get(sid) or {}).get("MDfCScore")) or _score((subs.get(sid) or {}).get("SubscriptionASCSecureScore"))
        if s:
            scores.append({"subscriptionId": sid, "current": s.get("current"), "max": s.get("max"),
                           "percentage": s["percentage"]})
    if scores:
        put("secureScores", scores, "AzGovViz SubscriptionDetails")
    else:
        data["secureScores"] = None
        data["errors"]["secureScores"] = "Defender for Cloud secure scores: not in this AzGovViz export"

    # storage settings (AzGovViz storage account access analysis reads them from Resource Manager)
    if azgv.has("StorageAccountAccessAnalysis"):
        rows = []
        for r in azgv.table("StorageAccountAccessAnalysis"):
            sid, rg, name = r.get("SubscriptionId") or "", r.get("resourceGroup") or "", r.get("storageAccount") or ""
            rows.append({"id": f"/subscriptions/{sid}/resourceGroups/{rg}/providers/Microsoft.Storage/storageAccounts/{name}",
                         "name": name, "subscriptionId": sid, "resourceGroup": rg,
                         "location": (r.get("location") or "").lower(), "kind": r.get("kind"),
                         "replication": r.get("skuName"), "httpsOnly": _bool(r.get("supportsHttpsTrafficOnly")),
                         "minTls": r.get("minimumTlsVersion") or None,
                         "allowBlobPublicAccess": _bool(r.get("allowBlobPublicAccess")),
                         "publicNetworkAccess": r.get("publicNetworkAccess") or None,
                         "sharedKey": _bool(r.get("allowSharedKeyAccess")),
                         "defaultAction": r.get("networkAclsdefaultAction") or None})
        put("storageAccounts", rows, "AzGovViz StorageAccountAccessAnalysis")
    else:
        data["storageAccounts"] = None
        data["errors"]["storageAccounts"] = ("storage account settings: the AzGovViz export has no storage account "
                                             "access analysis")

    # facts the AzGovViz HTML report shows (hierarchy settings, activity-log export per subscription)
    if extras.get("hierarchySettings"):
        put("hierarchySettings", extras["hierarchySettings"], "AzGovViz HTML report")
    else:
        missing("hierarchySettings")
    diag = extras.get("subscriptionDiagnostics")
    if diag is not None:
        put("perSubscription", [{"subscriptionId": sid, "budgets": None,
                                 "activityLogDiagnostics": diag.get(sid.lower()) if sid.lower() in diag else None,
                                 "securityContacts": None} for sid in sub_ids],
            "AzGovViz HTML report (subscription diagnostic settings)", ["subscriptionId", "activityLogDiagnostics"])
        data["errors"]["budgets"] = f"budgets per subscription: {NOT_IN_EXPORT}"
    else:
        missing("perSubscription")
    for key in ("resourceGroups", "securityRecommendations", "advisor", "policyStates", "keyVaults",
                "activityLogAlerts", "nsgOpenInbound", "vms", "backupProtected"):
        missing(key)

    # layer probes
    wanted = set(probe_keys or [])

    def counted(types_wanted: Tuple[str, ...]) -> Counter:
        return Counter() if counts is None else _sum(counts, types_wanted)

    if "sov_locations" in wanted and counts is not None:
        by_loc_type: Counter = Counter()
        for _, t, loc, n in counts:
            by_loc_type[(loc, t)] += n
        put("sov_locations", [{"location": l, "type": t, "n": n} for (l, t), n in by_loc_type.items()], counted_from)
    if "sov_special" in wanted and counts is not None:
        put("sov_special", [{"type": t, "n": n, "confidential": None} for t, n in counted(SPECIAL_TYPES).items()],
            counted_from, ["type", "n"])
    if "sov_policyAssignments" in wanted and azgv.has("PolicyAssignments"):
        seen, rows = set(), []
        for r in azgv.table("PolicyAssignments"):
            pid = r.get("PolicyAssignmentId")
            if not pid or pid in seen or not (r.get("Inheritance") or "").startswith("thisScope"):
                continue
            seen.add(pid)
            rows.append({"id": pid, "name": pid.rsplit("/", 1)[-1], "displayName": r.get("PolicyAssignmentDisplayName"),
                         "defId": (r.get("PolicyId") or "").lower(),
                         "mode": r.get("PolicyAssignmentEnforcementMode") or "Default",
                         "scope": _assignment_scope(r),
                         "allowed": _allowed_locations(r.get("PolicyAssignmentParameters") or "")})
        put("sov_policyAssignments", rows, "AzGovViz PolicyAssignments")
    if "ai_accounts" in wanted:
        _ai_accounts(azgv, res, counted(("microsoft.cognitiveservices/accounts",)) if counts is not None else None,
                     put, data)
    if "ai_related" in wanted and counts is not None:
        put("ai_related", [{"type": t, "n": n} for t, n in counted(AI_RELATED_TYPES).items()], counted_from)
    if "mig_projects" in wanted:
        if res is not None:
            put("mig_projects", [{"id": r.get("id"), "name": r.get("name"), "type": (r.get("type") or "").lower(),
                                  "location": (r.get("location") or "").lower(), "publicNetworkAccess": None,
                                  "subscriptionId": r.get("subscriptionId")} for r in res
                                 if (r.get("type") or "").lower() in MIG_PROJECT_TYPES],
                "AzGovViz ResourcesAll", ["id", "name", "type", "location", "subscriptionId"])
        elif counts is not None:
            put("mig_projects", [{"id": None, "name": None, "type": t, "location": loc, "publicNetworkAccess": None,
                                  "subscriptionId": sid} for sid, t, loc, n in counts if t in MIG_PROJECT_TYPES
                                 for _ in range(n)], counted_from, ["type", "location", "subscriptionId"])
    if "mig_estate" in wanted and counts is not None:
        put("mig_estate", [{"type": t, "n": n} for t, n in counted(MIG_ESTATE_TYPES).items()], counted_from)
    for key in wanted:
        if key not in data:
            missing(key)

    data["typeCountMap"] = type_count_map(data) if data.get("typeCounts") is not None else None
    if data["typeCountMap"] is not None:
        # resource groups are not listed: count those that hold resources or are reported empty (a lower bound, so
        # checklist items about resource groups are not taken as not applicable)
        groups = {"/".join((r.get("id") or "").lower().split("/")[:5]) for r in res or [] if "/resourcegroups/" in
                  (r.get("id") or "").lower()}
        groups |= {(r.get("Resource") or "").lower() for r in azgv.table("ResourcesCostOptimizationAndCleanup")
                   if (r.get("type") or "").lower() == "microsoft.resources/subscriptions/resourcegroups"} \
            if azgv.has("ResourcesCostOptimizationAndCleanup") else set()
        n_groups = len(groups - {""}) or (1 if sum(types.values()) else 0) if counts is not None else 0
        data["typeCountMap"]["microsoft.resources/subscriptions/resourcegroups"] = n_groups
    data["durationSec"] = 0
    return data


def _sum(counts: List[Tuple[str, str, str, int]], types: Tuple[str, ...]) -> Counter:
    out: Counter = Counter()
    for _, t, _, n in counts:
        if t in types:
            out[t] += n
    return out


def _ai_accounts(azgv: AzGovVizData, res: Optional[List[Dict[str, str]]], counted: Optional[Counter], put: Any,
                 data: Dict[str, Any]) -> None:
    """AI accounts from the resource list, with network settings where AzGovViz records them: public network access
    (Model Deployment Insights) and private endpoints (PrivateEndpoints CSV). From the HTML report alone the accounts
    are those with model deployments, plus placeholders up to the number of AI accounts the report counts."""
    mdi: Dict[str, Dict[str, str]] = {}
    for r in azgv.table("ModelDeploymentInsights") if azgv.has("ModelDeploymentInsights") else []:
        key = (r.get("AccountId") or "").lower() or (r.get("AccountName") or "").lower()
        mdi.setdefault(key, r)
    pes: Counter = Counter()
    if azgv.has("PrivateEndpoints"):
        for p in azgv.table("PrivateEndpoints"):
            if (p.get("ResourceType") or "").lower() == "microsoft.cognitiveservices/accounts":
                pes[(p.get("ResourceId") or "").lower()] += 1
                pes[(p.get("Resource") or "").lower()] += 1
    fields = ["id", "name", "kind", "location", "sku", "subscriptionId"]
    accounts = []
    if res is not None:
        for r in res:
            if (r.get("type") or "").lower() != "microsoft.cognitiveservices/accounts":
                continue
            rid, name = (r.get("id") or "").lower(), (r.get("name") or "").lower()
            m = mdi.get(rid) or mdi.get(name)
            accounts.append(_account(r.get("id"), r.get("name"), r.get("kind"), r.get("location"), r.get("sku_name"),
                                     r.get("subscriptionId"), m, (pes.get(rid, 0) or pes.get(name, 0))
                                     if azgv.has("PrivateEndpoints") else None))
        listed = {(a["name"] or "").lower() for a in accounts}
        for m in {(r.get("AccountName") or "").lower(): r for r in mdi.values()}.values():
            if (m.get("AccountName") or "").lower() not in listed:  # deployments of an account the list missed
                accounts.append(_account(m.get("AccountId") or None, m.get("AccountName"), m.get("AccountKind"),
                                         m.get("Location"), m.get("AccountSku"), m.get("SubscriptionId"), m,
                                         pes.get((m.get("AccountName") or "").lower(), 0)
                                         if azgv.has("PrivateEndpoints") else None))
        source = "AzGovViz ResourcesAll / ModelDeploymentInsights / PrivateEndpoints"
    elif counted is not None and azgv.has("ModelDeploymentInsights"):
        for m in {(r.get("AccountName") or ""): r for r in mdi.values()}.values():
            accounts.append(_account(None, m.get("AccountName"), m.get("AccountKind"), m.get("Location"),
                                     m.get("AccountSku"), m.get("SubscriptionId"), m,
                                     pes.get((m.get("AccountName") or "").lower(), 0)
                                     if azgv.has("PrivateEndpoints") else None))
        total = sum(counted.values())
        accounts += [_account(None, "(AI account without model deployments)", "unknown", "", "", "", None, None)
                     for _ in range(max(0, total - len(accounts)))]
        fields = ["name", "kind", "location", "sku", "subscriptionId"]
        source = "AzGovViz HTML report (Model Deployment Insights, resource counts)"
    else:
        data["ai_accounts"] = None
        data["errors"]["ai_accounts"] = "AI accounts: the AzGovViz export lists no AI accounts (ResourcesAll CSV)"
        return
    if azgv.has("PrivateEndpoints"):
        fields.append("privateEndpoints")
    if accounts and all(a["publicNetworkAccess"] for a in accounts):
        fields.append("publicNetworkAccess")
    put("ai_accounts", accounts, source, fields)


def _account(rid: Optional[str], name: Optional[str], kind: Optional[str], location: Optional[str],
             sku: Optional[str], sub: Optional[str], mdi: Optional[Dict[str, str]],
             private_endpoints: Optional[int]) -> Dict[str, Any]:
    return {"id": rid, "name": name, "kind": kind, "location": (location or "").lower(), "sku": sku or None,
            "publicNetworkAccess": (mdi or {}).get("PublicNetworkAccess") or None, "defaultAction": None,
            "privateEndpoints": private_endpoints, "disableLocalAuth": None, "keySource": None, "identity": None,
            "restrictOutbound": None, "subscriptionId": sub}


def field_known(inventory: Optional[Dict[str, Any]], key: str, name: str) -> bool:
    """Whether a probe's rows carry a field: always for Resource Graph probes, per `derived[key].fields` for an
    inventory derived from an AzGovViz export."""
    entry = ((inventory or {}).get("derived") or {}).get(key)
    if not entry or "fields" not in entry:
        return True
    return name in entry["fields"]


def is_offline(run_data: Optional[Dict[str, Any]]) -> bool:
    return (run_data or {}).get("mode") == "offline"


# ----------------------------------------------------------------------------------------------
# Evidence coverage of an AzGovViz-only run (report, Word report, brief)
# ----------------------------------------------------------------------------------------------
# (area, AzGovViz tables, inventory probes) - what each design area draws on
AREAS = [
    ("Management groups and subscriptions", ["", "SubscriptionDetails"], ["hierarchySettings"]),
    ("Azure Policy", ["PolicyAssignments", "PolicyDefinitions", "PolicySetDefinitions", "PolicyExemptions"],
     ["policyStates"]),
    ("Identity and access", ["RoleAssignments", "RoleDefinitions", "PIMEligibility", "ClassicAdministrators"], []),
    ("Defender for Cloud", ["MDfCCoverage", "MDfCEmailNotifications"], ["secureScores", "securityRecommendations"]),
    ("Resource inventory, tags and naming", ["ResourcesAll"], ["typeCounts", "tagCoverage", "resourceGroups"]),
    ("Network", ["VirtualNetworks", "VirtualNetworkSubnets", "PrivateEndpoints"], ["nsgOpenInbound"]),
    ("Storage and Key Vault security", ["StorageAccountAccessAnalysis"], ["keyVaults"]),
    ("Logging, monitoring and backup", ["ResourceLocks"], ["logAnalytics", "perSubscription", "activityLogAlerts",
                                                           "backupProtected"]),
    ("Cost management", ["ResourcesCostOptimizationAndCleanup"], ["budgets", "advisor"]),
]
TABLE_LABEL = {
    "": "management-group hierarchy", "SubscriptionDetails": "subscription details",
    "PolicyAssignments": "policy assignments and their compliance", "PolicyDefinitions": "custom policy definitions",
    "PolicySetDefinitions": "custom initiatives", "PolicyExemptions": "policy exemptions",
    "RoleAssignments": "role assignments", "RoleDefinitions": "custom role definitions",
    "PIMEligibility": "PIM eligible assignments", "ClassicAdministrators": "classic administrators",
    "MDfCCoverage": "Defender plans", "MDfCEmailNotifications": "security alert contacts",
    "ResourcesAll": "resource list (types, regions, tags, names)", "VirtualNetworks": "virtual networks and peerings",
    "VirtualNetworkSubnets": "subnets", "PrivateEndpoints": "private endpoints",
    "StorageAccountAccessAnalysis": "storage account settings", "ResourceLocks": "resource locks",
    "ResourcesCostOptimizationAndCleanup": "orphaned resources",
}
PROBE_LABEL = {
    "hierarchySettings": "hierarchy settings", "policyStates": "policy compliance states",
    "secureScores": "secure scores", "typeCounts": "resource counts", "tagCoverage": "resource tags",
    "logAnalytics": "Log Analytics workspaces", "perSubscription": "activity-log export",
    "publicIps": "public IP addresses", "unattachedDisks": "unattached disks", "defenderPlans": "Defender plans",
    "storageAccounts": "storage account settings", "subscriptionCounts": "resources per subscription",
}
TO_COMPLETE = [
    "Run the full assessment with read access. The customer runs the ClearLanding agent (or the engine alone: "
    "azgov-assess run --tenant <tenant-id>) with Reader on the Tenant Root Group and shares the run folder as a zip; "
    "azgov-assess import <run.zip> --intake <your answers> then writes the documents on your side.",
    "Or ask for time-bound read access for yourself (for example a guest account with an eligible Reader assignment "
    "through PIM) and run the assessment directly.",
    "If the customer can only re-run AzGovViz, ask for the whole output folder (the CSV files next to the HTML "
    "report) from AzGovViz 6.7.4 or later: the HTML report alone has no per-resource list, policy exemptions or "
    "classic administrators.",
]


def coverage(run_data: Optional[Dict[str, Any]], inventory: Optional[Dict[str, Any]], azgv_dir: Path,
             checklists: Optional[Dict[str, Any]] = None,
             layers: Optional[Dict[str, Dict[str, Any]]] = None) -> Optional[Dict[str, Any]]:
    """What an AzGovViz-only run could assess, area by area (None for a run with tenant access)."""
    if not is_offline(run_data):
        return None
    azgv = AzGovVizData(azgv_dir) if azgv_dir.exists() else None
    errors = (inventory or {}).get("errors") or {}
    areas = []
    for title, tables, probes in AREAS:
        have: List[str] = []
        lack: List[str] = []
        for t in tables:
            if azgv is None or not azgv.known(t):
                lack.append(TABLE_LABEL.get(t, t))
            elif azgv.has(t):
                have.append(TABLE_LABEL.get(t, t))
        for k in probes:
            if k in errors:
                lack.append("budgets" if k == "budgets" else MISSING.get(k) or PROBE_LABEL.get(k) or k)
            elif (inventory or {}).get(k) is not None and k in PROBE_LABEL and PROBE_LABEL[k] not in have \
                    and not (k in ("typeCounts", "tagCoverage") and azgv is not None and azgv.has("ResourcesAll")):
                have.append(PROBE_LABEL[k])
        status = "assessed" if not lack else ("partial" if have else "not_assessed")
        areas.append({"area": title, "status": status, "evidence": have, "missing": lack})
    items = Counter()
    for cl in (checklists or {}).get("checklists", []):
        for i in cl.get("items", []):
            items["total"] += 1
            items[i.get("status") or "manual"] += 1
            if i.get("assistedBy"):
                items["assisted"] += 1
    layer_rows = []
    for key, res in (layers or {}).items():
        controls = res.get("controls") or []
        layer_rows.append({"key": key, "title": res.get("title") or key, "controls": len(controls),
                           "unknown": sum(1 for c in controls if c.get("status") == "unknown")})
    source = (run_data or {}).get("source") or {}
    return {"source": source, "areas": areas,
            "assessed": sum(1 for a in areas if a["status"] == "assessed"),
            "partial": sum(1 for a in areas if a["status"] == "partial"),
            "notAssessed": sum(1 for a in areas if a["status"] == "not_assessed"),
            "checklists": {"items": items.get("total", 0), "needsAccess": items.get("needs_access", 0),
                           "notApplicable": items.get("not_applicable", 0), "manual": items.get("manual", 0),
                           "assistedByFindings": items.get("assisted", 0)},
            "layers": layer_rows, "toComplete": TO_COMPLETE}


def coverage_sentence(cov: Dict[str, Any]) -> str:
    """One-paragraph summary for the report banner, the Word report and the brief."""
    src = cov.get("source") or {}
    when = (src.get("collectedAt") or "")[:10]
    how = {"html": "the AzGovViz HTML report", "zip": "a zip of the AzGovViz output",
           "folder": "the AzGovViz output folder"}.get(src.get("format") or "", "an AzGovViz export")
    unknown = sum(l["unknown"] for l in cov.get("layers") or [])
    cl = cov.get("checklists") or {}
    parts = [f"Assessed from {how} (AzGovViz {src.get('azGovVizVersion') or '?'}, collected {when or 'on an unknown date'}) "
             "without access to the tenant.",
             f"{cov['assessed']} of {len(cov['areas'])} areas {'is' if cov['assessed'] == 1 else 'are'} fully covered "
             f"by that evidence and {cov['partial']} partly."]
    if cl.get("needsAccess"):
        parts.append(f"{cl['needsAccess']} review-checklist items need tenant access (their Resource Graph queries "
                     "were not run).")
    if unknown:
        parts.append(f"{unknown} layer requirements have no evidence in the export.")
    parts.append("Scores cover the available evidence only, so they can be higher than with full access.")
    return " ".join(parts)

