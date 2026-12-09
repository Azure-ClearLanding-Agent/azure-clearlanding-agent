"""The AzGovViz HTML report as a data source, for imports (see ``offline``).

AzGovViz writes most of its data twice: as CSV files and inside the HTML report - plain HTML tables for the summaries
and dictionary-encoded AG Grid data for the large tables (role and policy assignments, model deployments). Two uses:

* ``write_extras(report, dest)`` - facts AzGovViz shows only in the report (management-group hierarchy settings,
  subscription diagnostic settings, resource counts per subscription), saved as ``azgovviz-html.json`` next to the CSV
  files of any import that includes the report;
* ``rebuild_csvs(report, dest, prefix)`` - when an export holds only the HTML report: the AzGovViz CSV files the
  analyzers read, rebuilt from the report with the CSV column names. Tables the report does not contain (for example
  one row per resource) are listed as ``unavailable`` in ``azgovviz-html.json``, so analyzers do not read their absence
  as "none found".
"""

from __future__ import annotations

import csv
import html as _html
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import util

EXTRAS_FILE = "azgovviz-html.json"

_TABLE = re.compile(r'<table id="([^"]+)"[^>]*>(.*?)</table>', re.S)
_ROW = re.compile(r"<tr[^>]*>(.*?)</tr>", re.S)
_TH = re.compile(r"<th[^>]*>(.*?)</th>", re.S)
_TD = re.compile(r"<td[^>]*>(.*?)</td>", re.S)
_TAG = re.compile(r"<[^>]+>")
_SUB_SUFFIX = re.compile(r"_([0-9a-f]{8}_[0-9a-f]{4}_[0-9a-f]{4}_[0-9a-f]{4}_[0-9a-f]{12})$", re.I)

# AzGovViz CSV tables the report cannot provide; when the export holds only the report they are unknown, not empty
NOT_IN_REPORT = ["ResourcesAll", "ClassicAdministrators", "PolicyExemptions", "ALZPolicyVersionChecker", "Consumption",
                 "VirtualNetworkPeerings", "RoleDefinitions", "ResourceProviders", "SubscriptionsFeatures",
                 "UserAssignedIdentities4Resources", "ResourceFluctuation", "AdvisorScores", "DailySummary"]


def _text(fragment: str) -> str:
    return re.sub(r"\s+", " ", _html.unescape(_TAG.sub(" ", fragment or ""))).strip()


def _camel(header: str) -> str:
    """'Allow Blob Public Access' -> 'allowBlobPublicAccess' (the CSV spelling of most HTML headers)."""
    joined = re.sub(r"[^A-Za-z0-9]", "", header)
    return joined[:1].lower() + joined[1:]


def _int(value: Any) -> int:
    m = re.match(r"\s*(\d+)", str(value or ""))
    return int(m.group(1)) if m else 0


class Report:
    """Tables and grid data of one AzGovViz HTML report."""

    def __init__(self, path: Path):
        self.path = path
        self.html = path.read_text(encoding="utf-8", errors="replace")
        self._tables: Optional[Dict[str, Tuple[List[str], List[List[str]]]]] = None
        self._plain: Optional[str] = None

    @property
    def plain(self) -> str:
        if self._plain is None:
            self._plain = _text(re.sub(r"<script.*?</script>", " ", self.html, flags=re.S))
        return self._plain

    def tables(self) -> Dict[str, Tuple[List[str], List[List[str]]]]:
        if self._tables is None:
            out: Dict[str, Tuple[List[str], List[List[str]]]] = {}
            for m in _TABLE.finditer(self.html):
                heads = [_text(x) for x in _TH.findall(m.group(2))]
                rows = [cells for cells in ([_text(c) for c in _TD.findall(tr)] for tr in _ROW.findall(m.group(2)))
                        if cells]
                out[m.group(1)] = (heads, rows)
            self._tables = out
        return self._tables

    def table(self, table_id: str) -> Optional[List[Dict[str, str]]]:
        found = self.tables().get(table_id)
        if found is None:
            return None
        heads, rows = found
        return [dict(zip(heads, r)) for r in rows]

    def grid(self, grid_id: str) -> Optional[List[Dict[str, str]]]:
        """Rows of an AG Grid table: `rowData4<id> = agvExpandDictionaries({rows, dictionaries, fragments, columns})`,
        where a row holds, per column, an index into that column's dictionary of values."""
        marker = f"rowData4{grid_id} = agvExpandDictionaries("
        start = self.html.find(marker)
        if start < 0:
            return None
        obj = self.html[start + len(marker): _matching(self.html, start + len(marker))]
        try:
            rows, dictionaries, columns = _array(obj, "rows"), _array(obj, "dictionaries"), _array(obj, "columns")
        except (ValueError, AttributeError):
            return None
        fragments = _array(obj, "fragments") if re.search(r"\bfragments\s*:", obj) else []

        def expand(value: str) -> str:
            return re.sub("[\ue000-\ue0ff]", lambda m: fragments[ord(m.group(0)) - 0xE000]
                          if ord(m.group(0)) - 0xE000 < len(fragments) else m.group(0), value)
        values = [[_text(expand(str(v))) for v in d] for d in dictionaries]
        out = []
        for r in rows:
            out.append({c: (values[i][r[i]] if i < len(values) and r[i] < len(values[i]) else "")
                        for i, c in enumerate(columns)})
        return out

    def subscription_ids(self) -> set:
        return {(r.get("SubscriptionId") or "").lower() for r in self.table("TenantSummary_subs") or []} - {""}

    def subscription_of(self, table_id: str) -> Optional[str]:
        """The subscription a ScopeInsights table belongs to (management groups - the Tenant Root Group's ID is a
        GUID too - have their own tables and are not subscriptions)."""
        m = _SUB_SUFFIX.search(table_id) if table_id.startswith("ScopeInsights_") else None
        sid = m.group(1).replace("_", "-").lower() if m else None
        return sid if sid and sid in self.subscription_ids() else None

    def subscriptions_with_insights(self) -> set:
        """Subscriptions that have a ScopeInsights section (AzGovViz skips it with -NoScopeInsights)."""
        return {sid for sid in (self.subscription_of(tid) for tid in self.tables()) if sid}


def _matching(text: str, start: int) -> int:
    """Index of the bracket closing the object/array that opens at or after `start` (strings are skipped)."""
    depth, i, in_str = 0, start, False
    while i < len(text):
        c = text[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c in "{[(":
            depth += 1
        elif c in "}])":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


def _array(obj: str, key: str) -> List[Any]:
    m = re.search(rf"\b{key}\s*:\s*\[", obj)
    if not m:
        raise ValueError(f"no {key} array")
    begin = m.end() - 1
    return json.loads(obj[begin:_matching(obj, begin)])


# ----------------------------------------------------------------------------------------------
# Facts only the report shows
# ----------------------------------------------------------------------------------------------
def hierarchy_settings(rep: Report) -> Optional[Dict[str, Any]]:
    default = re.search(r"Default Management Group Id:\s*'\s*([^']+?)\s*'", rep.plain)
    auth = re.search(r"Require authorization for Management Group creation:\s*'\s*(\w+)\s*'", rep.plain)
    if not default and not auth:
        return None
    return {"defaultManagementGroup": default.group(1) if default else None,
            "requireAuthorizationForGroupCreation": (auth.group(1).lower() == "true") if auth else None}


def subscription_diagnostics(rep: Report) -> Optional[Dict[str, List[Dict[str, Any]]]]:
    """Diagnostic settings (activity-log export) per subscription, from the ScopeInsights tables; a subscription with
    a ScopeInsights section but no diagnostics table has none. None when the report has no ScopeInsights."""
    subs = rep.subscriptions_with_insights()
    if not subs:
        return None
    out: Dict[str, List[Dict[str, Any]]] = {s: [] for s in subs}
    for tid, (heads, rows) in rep.tables().items():
        sid = rep.subscription_of(tid) if tid.startswith("ScopeInsights_DiagnosticsSub_") else None
        if not sid:
            continue
        cats = heads[3:]
        for r in rows:
            row = dict(zip(heads, r))
            target, target_id = (row.get("Target") or "").upper(), row.get("Target Id") or ""
            out.setdefault(sid, []).append({
                "name": row.get("Diagnostic setting"), "workspace": target_id if target == "LA" else None,
                "storage": target_id if target == "SA" else None, "eventHub": target_id if target == "EH" else None,
                "categories": [c for c in cats if (row.get(c) or "").lower() == "true"]})
    return out


def resource_counts(rep: Report) -> Optional[List[Dict[str, Any]]]:
    """Resources by subscription, type and region (ScopeInsights), else by type and region for the whole scope."""
    out: List[Dict[str, Any]] = []
    for tid, (heads, rows) in rep.tables().items():
        sid = rep.subscription_of(tid) if tid.startswith("ScopeInsights_Resources_") else None
        if sid:
            for r in rows:
                row = dict(zip(heads, r))
                out.append({"subscriptionId": sid, "type": (row.get("ResourceType") or "").lower(),
                            "location": (row.get("Location") or "").lower(), "n": _int(row.get("Count"))})
    if out:
        return out
    rows = rep.table("TenantSummary_resourcesByLocation")
    if rows is None:
        return None
    return [{"subscriptionId": "", "type": (r.get("ResourceType") or "").lower(),
             "location": (r.get("Location") or "").lower(), "n": _int(r.get("Resource Count"))} for r in rows]


def write_extras(rep: Report, dest: Path, rebuilt: Optional[List[str]] = None,
                 unavailable: Optional[List[str]] = None) -> Dict[str, Any]:
    extras = {"report": rep.path.name, "hierarchySettings": hierarchy_settings(rep),
              "subscriptionDiagnostics": subscription_diagnostics(rep), "resourceCounts": resource_counts(rep),
              "rebuilt": rebuilt or [], "unavailable": unavailable or []}
    util.write_json(dest / EXTRAS_FILE, extras)
    return extras


def load_extras(azgv_dir: Path) -> Dict[str, Any]:
    return util.read_json(azgv_dir / EXTRAS_FILE, {}) or {}


# ----------------------------------------------------------------------------------------------
# CSV files rebuilt from the report (HTML-only exports)
# ----------------------------------------------------------------------------------------------
def rebuild_csvs(html_path: Path, dest: Path, prefix: str) -> List[str]:
    """Write the AzGovViz CSV files the report allows (``<prefix>_<Suffix>.csv``, the base hierarchy CSV as
    ``<prefix>.csv``); returns the suffixes written ('' for the base CSV)."""
    rep = Report(html_path)
    written: List[str] = []

    def write(suffix: str, rows: Optional[List[Dict[str, Any]]], columns: Optional[List[str]] = None) -> None:
        if rows is None:
            return
        cols = columns or list(dict.fromkeys(k for r in rows for k in r))
        name = f"{prefix}{'_' + suffix if suffix else ''}.csv"
        with open(dest / name, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, delimiter=";", quoting=csv.QUOTE_ALL)
            w.writerow(cols)
            for r in rows:
                w.writerow([r.get(c, "") for c in cols])
        written.append(suffix)

    subs = rep.table("TenantSummary_subs") or []
    sub_id = {r.get("Subscription"): r.get("SubscriptionId") for r in subs}
    write("", _hierarchy(rep, subs))
    write("SubscriptionDetails", [{
        "Subscription": r.get("Subscription"), "SubscriptionId": r.get("SubscriptionId"), "QuotaId": r.get("QuotaId"),
        "ManagementGroupPath": r.get("Management Group Path"), "Tags": r.get("Tags"), "MDfCScore": r.get("MDfC Score"),
        "MDfCEmailNotificationsState": r.get("MDfC 'Email notifications' state"),
        "MDfCEmailNotificationsSeverity": r.get("MDfC 'Email notifications' severity"),
        "MDfCEmailNotificationsRoles": r.get("MDfC 'Email notifications' roles"),
        "MDfCEmailNotificationsEmails": r.get("MDfC 'Email notifications' emails"),
        "AdvisorScore": r.get("Advisor score")} for r in subs] if subs else None)
    write("MDfCEmailNotifications", [{
        "subscriptionId": r.get("SubscriptionId"), "subscriptionName": r.get("Subscription"),
        "alertNotificationsState": r.get("MDfC 'Email notifications' state"),
        "alertNotificationsminimalSeverity": r.get("MDfC 'Email notifications' severity"),
        "roles": r.get("MDfC 'Email notifications' roles"), "emails": r.get("MDfC 'Email notifications' emails")}
        for r in subs if r.get("MDfC 'Email notifications' state")] if subs else None)
    plans = rep.table("TenantSummary_DefenderPlansBySubscription")
    if plans is not None:
        fixed = ("Subscription", "SubscriptionId", "Subscription MG path")
        write("MDfCCoverage", [{"plan": plan, "subscriptionId": r.get("SubscriptionId"),
                                "subscriptionName": r.get("Subscription"),
                                "subscriptionMgPath": r.get("Subscription MG path"), "pricingTier": tier}
                               for r in plans for plan, tier in r.items() if plan not in fixed and tier])
    write("RoleAssignments", rep.grid("TenantSummary_roleAssignmentsAll"))
    write("PolicyAssignments", rep.grid("TenantSummary_policyAssignmentsAll"))
    write("ModelDeploymentInsights", _deployments(rep.grid("TenantSummary_ModelDeploymentInsights_Accounts"), sub_id))
    write("StorageAccountAccessAnalysis", _renamed(
        rep.table("TenantSummary_StorageAccountAccessAnalysis"),
        {"Subscription": "SubscriptionName", "Subscription MGPath": "subscriptionMGPath",
         "Used Capacity (GB)": "usedCapacity"}, sub_id, "SubscriptionId"))
    write("VirtualNetworks", _renamed(rep.table("TenantSummary_VNets"), {
        "Subscription Name": "SubscriptionName", "Subscription": "Subscription", "MGPath": "MGPath",
        "VNet Resource Group": "VNetResourceGroup", "Address Prefixes": "AddressSpaceAddressPrefixes",
        "DNS Servers": "DhcpoptionsDnsservers", "Subnets": "SubnetsCount", "Subnets with NSG": "SubnetsWithNSGCount",
        "Subnets with RouteTable": "SubnetsWithRouteTableCount", "Subnets with Delegation": "SubnetsWithDelegationsCount",
        "Private Endpoints": "PrivateEndpointsCount", "Subnets with Private Endpoints": "SubnetsWithPrivateEndPointsCount",
        "Connected device": "ConnectedDevices", "Subnets with connected device": "SubnetsWithConnectedDevicesCount",
        "DDoS": "DdosProtection", "Peerings Count": "PeeringsCount", "VNet": "VNet", "Location": "Location"}))
    write("VirtualNetworkSubnets", _subnets(rep.table("TenantSummary_Subnets")))
    write("PrivateEndpoints", _renamed(rep.table("TenantSummary_PrivateEndpoints"), {}, keep_case=True))
    locks = rep.table("TenantSummary_ResourceLocks")
    if locks is not None:  # the report summarises locks per scope type ('2 of 30 Subscriptions')
        write("ResourceLocks", [{"ScopeType": r.get("Lock scope"), "Lock": r.get("Lock type"), "Id": "",
                                 "SubscriptionName": "", "MGPath": ""}
                                for r in locks for _ in range(_int(r.get("presence")))],
              ["SubscriptionId", "SubscriptionName", "MGPath", "ScopeType", "Lock", "Id", "ResourceType"])
    orphans = rep.table("TenantSummary_orphanedResources")
    if orphans is not None:  # counts per resource type, not the resources
        write("ResourcesCostOptimizationAndCleanup",
              [{"type": r.get("ResourceType"), "subscriptionId": "", "Resource": "", "Intent": r.get("Intent")}
               for r in orphans for _ in range(_int(r.get("Resource count")))],
              ["type", "subscriptionId", "Resource", "Intent"])
    policies = rep.table("TenantSummary_customPolicies")
    if policies is not None:
        write("PolicyDefinitions", [{"Type": "Custom", "Scope": r.get("Scope"), "ScopeId": r.get("Scope Id"),
                                     "PolicyDisplayName": r.get("Policy DisplayName"), "PolicyDefinitionId": r.get("PolicyId"),
                                     "Category": r.get("Category"), "UniqueAssignmentsCount": _int(r.get("Unique assignments")),
                                     "UsedInPolicySetsCount": _int(r.get("Used in PolicySets"))} for r in policies])
    sets = rep.table("TenantSummary_customPolicySets")
    if sets is not None:
        write("PolicySetDefinitions", [{"Type": "Custom", "Scope": r.get("Scope"), "ScopeId": r.get("ScopeId"),
                                        "PolicySetDisplayName": r.get("PolicySet DisplayName"),
                                        "PolicySetDefinitionId": r.get("PolicySetId"), "Category": r.get("Category"),
                                        "UniqueAssignmentsCount": _int(r.get("Unique assignments"))} for r in sets])
    parity = rep.table("TenantSummary_PolicyCustomBuiltInParity")
    if parity is not None:
        write("PolicyCustomBuiltInParity", parity)

    unavailable = [s for s in NOT_IN_REPORT if s not in written]
    # empty sections the report states in words: known to be empty rather than unknown
    if "PIMEligibility" not in written and not re.search(r"\bNo PIM Eligibility\b", rep.plain):
        unavailable.append("PIMEligibility")
    if "PolicyRemediation" not in written and not re.search(r"\bNo Policies to remediate\b", rep.plain):
        unavailable.append("PolicyRemediation")
    if re.search(r"\b0 Custom Role definitions \(Tenant wide\)", rep.plain):
        # no custom roles: an empty role-definition table (the built-in roles the CSV would also list are not needed)
        write("RoleDefinitions", [], ["Name", "Id", "Type", "AssignmentsCount", "AssignableScopesCount",
                                      "RoleAssWriteCapable", "Actions"])
        unavailable.remove("RoleDefinitions")
    for suffix in ("ResourceLocks", "ResourcesCostOptimizationAndCleanup", "StorageAccountAccessAnalysis",
                   "VirtualNetworks", "VirtualNetworkSubnets", "PrivateEndpoints", "MDfCCoverage",
                   "ModelDeploymentInsights", "PolicyDefinitions", "PolicySetDefinitions"):
        if suffix not in written and suffix not in unavailable:
            unavailable.append(suffix)
    write_extras(rep, dest, rebuilt=written, unavailable=unavailable)
    return written


def _hierarchy(rep: Report, subs: List[Dict[str, str]]) -> Optional[List[Dict[str, Any]]]:
    """Base CSV rows (one per management group, one per subscription) from the management-group and subscription
    tables; AzGovViz lists only enabled subscriptions."""
    mgs = rep.table("TenantSummary_ManagementGroups")
    if not mgs:
        return None
    by_id: Dict[str, Dict[str, Any]] = {}
    for r in mgs:
        path = [p for p in (r.get("Path") or "").split("/") if p]
        level = _int(r.get("Level"))
        parent = path[-2] if len(path) > 1 else ("TenantRoot" if level == 0 else "")
        by_id[r.get("ManagementGroup Id") or ""] = {"level": level, "mgName": r.get("ManagementGroup"),
                                                    "mgId": r.get("ManagementGroup Id"), "mgParentId": parent}
    for row in by_id.values():
        parent = by_id.get(row["mgParentId"])
        row["mgParentName"] = parent["mgName"] if parent else ("TenantRoot" if row["mgParentId"] == "TenantRoot" else "")
    rows: List[Dict[str, Any]] = list(by_id.values())
    for s in subs:
        path = [p for p in (s.get("Management Group Path") or "").split("/") if p]
        mg = by_id.get(path[-1] if path else "") or {}
        tags = s.get("Tags") or ""
        rows.append({**mg, "Subscription": s.get("Subscription"), "SubscriptionId": s.get("SubscriptionId"),
                     "SubscriptionQuotaId": s.get("QuotaId"), "SubscriptionState": "Enabled",
                     "SubscriptionASCSecureScore": s.get("MDfC Score"), "SubscriptionTags": tags,
                     "SubscriptionTagsCount": len(re.findall(r"'[^']*'\s*:\s*'", tags))})
    return rows


def _renamed(rows: Optional[List[Dict[str, str]]], names: Dict[str, str], sub_id: Optional[Dict[str, str]] = None,
             sub_column: str = "", keep_case: bool = False) -> Optional[List[Dict[str, str]]]:
    """HTML headers -> CSV columns: explicit names first, else the header without spaces (camelCase unless
    keep_case). Optionally adds the subscription ID looked up by subscription name."""
    if rows is None:
        return None
    out = []
    for r in rows:
        row = {names.get(k) or (re.sub(r"[^A-Za-z0-9]", "", k) if keep_case else _camel(k)): v for k, v in r.items()}
        if sub_id is not None and sub_column:
            row[sub_column] = sub_id.get(row.get("SubscriptionName") or "", "")
        out.append(row)
    return out


def _subnets(rows: Optional[List[Dict[str, str]]]) -> Optional[List[Dict[str, Any]]]:
    if rows is None:
        return None
    out = []
    for r in rows:
        used = util.to_float((r.get("Used IP addresses %") or "").replace("%", "").strip())
        out.append({"SubscriptionName": r.get("Subscription Name"), "Subscription": r.get("Subscription"),
                    "MGPath": r.get("MGPath"), "VNet": r.get("VNet"), "VNetResourceGroup": r.get("VNet Resource Group"),
                    "Location": r.get("Location"), "SubnetName": r.get("Name"), "SubnetId": r.get("Id"),
                    "SubnetPrefix": f"{r.get('Subnet')}/{r.get('Prefix')}" if r.get("Subnet") else "",
                    "Range": r.get("Range"), "ConnectedDevices": r.get("Connected devices"),
                    "AvailableIPAddresses": r.get("Free IP addresses"),
                    "UsedIPAddressesPercent": r.get("Used IP addresses %"),
                    # AzGovViz's default threshold (-NetworkSubnetIPAddressUsageCriticalPercentage 80)
                    "SubnetIPAddressUsageCritical": "true" if used is not None and used >= 80 else "false",
                    "ServiceEndpoints": r.get("Service Endpoints"), "Delegation": r.get("Delegation"),
                    "NetworkSecurityGroup": r.get("NSG"), "RouteTable": r.get("Route Table"),
                    "NatGateway": r.get("Nat Gateway"), "PrivateEndpoints": r.get("Private Endpoints")})
    return out


def _deployments(rows: Optional[List[Dict[str, str]]], sub_id: Dict[str, str]) -> Optional[List[Dict[str, Any]]]:
    """Model Deployment Insights per account and model -> one row per deployment (the CSV shape)."""
    if rows is None:
        return None
    out = []
    for r in rows:
        names = [n.strip() for n in (r.get("DeploymentNames") or "").split(",") if n.strip()] or [""]
        skus = [n.strip() for n in (r.get("DeploymentSkus") or "").split(",") if n.strip()]
        for i, name in enumerate(names):
            out.append({"SubscriptionId": sub_id.get(r.get("SubscriptionName") or "", ""),
                        "SubscriptionName": r.get("SubscriptionName"), "ResourceGroup": r.get("ResourceGroup"),
                        "AccountId": "", "AccountName": r.get("AccountName"), "AccountKind": r.get("AccountKind"),
                        "AccountSku": r.get("AccountSku"), "Location": r.get("Location"),
                        "PublicNetworkAccess": r.get("PublicNetworkAccess"), "DeploymentName": name,
                        "DeploymentSku": skus[i] if i < len(skus) else (skus[0] if skus else ""),
                        "ModelFormat": r.get("ModelFormat"), "ModelName": r.get("ModelName"),
                        "ModelVersion": r.get("ModelVersion"), "MetricsStatus": r.get("MetricsStatus"),
                        # the report sums the metrics per account and model: keep them on its first deployment
                        "Requests": r.get("Requests") if i == 0 else "0",
                        "Requests429": r.get("Requests429") if i == 0 else "0"})
    return out
