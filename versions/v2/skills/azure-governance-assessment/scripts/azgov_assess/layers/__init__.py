"""Assessment layers on top of the governance analysis: sovereignty readiness, AI security risks, migration readiness.

A layer is a module in this package with

* ``KEY`` / ``TITLE``              - identifier (``sovereignty``, ``ai_security``, ``migration``) and display name
* ``PROBES``                       - extra Resource Graph queries {inventory key: KQL}; the inventory stage stores the
                                     rows in inventory.json under the same key (``None`` when the probe failed, with
                                     the error in ``inventory["errors"][key]``). Keys carry the layer prefix
                                     (``sov_``, ``ai_``, ``mig_``) so they never collide with the base inventory.
* ``ARM_PROBES`` (optional)        - tenant-level ARM GETs {inventory key: (path with ``{tenantId}``, api-version)}
* ``CHECKLISTS``                   - review-checklist keys the layer evaluates; they are added to the run when the layer
                                     is on and are scored in the layer, not in the nine design-area scores
* ``evaluate(ctx) -> dict``        - the layer result (schema below); must never raise for missing evidence

Layer result (``analysis/layers.json`` holds one per enabled layer)::

    {"key", "title", "summary", "score" (0-100 or None), "status": "assessed|partial|not_assessed|error",
     "groups": [{"key", "title", "description", "score", "counts", "selected"}],
     "controls": [{"id", "group", "title", "requirement", "status", "severity", "evidence", "evidenceTable",
                   "action", "effort", "workstream", "phase", "dependsOn", "relatedFindings",
                   "relatedChecklistItems", "references", "frameworks"}],
     "actions": [{"order", "title", "detail", "controls", "group", "phase", "effort"}],
     "extra": {...}, "notes": [...], "references": [...]}

Control status: ``met`` (evidence shows the requirement is satisfied), ``partial``, ``gap`` (evidence shows it is not),
``unknown`` (the evidence could not be read), ``manual`` (not visible in the Azure control plane - interview or
document review), ``not_applicable``. Scores count met 1, partial 0.5, gap 0, weighted high 3 / medium 2 / low 1.
"""

from __future__ import annotations

import importlib
import traceback
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .. import util

LAYER_ORDER = ["sovereignty", "ai_security", "migration"]
CONTROL_STATUSES = ["met", "partial", "gap", "unknown", "manual", "not_applicable"]
STATUS_LABEL = {"met": "Met", "partial": "Partially met", "gap": "Gap", "unknown": "Not assessed (no evidence)",
                "manual": "Manual review", "not_applicable": "Not applicable"}
STATUS_CREDIT = {"met": 1.0, "partial": 0.5, "gap": 0.0}
SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}
EFFORTS = ("low", "medium", "high")
PHASES = ("now", "next", "later")


@dataclass
class LayerContext:
    tenant: Dict[str, Any]
    inventory: Dict[str, Any]
    azgv: Any                                   # azgovviz.AzGovVizData or None (AzGovViz not run)
    findings: List[Dict[str, Any]]
    checklists: Optional[Dict[str, Any]]        # checklists/results.json (items carry status/counts/resources)
    intake: Dict[str, Any]                      # normalised intake (intake.normalize): every key present
    facts: Dict[str, Any] = field(default_factory=dict)

    def inv(self, key: str) -> Optional[Any]:
        """Rows of an inventory probe: None when it failed or was not collected (unknown), [] when nothing matched."""
        return (self.inventory or {}).get(key)

    def inv_error(self, key: str) -> Optional[str]:
        return ((self.inventory or {}).get("errors") or {}).get(key)

    def known(self, key: str, *names: str) -> bool:
        """Whether the rows of a probe carry these fields. Always for Resource Graph probes; an inventory derived from
        an AzGovViz export (AzGovViz-only run) fills only some fields of some probes."""
        from ..offline import field_known
        return all(field_known(self.inventory, key, n) for n in names)

    @property
    def offline(self) -> bool:
        return (self.inventory or {}).get("source") == "azgovviz"

    def table(self, suffix: str) -> Optional[List[Dict[str, str]]]:
        """An AzGovViz CSV as rows; None when AzGovViz did not run or did not write that CSV."""
        if self.azgv is None or not self.azgv.has(suffix):
            return None
        return self.azgv.table(suffix)

    def finding(self, fid: str) -> Optional[Dict[str, Any]]:
        return next((f for f in self.findings if f.get("id") == fid), None)

    def checklist(self, key: str) -> Optional[Dict[str, Any]]:
        return next((c for c in (self.checklists or {}).get("checklists", []) if c.get("key") == key), None)

    def checklist_items(self, *keys: str) -> List[Tuple[str, Dict[str, Any]]]:
        """(checklist key, item) for the given checklists (all evaluated checklists when no key is given)."""
        out = []
        for c in (self.checklists or {}).get("checklists", []):
            if not keys or c.get("key") in keys:
                out.extend((c["key"], i) for i in c.get("items", []))
        return out


def modules(keys: Optional[Iterable[str]] = None, strict: bool = True) -> List[Any]:
    """Layer modules in report order (only the requested keys when given). With strict=False a layer that cannot be
    imported is skipped with a warning (the analysis then reports it as failed instead of stopping)."""
    wanted = list(keys) if keys is not None else LAYER_ORDER
    out = []
    for key in LAYER_ORDER:
        if key not in wanted:
            continue
        try:
            out.append(importlib.import_module(f"{__name__}.{key}"))
        except Exception as exc:
            if strict:
                raise
            util.warn(f"layer {key} could not be loaded: {type(exc).__name__}: {exc}")
    return out


def probes(keys: Optional[Iterable[str]] = None) -> Dict[str, str]:
    merged: Dict[str, str] = {}
    for mod in modules(keys, strict=False):
        merged.update(getattr(mod, "PROBES", {}) or {})
    return merged


def arm_probes(keys: Optional[Iterable[str]] = None) -> Dict[str, Tuple[str, str]]:
    merged: Dict[str, Tuple[str, str]] = {}
    for mod in modules(keys, strict=False):
        merged.update(getattr(mod, "ARM_PROBES", {}) or {})
    return merged


def required_checklists(keys: Optional[Iterable[str]] = None) -> List[str]:
    out: List[str] = []
    for mod in modules(keys, strict=False):
        out.extend(k for k in getattr(mod, "CHECKLISTS", []) or [] if k not in out)
    return out


def checklist_owners() -> Dict[str, str]:
    """checklist key -> layer key for checklists that belong to a layer (scored there, not in the design areas)."""
    out: Dict[str, str] = {}
    for mod in modules(LAYER_ORDER, strict=False):
        for k in getattr(mod, "CHECKLISTS", []) or []:
            out.setdefault(k, mod.KEY)
    return out


def counts(controls: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    out = {s: 0 for s in CONTROL_STATUSES}
    for c in controls:
        if c.get("status") in out:
            out[c["status"]] += 1
    return out


def score(controls: Iterable[Dict[str, Any]]) -> Optional[float]:
    """Severity-weighted share of met requirements (None when nothing could be assessed)."""
    total = got = 0.0
    for c in controls:
        credit = STATUS_CREDIT.get(c.get("status"))
        if credit is None:
            continue
        w = SEVERITY_WEIGHT.get((c.get("severity") or "medium").lower(), 2)
        total += w
        got += w * credit
    return round(100 * got / total, 1) if total else None


def run_layers(ctx: LayerContext, keys: Iterable[str]) -> Dict[str, Dict[str, Any]]:
    """Evaluate the enabled layers; a failing layer is reported, never fatal."""
    results: Dict[str, Dict[str, Any]] = {}
    keys = list(keys)
    loaded = {m.KEY: m for m in modules(keys, strict=False)}
    for key in [k for k in LAYER_ORDER if k in keys]:
        mod = loaded.get(key)
        try:
            if mod is None:
                raise ImportError(f"layer module '{key}' could not be loaded")
            res = mod.evaluate(ctx)
        except Exception as exc:  # one broken layer must not sink the report
            util.warn(f"layer {key} failed: {exc}")
            res = {"key": key, "title": getattr(mod, "TITLE", key), "status": "error", "score": None,
                   "controls": [], "groups": [], "actions": [],
                   "summary": f"This layer could not be evaluated ({type(exc).__name__}: {exc}).",
                   "error": traceback.format_exc(limit=4)}
        res.setdefault("key", key)
        res.setdefault("title", getattr(mod, "TITLE", key))
        res.setdefault("controls", [])
        res.setdefault("groups", [])
        res.setdefault("actions", [])
        res.setdefault("notes", [])
        res["counts"] = counts(res["controls"])
        results[mod.KEY] = res
    return results
