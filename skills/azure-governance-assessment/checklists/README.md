# Bundled checklists

Azure/review-checklists has no migration checklist, so the plugin ships two in the same JSON schema
(`items`, `categories`, `waf`, `yesno`, `status`, `severities`, `metadata`):

| File | Checklist key | Items | With a Resource Graph query |
|------|---------------|-------|-----------------------------|
| `azure_migrate_checklist.en.json` | `azure_migrate` | 35 | 11 |
| `dr_migrate_checklist.en.json` | `dr_migrate` | 17 | 2 |

* **Azure Migrate (Azure Catalyst) Readiness Review** - plan and prepare, discover and assess, migrate (replication,
  testing, cutover, Azure Local target), post-migration. Built from the Azure Migrate documentation and the Cloud
  Adoption Framework migration guidance. Azure Migrate was renamed Azure Catalyst in November 2026; projects, roles
  and resource types keep their names.
* **Dr Migrate Readiness Review** - the planning lifecycle of Dr Migrate (Altra): deployment and data, application
  mapping, goals and 6R treatments, business case and waves, and the handover to Azure Migrate for execution. Built
  from the Dr Migrate documentation (docs.altra.cloud). Most items are manual: Dr Migrate is not visible in Azure
  Resource Manager.

`azgov-assess checklists` evaluates them like the upstream checklists (`--checklists azure_migrate,dr_migrate`, or the
migration layer adds them). Queries follow the review-checklists convention: a `compliant` column per resource, or a
single tenant-level `compliant` row for "is it in place" checks.

Item IDs (`MIG-A01.01`, `DRM-B02.02`) and GUIDs are stable: GUIDs are UUIDv5 values of the checklist key and item
ID, so edits keep them. Keep the files valid for the review-checklists tooling (for example
`scripts/verify_checklist.py` and `scripts/update_excel_openpyxl.py` in Azure/review-checklists) if you edit them.
