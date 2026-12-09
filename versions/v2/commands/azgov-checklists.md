---
description: Evaluate Azure review checklists (ALZ, WAF, APRL, AI Landing Zone, Azure Migrate, Dr Migrate...) with Azure Resource Graph - no PowerShell needed
argument-hint: "[tenant-id] [--checklists alz,waf,aprl,aks] [--subscriptions id1,id2] [--formats docx,pdf,html]"
---

Use the `azure-review-checklists` skill to evaluate Azure/review-checklists items (and the plugin's Azure Migrate /
Dr Migrate checklists) against the tenant with Azure Resource Graph and produce the Word, PDF and HTML report
(Resource-Graph-only mode, AzGovViz is skipped).

Arguments from the user (may be empty): $ARGUMENTS

Ask for the tenant if it is missing and which output formats the user wants (default Word, PDF and HTML), run the
evaluation, then summarise the checklist scores, the High-severity non-compliant items and the document paths.
