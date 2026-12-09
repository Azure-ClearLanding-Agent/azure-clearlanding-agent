---
description: Assess a tenant without access to it - from an existing AzGovViz export (output folder, zip or HTML report) or from a run folder the customer collected - and deliver the Word, PDF and HTML documents
argument-hint: "<AzGovViz output folder | .zip | AzGovViz_*.html | run folder or .zip> [--intake intake.json] [--tenant-name name]"
---

Use the `azure-governance-assessment` skill ("No access to the tenant" section) to assess from what the customer
shared, without signing in to Azure.

Arguments from the user (may be empty): $ARGUMENTS

1. If no path is given, ask for it: the AzGovViz output folder (best: the CSV files next to the HTML report), a zip
   of it, the AzGovViz HTML report alone, or a run folder / zip that the customer produced with `azgov-assess run`.
2. Unless an `--intake` file was given, run the questionnaire first (skill Step 1) and record it with `intake`.
3. Run `scripts/azgov-assess import <path> --intake intake.json` (add `--tenant-name` when the export does not show
   the tenant's name). No sign-in, no Azure calls.
4. Write the AI analysis (skill Step 5) from the brief. Follow its "Evidence coverage" section: describe what the
   export shows, name the areas it does not cover as not assessed (never as gaps or as compliant) and call the
   scores indicative. Validate it and render the documents with `report`.
5. Summarise as in skill Step 6, then list what could not be assessed and the report's "To complete the
   assessment" options (customer-run assessment, time-bound Reader access, or the full AzGovViz output folder).
