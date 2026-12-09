---
description: Run a full Azure governance assessment (questionnaire, AzGovViz, review checklists, sovereignty / AI security / migration layers) and deliver the Word, PDF and HTML documents with a remediation plan
argument-hint: "[tenant-id] [--subscriptions id1,id2] [--intake intake.json] [--consumption]"
---

Use the `azure-governance-assessment` skill to run a complete Azure governance assessment.

Arguments from the user (may be empty): $ARGUMENTS

1. Unless an `--intake` file was given, start with the questionnaire (skill Step 1): regulations and data
   classification, layers (sovereignty target and boundary, AI frameworks, migration tools), checklists, output
   formats and documents, and the plan's currency, day rates and contingency. Record the answers with the
   skill's `intake` command and confirm the summary.
2. If no tenant ID is given, list tenants with the skill's `tenants` command and ask which one to assess.
3. Confirm scope and options, run `doctor`, handle sign-in, then run the assessment with `--intake`.
4. Write the AI analysis (`analysis/ai-insights.json`, including layer commentary and the plan summary),
   validate it, render the documents.
5. Summarise the score, maturity level, each layer's result and first actions, top risks (with finding IDs),
   the plan totals and the paths of the Word documents (and PDF / HTML).
