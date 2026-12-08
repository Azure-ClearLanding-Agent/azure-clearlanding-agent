---
description: Re-render (and optionally re-analyse) the Word, PDF and HTML documents of an existing assessment run
argument-hint: "[run folder] [--reanalyze] [--formats docx,pdf,html] [--intake new-answers.json]"
---

Use the `azure-governance-assessment` skill to re-render the documents for an existing run folder.

Arguments from the user (may be empty): $ARGUMENTS

- If no run folder is given, use the newest folder under `./azgov-assessments/`.
- If `analysis/ai-insights.json` is missing or the user asks for a fresh analysis, write it first (Step 5 of
  the skill), validate it, then run the `report` command.
- To change output formats, documents, day rates or contingency, update the run's answers with
  `intake --intake <run>/intake.json --out <new file> --set ...` and pass `--intake <new file>` to `report`.
- Reply with the paths of the Word documents (report, plan, questionnaire) and the PDF / HTML, and offer to open them.
