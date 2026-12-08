---
description: Ask the assessment questionnaire (regulations, sovereignty target, output formats, checklists, day rates) and save the answers - or write it as a Word form to send to a customer
argument-hint: "[--docx path/to/Assessment-Questionnaire.docx] [--out intake.json]"
---

Use the `azure-governance-assessment` skill, Step 1 (questionnaire).

Arguments from the user (may be empty): $ARGUMENTS

- With `--docx <path>`: write the blank Word questionnaire with the skill's `questionnaire --docx <path>` command
  (add `--intake <file>` to pre-fill it) and reply with the path. Nothing else.
- Otherwise run the skill's `questionnaire` command, ask the questions section by section with the defaults
  pre-selected (skip follow-ups of layers the user switches off), record the answers with
  `intake --out <file> --set ...` (default file `intake.json` in the working directory), and show the summary.
- Finish by telling the user how to use it: `/azgov-assess <tenant-id> --intake <file>`.
