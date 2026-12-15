---
name: azure-governance-assessment
description: Run a complete Azure governance assessment of a Microsoft Entra tenant - starts with a short questionnaire (regulations, sovereignty target, output formats, checklists), executes AzGovViz (Azure Governance Visualizer), evaluates the Azure/review-checklists (Azure Landing Zone, Well-Architected, APRL, AI Landing Zone, Azure Migrate, Dr Migrate) with Azure Resource Graph, adds sovereignty (Sovereign Public Cloud, confidential computing, Azure Local), AI security and migration readiness layers, writes an AI analysis and delivers Word documents (assessment report, remediation project plan with partner time and cost estimate, questionnaire) plus PDF and HTML. Without access to the tenant it assesses an existing AzGovViz export (output folder, zip or the HTML report alone). Use when the user asks to assess, audit or review Azure governance, landing zones, sovereignty, AI security, migration readiness, Azure Policy, RBAC/privileged access, Defender for Cloud coverage, or to "run AzGovViz" on a tenant.
---

# Azure governance assessment (AzGovViz + Azure review checklists + layers)

This skill turns a tenant into an evidence-based assessment and a remediation plan:

1. **Questionnaire** - regulations, data classification, sovereignty target, layers, checklists, output formats
   and the partner day rates are agreed with the user first (`intake.json`).
2. **AzGovViz** collects the management-group hierarchy, Azure Policy, RBAC, PIM, Defender for Cloud,
   network, resource and cost data (read-only).
3. **Azure Resource Graph** adds inventory and configuration evidence, including the evidence of the layers.
4. **Azure/review-checklists** items (ALZ, WAF, APRL by default; AI Landing Zone and the Azure OpenAI / Azure ML
   service guides for the AI layer; the plugin's Azure Migrate and Dr Migrate checklists for the migration layer)
   are evaluated with their Resource Graph queries.
5. A deterministic engine produces ~60 scored findings across nine design areas, the **layers** -
   *Sovereignty readiness* (what to do for a Sovereign Public Cloud, with confidential computing, or a Sovereign
   Private Cloud on Azure Local), *AI security risks* (risk register mapped to OWASP LLM Top 10 / MITRE ATLAS) and
   *Migration readiness* - and a **remediation project plan** with a partner time and cost estimate.
6. **You (Copilot)** read the brief and write the AI analysis (executive summary, risks, roadmap, layer
   commentary, plan summary).
7. The engine writes the deliverables in the chosen formats: **Word** (assessment report, remediation project
   plan, questionnaire), **PDF** (printed with headless Edge/Chrome) and the interactive **HTML** report.

Everything is driven by one launcher in this skill's folder: `scripts/azgov-assess` (on Windows:
`pwsh scripts/azgov-assess.ps1`). Paths below are relative to this skill's directory - resolve them to
absolute paths before running commands, and run the commands from the user's working directory so the
`azgov-assessments/` output folder is created there.

## Ground rules

- **Read-only.** Never run commands that change Azure resources, policies or role assignments, even if a
  finding recommends it. Recommend; do not remediate.
- Never print, log or store access tokens. Do not `cat` credential files.
- Outputs contain sensitive tenant data (identities, resource IDs). Keep them local; do not upload them
  anywhere. Offer `--scrub-pii` when the user is sensitive about user names in role assignments.
- AzGovViz exports and run folders a customer shares are tenant data too: same handling.
- Do not invent facts. Every statement in the AI analysis must trace back to `analysis/findings.json`,
  `analysis/layers.json`, `analysis/remediation-plan.json`, `analysis/checklists.assessed.json`, `inventory.json`
  or the AzGovViz CSVs.
- Sovereignty and regulations: say "supports evidence for", never "compliant with". The plan's cost figures are
  indicative estimates, not quotes.

## Workflow

### Step 1 - Questionnaire (always first)

Show the questions, then ask the user - section by section, with the defaults pre-selected, so a user who is
happy with the defaults can answer in one reply:

```bash
scripts/azgov-assess questionnaire                 # markdown: sections, option keys, defaults
```

Use your ask-the-user tool with choices where you have one. Cover at least: **regulations** (and data
classification), **layers** (sovereignty / AI security / migration) with their follow-up questions
(sovereign target(s) and boundary; AI frameworks; migration tools and sources), **checklists**, **output
formats and documents** (Word / PDF / HTML; report, plan, questionnaire) and, when the plan is wanted, the
**currency, partner day rates and contingency**. Skip follow-ups of layers the user switched off.

Record the answers (lists comma separated; repeat `--set`), then show the printed summary and get a yes:

```bash
scripts/azgov-assess intake --out intake.json \
  --set regulations=gdpr,nis2,dora --set dataClassification=confidential \
  --set layers=sovereignty,ai_security,migration --set sovereignty.targets=cloud,local \
  --set sovereignty.boundary=eu_data_boundary --set organization.countries=DE \
  --set checklists=alz,waf,aprl --set output.formats=docx,pdf --set output.documents=report,plan,questionnaire \
  --set plan.currency=EUR --set plan.dayRates=architect=1400,engineer=1100 --set plan.contingencyPct=15
```

If the user prefers to fill it in offline (e.g. to send it to the customer), write the Word form and stop:
`scripts/azgov-assess questionnaire --docx Assessment-Questionnaire.docx`.

**Requirements of their own.** If the user also has requirements beyond the review checklists - for example an ISV's
prerequisites for its solution or a customer standard (regions, tags, SKUs, network or identity settings) - write them
as a custom checklist (format and query rules in `references/custom-checklists.md`; the plugin's
`docs/custom-checklist-example.json` is a starting point), show it to the user and add `--custom-checklist <file>`
to the run. It is reported as "<name> (custom)" and its failing items go into the plan, but it does not change the
scores.

### Step 2 - Pick the tenant and scope

No access to the tenant (only an AzGovViz report, or a run folder the customer collected)? Skip Steps 2-4 and
follow "No access to the tenant" below.

If the user did not give a tenant ID, list what is available and ask which one to assess:

```bash
scripts/azgov-assess tenants
```

Confirm the scope before a long run (defaults in bold):
- **Whole tenant (tenant root management group)**, a specific management group (`--management-group`),
  or specific subscriptions (`--subscriptions id1,id2`).
- Optional: `--consumption` (cost data, slower), `--scrub-pii`, `--quick` (fewer details),
  `--alz-policy-checker` (only for ALZ-shaped hierarchies).

### Step 3 - Preflight and sign-in

```bash
scripts/azgov-assess doctor --tenant <TENANT_ID>
```

- `azpwsh-context` must be OK: AzGovViz runs in PowerShell 7 with the Az PowerShell context.
  If it fails, the user has to sign in interactively (MFA). Ask them to run this themselves - in Copilot CLI
  they can prefix it with `!`:

  ```bash
  ! <absolute path>/scripts/azgov-assess login --tenant <TENANT_ID>        # browser sign-in
  ! <absolute path>/scripts/azgov-assess login --tenant <TENANT_ID> --device-code   # headless
  ```
- `tenant-root-read` WARN means the identity lacks Reader on the root management group. AzGovViz needs
  Reader on the target management group; offer `--management-group <id>` or `--subscriptions ...`, or the
  Resource-Graph-only mode (`--skip-azgovviz`).
- If PowerShell 7 is missing and cannot be installed, use `--skip-azgovviz` (Resource Graph + checklists only)
  and say clearly that platform findings will be limited.

### Step 4 - Run the assessment

```bash
scripts/azgov-assess run --tenant <TENANT_ID> --intake intake.json [--subscriptions ...] [--consumption]
```

- Duration: a few minutes for small tenants, 30+ minutes for large ones (AzGovViz dominates). Run it as a
  long-running command (async/detached shell, generous timeout) and poll its output; relay progress lines.
  The full AzGovViz console log is in `<run>/azgovviz/azgovviz-console.log`.
- Exit code 10 = sign-in required (go back to Step 3). Exit code 2 = no data could be collected.
- The command prints a JSON summary with `runDir`, `files` (Word/PDF/HTML paths), `brief`, `overallScore`, the
  layer scores and the plan totals. These first documents have no AI narrative yet - the final ones come from the
  `report` command in Step 5. `--intake` can be combined with `--checklists`, `--layers` and `--formats`, which win.

### Step 5 - Write the AI analysis (this is your job)

1. Read `<run>/analysis/brief.md` completely: findings, the questionnaire answers, every layer (score, gaps,
   ordered actions) and the plan totals. Open `<run>/analysis/findings.json`, `<run>/analysis/layers.json` and
   `<run>/analysis/remediation-plan.json` for evidence, and `<run>/analysis/checklists.assessed.json` for
   checklist details. For drill-downs use the AzGovViz CSVs in `<run>/azgovviz/` (semicolon-delimited; see
   `references/azgovviz-outputs.md`).
2. Run `scripts/azgov-assess insights-template --run-dir <run>` - it writes
   `analysis/ai-insights.template.json` and prints the schema.
3. Write `<run>/analysis/ai-insights.json` following `references/analysis-playbook.md`:
   - `executiveSummary`: 2-4 short markdown paragraphs for a CIO/CISO audience: posture and score, the
     2-3 risks that matter most and why, what to do first. Quantify (counts, percentages). Address the
     regulations from the questionnaire where the evidence supports it ("supports evidence for ...").
   - `overallAssessment`: one-sentence verdict.
   - `strengths`: 3-6 evidence-backed positives.
   - `keyRisks`: 4-8 items, ordered by business risk (not by count), each with `relatedFindings` IDs that
     exist in findings.json or layers.json (layer controls such as `AIS-03`), plus concrete evidence and an
     actionable recommendation.
   - `roadmap`: three phases (Now 0-30 days / Next 30-90 days / Later 90-180 days) with sequenced,
     dependency-aware items. The remediation plan follows the phase you give each finding.
   - `domainCommentary`: one to three sentences per assessed design area, interpreting the score.
   - `layerCommentary`: per layer of the run (`sovereignty`, `ai_security`, `migration`): 2-4 sentences - what
     the result means for this organisation's selected target / AI use / migration and what to do first
     (cite control IDs such as `SOV-CL-01`, `AIS-03`, `MIG-...`).
   - `planSummary`: 2-4 sentences on the remediation plan - sequencing, biggest cost drivers, decisions the
     customer must take first.
4. Validate, then render the final documents:

```bash
scripts/azgov-assess validate-insights --run-dir <run>
scripts/azgov-assess report --run-dir <run>
```

Fix every validation error before rendering (unknown finding IDs, unknown layer keys, TODO text, wrong severities).

### Step 6 - Present the result

Reply with: overall score and maturity stage; each layer's score and its first two actions (for sovereignty:
per selected target); the three to five most important risks (one line each, with finding IDs); the plan
totals (work packages, partner days, estimate incl. contingency, weeks); and the absolute paths of the
documents (`report` prints one path per line: Word report, Word plan, Word questionnaire, PDF, HTML).
Offer to open them (`open <file>` on macOS, `start <file>` on Windows, `xdg-open <file>` on Linux) and to
drill into any area. If no PDF was produced (no Edge/Chrome/Chromium on the machine), say so; the Word and
HTML documents are complete.

## No access to the tenant (AzGovViz export)

When the user (often a partner) has the customer's AzGovViz output but no credentials, assess the export. Nothing is
sent to Azure and nobody signs in:

```bash
scripts/azgov-assess import <AzGovViz output folder | zip of it | AzGovViz_<version>_<date>_<time>_<mg>.html> \
  --intake intake.json [--tenant-name "Contoso"] [--tenant <tenant-id>]
```

- Best input: the whole AzGovViz output folder (the CSV files next to the HTML report; the newest AzGovViz run in a
  folder is used). From the HTML report alone the engine rebuilds role and policy assignments, subscriptions,
  Defender plans, network, storage and model deployments from the tables the report embeds; a per-resource list,
  policy exemptions and classic administrators are not in the report.
- The engine derives the inventory from the AzGovViz tables, loads the review checklists without running their
  queries (items for resource types absent from the export are not applicable, the others "need tenant access"),
  evaluates the layers and writes the documents, labelled as an AzGovViz-only assessment with an **Evidence
  coverage** section (what each area could be assessed from, what needs tenant access, how to complete it).
- A run folder (or a zip of one) that the customer collected with `azgov-assess run` is imported as it is, with
  this side's questionnaire answers: `scripts/azgov-assess import <run.zip> --intake intake.json`. This is the way
  to a complete assessment when the partner has no access.
- Then do Step 5 and Step 6. In the AI analysis follow the brief's "Evidence coverage" section: write about what
  the export shows, name the areas it does not cover as not assessed (never as gaps, never as compliant), call the
  scores indicative and recommend how to complete the assessment.

## Re-running pieces

| Need | Command |
|---|---|
| Only Resource Graph inventory + checklists (no PowerShell) | `scripts/azgov-assess run --tenant <id> --intake intake.json --skip-azgovviz` |
| Change formats, documents, day rates or contingency of an existing run | `scripts/azgov-assess intake --intake <run>/intake.json --out new.json --set ...` then `scripts/azgov-assess report --run-dir <run> --intake new.json` |
| Re-evaluate checklists into an existing run | `scripts/azgov-assess checklists --run-dir <run> --tenant <id> -c alz,waf,aprl,aks` |
| Re-analyse after changing data | `scripts/azgov-assess analyze --run-dir <run>` |
| Re-render documents (e.g. after editing ai-insights.json) | `scripts/azgov-assess report --run-dir <run>` |
| Only some formats this time | `scripts/azgov-assess report --run-dir <run> --formats docx` (or `--no-pdf`) |
| Compare with an earlier assessment of the same tenant | `scripts/azgov-assess report --run-dir <run> --baseline <older run>` (or `run ... --baseline <older run>`) |
| Use an offline AzGovViz / checklist clone | `--azgovviz-path <dir>` / `--checklists-path <dir>` |
| Blank questionnaire for a customer | `scripts/azgov-assess questionnaire --docx Assessment-Questionnaire.docx` |
| Check an ISV's or the customer's own requirements | add `--custom-checklist <file>` to `run`, `checklists` or `import` (format: `references/custom-checklists.md`) |
| Assess an AzGovViz export without tenant access | `scripts/azgov-assess import <folder, zip or AzGovViz html> --intake intake.json` |
| Documents from a run folder the customer collected | `scripts/azgov-assess import <run folder or zip> --intake intake.json` |

Switching on a layer that was not part of the run (`report --intake`) shows its requirements as "no evidence":
its Resource Graph evidence is collected by `run`, so start a new run for it.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `No usable Az PowerShell sign-in` / exit 10 | User runs `scripts/azgov-assess login --tenant <id>` (MFA in browser). |
| `AADSTS700082` / refresh token expired (az CLI) | Harmless if Az PowerShell works (`--auth azpwsh`); else `az login --tenant <id>`. |
| `AuthorizationFailed` at management group | Need Reader on the MG; use `--subscriptions` or ask an admin. |
| PIM eligibility missing | AzGovViz 6.7.4+ reads it with Reader; the tenant needs Entra ID P2 / ID Governance (otherwise AzGovViz skips it). `--no-pim` skips it explicitly. |
| AzGovViz log ends with `Dumping N Errors (handled by …)` | Usually harmless: a missing previous `ResourcesAll.csv` (resource-fluctuation comparison) or a module folder under `/usr/local/share/powershell`. The run's data is complete if the stage is `ok`. |
| A checklist item looks like a false positive | Read its query in `analysis/checklists.assessed.json`. Known upstream defects are already corrected (`correction` on the item, listed in the report's method section); mention any new one in `notes`, don't count it as a risk. |
| A layer requirement says "No evidence" | Its Resource Graph probe failed (see `inventory.json` `errors`) or the source did not run (AzGovViz); say so instead of guessing. |
| Checklist download fails (proxy) | Clone github.com/Azure/review-checklists and pass `--checklists-path` (the migration checklists ship with the plugin). |
| Very large tenant (>500 subscriptions) | Add `--quick` and `--azgovviz-args '{"LargeTenant": true}'`. |
| Word shows "update the fields in this document?" | Answer Yes: it fills in the contents page and page numbers. |
| `import`: no AzGovViz output found | Point at the folder that holds the `AzGovViz_<version>_<date>_<time>_<mg>*.csv` files, a zip of it or the AzGovViz HTML report (not the `DefinitionInsights` HTML). |
| `import`: the documents show the tenant ID, not its name | AzGovViz exports do not carry the tenant's name: pass `--tenant-name`, or the questionnaire's organisation name is used. |

## Files in a run folder

```
azgov-assessments/<tenant>_<timestamp>/
  run.json                       stage status, timings, options
  intake.json                    the questionnaire answers used for this run
  azgovviz/                      AzGovViz HTML/CSV/JSON/MD output + console log
  inventory.json                 Resource Graph + ARM evidence (base + layer probes)
  checklists/results.json        raw checklist evaluation (+ graph_results_<key>.json for the Excel importer)
  analysis/findings.json         scored findings, facts, domain scores
  analysis/layers.json           sovereignty / AI security / migration layers: requirements, status, actions
  analysis/remediation-plan.json work packages, schedule, partner time and cost estimate
  analysis/checklists.assessed.json  checklist items with design area and tenant-evidence assists
  analysis/brief.md              compact brief for the AI step
  analysis/ai-insights.json      written by you in Step 5
  report/Azure-Governance-Assessment_<tenant>_<date>.docx|.pdf|.html   the assessment report
  report/Remediation-Project-Plan_<tenant>_<date>.docx                 plan + Appendix A partner time and cost
  report/Assessment-Questionnaire_<tenant>_<date>.docx                 the answers
```
