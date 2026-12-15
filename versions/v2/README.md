# AzGovViz Assessment – GitHub Copilot CLI plugin

[![tests](https://github.com/Azure-ClearLanding-Agent/azure-clearlanding-agent/actions/workflows/tests.yml/badge.svg)](https://github.com/Azure-ClearLanding-Agent/azure-clearlanding-agent/actions/workflows/tests.yml)

Version 2 of the [Azure ClearLanding Agent](../../README.md) - the version the marketplace publishes.

Assess the Azure governance of a Microsoft Entra tenant from GitHub Copilot CLI. The plugin starts with a short
**questionnaire** (regulations, sovereign target, checklists, output formats, partner day rates), runs **AzGovViz**
(Azure Governance Visualizer), evaluates the **Azure/review-checklists** with Azure Resource Graph, adds
**sovereignty**, **AI security** and **migration readiness** layers, lets Copilot analyse the evidence and delivers
**Word documents** – the assessment report, a **remediation project plan with a partner time and cost estimate**
and the questionnaire – plus the report as PDF and as an interactive, self-contained HTML file.

```text
copilot> /azgov-assess <tenant-id>
  questionnaire  regulations, data classification, layers, sovereign target, checklists, formats, day rates
  doctor         PowerShell 7, Az.Accounts, AzAPICall, Reader on the tenant root management group
  AzGovViz       management groups, Azure Policy, RBAC, PIM, Defender for Cloud, network, cost (read-only)
  ARG            Resource Graph inventory + ALZ / WAF / APRL / AI / migration checklist queries
  analysis       ~60 scored findings in nine design areas + sovereignty, AI security and migration layers
  plan           work packages Now / Next / Later, schedule, partner effort and cost (with contingency)
  Copilot        executive summary, risks, roadmap, layer commentary (analysis/ai-insights.json)
  documents      report/Azure-Governance-Assessment_<tenant>_<date>.docx (+ .pdf, .html)
                 report/Remediation-Project-Plan_<tenant>_<date>.docx
                 report/Assessment-Questionnaire_<tenant>_<date>.docx
```

![Report preview (synthetic demo tenant)](docs/report-preview.png)

**[Sample report (PDF)](docs/sample-report.pdf)** · **[Sample report (Word)](docs/sample-report.docx)** ·
**[Sample report (HTML)](docs/sample-report.html)** · **[Sample remediation plan (Word)](docs/sample-remediation-plan.docx)** ·
**[Sample questionnaire (Word)](docs/sample-questionnaire.docx)** – a synthetic demo tenant (no real data);
the narrative was written by the AI analysis step from the run's evidence.

## What you get

| | |
|---|---|
| **Questionnaire** | Asked at the start: regulations and frameworks (GDPR, NIS2, DORA, EU AI Act, BSI C5, SecNumCloud, ISO 27001, …), data classification, which layers, sovereign target and boundary, AI risk frameworks, migration tools, which checklists, output formats and documents, currency, partner day rates and contingency. Also available as a [blank Word form](docs/questionnaire-form.docx) to send to a customer or use in an interview. |
| **Executive summary** | Maturity score (0–100) on a five-stage scale, AI-written narrative framed by the regulations you selected, severity tiles, layer scores and the plan totals. |
| **Nine design areas** | Identity & access, resource organization, governance & policy, security, network, management & monitoring, reliability, cost, performance – each scored from tenant checks (60%) and checklist results (40%). |
| **Sovereignty readiness** | What to do to become sovereign on each target: **Sovereign Public Cloud** (16 requirements: data boundary and approved regions, the Azure Resource Manager EU data boundary, Sovereignty Baseline policies, Customer Lockbox, customer-managed keys / Managed HSM, logging), **with confidential computing** (9: confidential VMs and containers, attestation, secure key release) and **Sovereign Private Cloud on Azure Local** (10: Azure Local and Arc estate, connectivity, and which of your workloads have a local equivalent). Requirements evaluated against the tenant, ordered actions per target. |
| **AI security risks** | The AI estate (Azure OpenAI / AI Services, AI Foundry, Machine Learning and its online / serverless model endpoints, AI Search, model deployments from AzGovViz Model Deployment Insights) and 25 controls in six families (identity, network, data and residency, threat protection, responsible AI, governance), each traced to items of the review-checklists **AI Landing Zone** checklist (the Excel `ai_lz_checklist`) and the Azure OpenAI / Azure ML service guides. An **AI risk register** rates the ten OWASP Top 10 for LLM Applications (2025) risks – likelihood from the exposure found, impact from the data classification, residual risk from the controls in place – with MITRE ATLAS techniques (plus NIST AI RMF / EU AI Act mappings if selected). |
| **Migration readiness** | The plugin's **Azure Migrate (Azure Catalyst)** and **Dr Migrate** readiness checklists (35 + 17 items in the review-checklists format, 13 with Resource Graph queries), eight landing-zone prerequisites taken from the governance findings, and the migration tooling found in the tenant (projects, discovery sites, replication). |
| **Top risks + roadmap** | Prioritised by business risk, sequenced Now / Next / Later, every item linked to evidence. |
| **Remediation project plan** | Work packages per workstream and phase with tasks, dependencies, deliverables and acceptance criteria, a schedule (Gantt), roles and responsibilities, risks and assumptions, and **Appendix A – partner time and cost estimate** (days per role, day rates, cost per work package / phase / workstream, contingency, indicative range) – a separate Word document and a chapter of the report. |
| **~60 platform findings** | From AzGovViz + Resource Graph: privileged access (owners, guests, service principals, PIM, orphaned and classic admins, wildcard custom roles), management-group structure, policy coverage and enforcement, Defender for Cloud plans and contacts, logging/alerting, network exposure, budgets, orphaned resources, previous-generation VM sizes, Azure Advisor service retirement notices, tagging and naming… each with evidence rows and a fix. |
| **Azure review checklists** | Every ALZ/WAF/APRL item with a Resource Graph query evaluated per resource (compliant / partial / non-compliant / not applicable), manual ALZ items answered with tenant evidence where possible, full searchable item list, export for the official Excel workbook. |
| **Your own requirements** | A custom checklist in the same JSON format (`--custom-checklist`), for example an ISV's prerequisites for its solution: evaluated with Resource Graph like the others, reported as its own checklist and included in the plan, but not scored ([format](skills/azure-governance-assessment/references/custom-checklists.md), [example](docs/custom-checklist-example.json)). |
| **Environment** | Management-group tree, subscriptions table (secure score, Defender plans, budgets, activity-log export), resources by type and region, Advisor and Defender recommendations. |

The **Word documents** have a cover page, a contents page (Word offers to update the fields when you open the
file – answer *Yes*), numbered headings, page numbers and editable tables. The **PDF** (A4) is printed with
headless Microsoft Edge / Google Chrome / Chromium. The **HTML** version is a single file (no external scripts or
fonts) with light/dark themes and filters. Choose the formats in the questionnaire (default: all three).

## Install

### 1. Prerequisites

| Component | Needed for | macOS | Windows | Linux |
|---|---|---|---|---|
| [GitHub Copilot CLI](https://docs.github.com/en/copilot/how-tos/set-up/install-copilot-cli) and a Copilot subscription | running the plugin | `brew install --cask copilot-cli` | `winget install GitHub.Copilot` | `curl -fsSL https://gh.io/copilot-install \| bash` |
| Python 3.9 or later | the assessment engine (standard library only) | `brew install python` | `winget install Python.Python.3.12` | `sudo apt install python3` |
| PowerShell 7 | AzGovViz (skip with `--skip-azgovviz`) | `brew install --cask powershell` | `winget install Microsoft.PowerShell` | [Install PowerShell on Linux](https://learn.microsoft.com/powershell/scripting/install/linux-overview) |
| Microsoft Edge, Google Chrome or Chromium | the PDF (optional) | usually installed | Edge is built in | `sudo apt install chromium-browser` |
| Microsoft Word, LibreOffice or another .docx viewer | opening the Word documents | | | |
| git | downloading AzGovViz (optional – a zip download is used without it) | `xcode-select --install` | `winget install Git.Git` | `sudo apt install git` |

Copilot CLI also installs with npm on every platform (`npm install -g @github/copilot`, Node.js 22+). Start it once
with `copilot` and sign in with `/login`. The Az PowerShell modules **Az.Accounts** and **AzAPICall** are installed
automatically into the current user's scope on the first run.

**Azure permissions** – read-only: **Reader** on the tenant root management group (or on the management group /
subscriptions you assess). Member users need no Microsoft Entra roles; guests and service principals need Microsoft
Graph read permissions (see the AzGovViz documentation). PIM eligibility needs Microsoft Entra ID P2 (AzGovViz skips
it otherwise). The plugin never changes Azure resources.

### 2. Install the plugin

From the Azure ClearLanding Agent marketplace (recommended – updates with one command):

```bash
copilot plugin marketplace add Azure-ClearLanding-Agent/azure-clearlanding-agent
copilot plugin install azgovviz-assessment@azure-clearlanding-agent
```

Or directly from the repository folder: `copilot plugin install Azure-ClearLanding-Agent/azure-clearlanding-agent:versions/v2`.

From a local clone (development): `copilot plugin marketplace add /absolute/path/to/azure-clearlanding-agent`
and the same `install` command – or load it for one session without installing:
`copilot --plugin-dir /absolute/path/to/azure-clearlanding-agent/versions/v2`.

Installed it from the earlier repository `kloba/azgovviz-assessment-plugin`? That repository moved here; switch once:
`copilot plugin uninstall azgovviz-assessment@azgovviz-assessment-marketplace`,
`copilot plugin marketplace remove azgovviz-assessment-marketplace`, then the two commands above.

### 3. Check the installation

```bash
copilot plugin list                 # -> azgovviz-assessment@azure-clearlanding-agent (v2.3.0)
copilot                             # start a session (plugins load at start-up), then:
> /azgov-doctor <tenant-id>         # Python, PowerShell 7, modules, GitHub access, Azure sign-in and permissions
```

`doctor` ends with **Ready.** when everything is in place. If it reports that Az PowerShell is not signed in,
sign in once with multi-factor authentication in your browser – Copilot shows the exact command, which you run
yourself with the `!` prefix:

```text
> ! <plugin folder>/skills/azure-governance-assessment/scripts/azgov-assess login --tenant <tenant-id>
```

(add `--device-code` on a machine without a browser).

Inside Copilot CLI you now have:

| Kind | Name | Use it for |
|---|---|---|
| Skill | `azure-governance-assessment` | Full assessment (questionnaire + AzGovViz + checklists + layers + AI analysis + documents) |
| Skill | `azure-review-checklists` | Checklists only, Resource Graph only (no PowerShell) |
| Skill | `azgovviz-deep-dive` | Questions about an existing run ("who is Owner where?", "what does WP-SOV-01 cost?") |
| Agent | `azure-governance-assessor` | Consultant persona that drives the skills end to end |
| Commands | `/azgov-assess`, `/azgov-questionnaire`, `/azgov-checklists`, `/azgov-report`, `/azgov-doctor` | Shortcuts |

### 4. Update or remove

```bash
copilot plugin marketplace update azure-clearlanding-agent      # refresh the catalogue
copilot plugin update azgovviz-assessment@azure-clearlanding-agent
copilot plugin uninstall azgovviz-assessment@azure-clearlanding-agent
copilot plugin marketplace remove azure-clearlanding-agent       # optional
```

Copilot CLI keeps its own copy of installed plugins, so a change in your clone only takes effect after
`copilot plugin update …` (or when you use `--plugin-dir`). Restart the Copilot session after updating.

### Installation troubleshooting

| Symptom | Fix |
|---|---|
| `/azgov-…` commands or the skills are missing | Restart `copilot`; check `copilot plugin list`. With a marketplace install use the full name `azgovviz-assessment@azure-clearlanding-agent`. |
| `Python 3.9+ is required` | Install Python and make sure `python3` (macOS/Linux) or `python` / `py` (Windows) is on the PATH, or set `AZGOV_PYTHON` to the interpreter. |
| `PowerShell 7 (pwsh) is required` | Install PowerShell 7, or assess with Resource Graph only (`--skip-azgovviz`). |
| `cannot reach GitHub` in `doctor` | AzGovViz and the review checklists are downloaded from GitHub at run time. Behind a proxy set `HTTPS_PROXY`, or clone both repositories and pass `--azgovviz-path` / `--checklists-path`. |
| No PDF produced | Install Edge, Chrome or Chromium – or choose Word / HTML only in the questionnaire. |
| Word asks to update fields | Answer *Yes*: it fills in the contents page and page numbers. |

## Use

Ask in natural language, or use the commands:

```text
> Assess the Azure governance of tenant <tenant-id> and give me the Word report and a remediation plan
> /azgov-questionnaire --docx Assessment-Questionnaire.docx       # blank questionnaire for a customer
> /azgov-assess <tenant-id> --intake intake.json
> /azgov-checklists <tenant-id> --checklists alz,waf,aprl,aks
> /azgov-import ./AzGovViz-output --intake intake.json              # no access to the tenant
> What do we need to do to run on a Sovereign Private Cloud with Azure Local?
> Who has Owner on the production subscription in the last assessment?
```

Copilot asks the questionnaire first (accepting the defaults takes one reply), lists tenants if you do not specify
one, checks prerequisites, asks you to sign in when needed, runs the assessment, writes the AI analysis and renders
the documents.

## Without access to the tenant (AzGovViz export)

A partner often gets the customer's AzGovViz output but no credentials. Point the plugin at it:

```text
> /azgov-import ./customer-azgovviz-output --intake intake.json
> Assess this AzGovViz report, I have no access to the tenant: ~/Downloads/AzGovViz_6.7.4_20261208_133238_contoso.html
```

- **Input**: the AzGovViz output folder (best: the CSV files next to the HTML report), a zip of it, or the HTML
  report alone - from it the engine rebuilds role and policy assignments, subscriptions, Defender plans, network,
  storage and model deployments from the tables the report embeds.
- **What you get**: the same documents, labelled as an AzGovViz-only assessment. Findings that the export can
  answer are evaluated exactly as with tenant access (on our test tenant 57 of 63 findings from the output folder,
  51 from the HTML report, all with the same verdicts); the rest, layer requirements without evidence and checklist
  items that need a Resource Graph query are listed in an **Evidence coverage** section with what is missing and how
  to complete the assessment. Scores are marked indicative.
- **To complete it** without access yourself: the customer runs the assessment (`azgov-assess run`, Reader on the
  Tenant Root Group) and shares the run folder; `/azgov-import <run.zip> --intake intake.json` writes the documents
  with your questionnaire answers.

Nothing is sent to Azure and nobody signs in; the review checklists are still downloaded from GitHub unless you
pass `--checklists-path`.

## The engine (`azgov-assess`)

The skills drive one stdlib-only Python CLI that you can also run directly:

```bash
S=versions/v2/skills/azure-governance-assessment/scripts   # from the repository root
$S/azgov-assess questionnaire [--format json] [--docx form.docx]      # the questions (or a Word form)
$S/azgov-assess intake --out intake.json --set regulations=gdpr,nis2 --set sovereignty.targets=cloud,local ...
$S/azgov-assess doctor --tenant <id>
$S/azgov-assess run --tenant <id> --intake intake.json [--subscriptions a,b] [--consumption] [--open]
$S/azgov-assess run --tenant <id> --skip-azgovviz --layers none        # Resource Graph + checklists only
$S/azgov-assess import <AzGovViz folder | zip | html> --intake intake.json   # no tenant access (AzGovViz export)
$S/azgov-assess import <run folder | run zip> --intake intake.json      # a run the customer collected
$S/azgov-assess insights-template --run-dir <run>                     # contract for the AI analysis step
$S/azgov-assess validate-insights --run-dir <run>
$S/azgov-assess report --run-dir <run> [--formats docx,pdf,html] [--intake new.json] [--open]
$S/azgov-assess report --run-dir <run> --baseline <older-run>         # adds score deltas and changed findings
```

Without `--intake` the defaults apply: GDPR, all three layers with the Sovereign Public Cloud as target (EU Data
Boundary), ALZ + WAF + APRL plus the layers' checklists, Word + PDF + HTML, all three documents, EUR day rates
(project manager 1,000, architect 1,400, security 1,300, engineer 1,100, network 1,150, data & AI 1,250) and 15%
contingency. `--checklists`, `--layers` and `--formats` override the questionnaire.

Pipeline and outputs:

```
questionnaire ─> intake.json
AzGovViz (pwsh, read-only) ─┐
Resource Graph inventory  ──┼─> analysis/findings.json ─┬─> analysis/layers.json ──────────┐
review-checklists (ARG)   ──┘   (scores, findings)      └─> analysis/remediation-plan.json ─┼─> Copilot: ai-insights.json
                                                                                             └─> report/*.docx | .pdf | .html
```

```
azgov-assessments/<tenant>_<timestamp>/
  run.json  intake.json  azgovviz/  inventory.json  checklists/results.json  checklists/graph_results_<key>.json
  analysis/findings.json  analysis/layers.json  analysis/remediation-plan.json  analysis/checklists.assessed.json
  analysis/brief.md  analysis/ai-insights.json
  report/Azure-Governance-Assessment_<tenant>_<date>.docx (+ .pdf, .html)
  report/Remediation-Project-Plan_<tenant>_<date>.docx  report/Assessment-Questionnaire_<tenant>_<date>.docx
```

### Layers

A layer evaluates requirements against the tenant's evidence. Each requirement is **met**, **partially met**, a
**gap**, **no evidence** (the evidence could not be read – never counted as a pass), **manual review** (not visible
in the Azure control plane: a decision, contract or process) or **not applicable**, and comes with an action.
Layer scores count met 1, partial 0.5 and gap 0, weighted by severity. Checklists that belong to a layer (AI
Landing Zone, Azure OpenAI / Azure ML service guides, Azure Migrate, Dr Migrate) are scored in the layer, not in
the nine design-area scores.

- **Sovereignty readiness** – three targets, each with its own score and ordered actions; the confidential
  target builds on the public-cloud one. The questionnaire's target(s) are marked *selected* and lead the
  summary. The result supports evidence for sovereignty requirements; it is not a compliance attestation.
- **AI security risks** – controls `AIS-01`…`AIS-25`, built from the review-checklists AI content (AI Landing Zone
  item IDs such as `AI.102` are listed per control) and Resource Graph; the questionnaire's AI frameworks decide
  which mappings are shown (the OWASP LLM Top 10 is always used: the risk register is built on it). Content-filter
  and Prompt Shields configurations are not evaluated yet, and system prompts and AI processes are not visible in
  Azure Resource Manager; these controls are marked for manual review.
- **Migration readiness** – landing-zone prerequisites `MIG-LZ-01`…`08` (from the governance findings) and one
  control per checklist subcategory (`MIG-A01`…`MIG-D01`, `DRM-A01`…`DRM-D01`) with the item verdicts as evidence.
  The bundled checklists live in `skills/azure-governance-assessment/checklists/` (see its README). Azure Migrate
  was renamed Azure Catalyst in November 2026; projects and roles keep their names. The estimate covers readiness
  and planning, not the migration waves themselves.

### Remediation plan and estimate

Gaps become tasks: failing findings, failing checklist items and layer gaps (plus "confirm" tasks for missing
evidence and "assess and decide" tasks for manual requirements). Tasks are grouped into work packages per
workstream and phase (the AI roadmap decides a finding's phase when present), dependencies follow the landing-zone
order (hierarchy before policy, identity and network before migration, public-cloud sovereignty before
confidential), and each work package gets days per role from a documented effort model, a schedule and a cost from
the questionnaire's day rates. Project management, design authority and a re-assessment per phase are added; the
contingency and an indicative -15% / +25% range are shown. The estimate is a starting point for scoping with a
delivery partner, not a quote.

### How checklist results are interpreted

The checklist repository uses three query conventions; the engine handles all of them:

| Convention | Meaning | Result |
|---|---|---|
| `compliant` column (1/0, true/false) | verdict per row | compliant / partial / non-compliant per item, per resource |
| APRL (`recommendationId`, `param1`…) | rows are the **non-compliant** resources | combined with the resource inventory: absent type → not applicable, no rows → compliant |
| plain listing | evidence only | "evidence for review" |

Items without a query stay "manual"; ALZ manual items that a platform finding can answer (e.g. *no subscriptions
under the root management group*, *Defender plans on all subscriptions*, *PIM in use*) are marked
"assessed via finding". `checklists/graph_results_<key>.json` uses the format of the repository's
`checklist_graph.sh`, so you can import it into the review-checklists Excel workbook.

Some upstream queries do not test what their item says: an inverted HTTPS test, an RFC 1918 regular expression
that never matches, a VM-monitoring check that only knows the retired Azure Diagnostics extension, tag checks that
count an empty tag set as tagged, joins that miss resources because of ID casing, SAP items that run unrelated
queries. These items get a corrected query (run against a live tenant), or are set aside for
manual review when no reliable query exists (`QUERY_CORRECTIONS` in `checklists.py`). A correction applies only
while the published query still has the defect, and the report lists every correction with its reason.

### Scoring

Severity weights high 3 / medium 2 / low 1 (warnings earn half credit). Design-area score = 60% tenant
checks + 40% checklist items (each checklist GUID counted once). Overall = mean of assessed design areas.
Maturity stages: Initial < 40 ≤ Developing < 60 ≤ Defined < 75 ≤ Managed < 90 ≤ Optimized.

### Trend against an earlier run

`--baseline <older-run>` adds score deltas and the findings that changed status. The trend is marked
*indicative* when the two runs are not like for like: different evidence (for example AzGovViz only vs.
AzGovViz + Resource Graph + checklists), a different scope or checklist set, or a baseline scored with older
assessment rules – re-score that one with `azgov-assess analyze --run-dir <older-run>`.

## Develop

```bash
cd azure-clearlanding-agent/versions/v2
python3 -m unittest discover -s tests -v
python3 tests/fake_run.py /tmp/azgov-demo --with-azgovviz --with-layers   # synthetic run folder (no Azure access)
copilot --plugin-dir .                                           # load without installing
```

After changing the plugin, refresh the installed copy – Copilot CLI caches installed plugin files:
`copilot plugin update azgovviz-assessment@azure-clearlanding-agent`.

## Credits

- [Azure Governance Visualizer (AzGovViz)](https://github.com/Azure/Azure-Governance-Visualizer) by Julian Hayward and contributors (MIT).
- [Azure Review Checklists](https://github.com/Azure/review-checklists) by the FastTrack for Azure and community contributors (MIT).
- Dr Migrate is a product of Altra; this plugin only provides a readiness checklist for engagements that use it and
  is not affiliated with Altra. Azure Migrate / Azure Catalyst and the AI Landing Zone guidance are Microsoft's.

This plugin downloads AzGovViz and the review checklists at run time; it does not redistribute them.
