# Privacy and processing of environment metadata

**ClearLanding agent** (operationalizing Azure infra and sovereign assessment)

This statement explains where the ClearLanding agent runs, which accounts it uses, where its assessment results are stored, which AI model processes them, and what the agent will never do to an Azure estate. For the full list of what the agent reads, see [METADATAINVENTORY.md](METADATAINVENTORY.md).

> This file describes how the open-source plugin works. It is not a contract, a data processing agreement or legal advice. Your own agreements with GitHub, Microsoft and your customer govern your obligations. 

## What the agent reads, and what it never reads

| Term | Meaning | Read by ClearLanding? |
|---|---|---|
| **Business content** | The company's own information stored *in* Azure services: files and blobs, database rows, messages, key vault secrets, VM disks, application logs, documents, AI prompts and completions | **No, never** |
| **Environment metadata** | Control-plane descriptions of how the Azure estate is set up: resource names, types, regions, SKUs, tags and configuration properties; network settings (including IP address ranges and public IPs); policy, role and security settings; scores and recommendations that Azure itself reports | **Yes, read-only** |
| **Assessment results** | What the engine derives from the environment metadata: findings, scores, checklist verdicts, remediation plan and reports | Created locally |

In this file, "environment metadata" always means the second row. ClearLanding works only at the Azure control plane, the same level a Reader sees in the Azure portal. It does not open, copy or query the business content that resources hold.

## Summary

| Question | Answer |
|---|---|
| Where does the code run? | Locally, on the machine of the person running the assessment (consultant laptop, jump host or build agent). Nothing is deployed into the assessed Azure tenant, and there is no ClearLanding back-end service. |
| Which accounts are used? | (1) The assessor's **Microsoft Entra identity** in the assessed tenant, with read-only access. (2) The assessor's **GitHub account** and its **GitHub Copilot licence**, for the AI analysis. |
| What does it change in Azure? | **Nothing.** The agent never creates, modifies or deletes Azure resources, policies, role assignments or settings. It only needs **Reader** on the tenant root management group (or on the management groups / subscriptions in scope). See [section 2](#2-read-only-by-design-no-changes-to-azure-resources). |
| Who implements the remediation plan? | The customer or its chosen partner, outside the agent, under their own change management. The agent only produces recommendations. |
| Where are the environment metadata and assessment results stored? | In a local folder on the assessor's machine: `azgov-assessments/<tenant>_<timestamp>/` in the working directory. The plugin does not upload it anywhere. |
| Where is the AI model? | The AI analysis runs through **GitHub Copilot CLI**. GitHub routes the request to the model selected in Copilot. Where the model runs depends on the Copilot plan and on GitHub data residency settings. See [AI processing](#5-ai-processing). |
| Can processing stay in the EU? | Yes, if the assessor uses a GitHub Enterprise Cloud account with **EU data residency** and the enterprise enables the Copilot data residency policy. Otherwise, no region is guaranteed; skip the AI step if required. |
| Who controls retention? | The assessor and their organisation. Delete the run folder when the engagement retention period ends. |

## 1. Where the code runs

- The plugin is installed into GitHub Copilot CLI on the assessor's machine.
- The assessment engine is a Python program (standard library only). AzGovViz runs in PowerShell 7 on the same machine.
- On the first run, the engine downloads **AzGovViz** (github.com/Azure/Azure-Governance-Visualizer) and the **Azure review checklists** (github.com/Azure/review-checklists) from GitHub. It also installs the **Az.Accounts** and **AzAPICall** PowerShell modules into the current user's scope. These installs happen on the assessor's machine only, never in the assessed tenant. To avoid run-time downloads, pass local copies with `--azgovviz-path` and `--checklists-path`.
- PDF files are printed locally with headless Microsoft Edge, Google Chrome or Chromium.

## 2. Read-only by design: no changes to Azure resources

ClearLanding is an **assessment** tool. It does not create, modify, delete, start, stop, tag, move, lock or reconfigure any Azure resource, and it does not change policies, role assignments, PIM settings, Defender plans, budgets or any other tenant setting.

**How this is enforced**

| Layer | Control |
|---|---|
| Azure permissions | The only role required is **Reader**. Azure RBAC rejects any write or delete call made with this role, so even an accidental write attempt fails. |
| Engine | The engine only issues read operations: ARM `GET` requests, Azure Resource Graph queries (read-only by design) and Microsoft Graph reads through AzGovViz. *[Maintainers: confirm that no `PUT`, `PATCH`, `DELETE` or `POST` action call other than Resource Graph queries exists in the code.]* |
| AzGovViz | AzGovViz is a read-only governance reporting tool. It writes its output to the local run folder only. |
| AI step | Copilot only reads the local assessment results and writes `analysis/ai-insights.json` on the assessor's machine. The plugin instructs Copilot never to call Azure, never to run commands that create, change or delete resources (for example `az … create/update/delete`, `New-*`, `Set-*`, `Remove-*` cmdlets, `terraform apply`, `bicep`/ARM deployments) and never to execute remediation steps. |

**Assessor obligations**

- Run the assessment with a **Reader-only** identity. Do not use an identity that holds Owner, Contributor, User Access Administrator or any other write role, even if one is available. With a Reader-only identity, Azure itself blocks changes.
- Copilot CLI asks for approval before running commands. **Do not approve** any command that writes to Azure, and do not pre-approve all tools for the session.
- Do not use the agent to implement the remediation plan. Remediation is a separate activity.

**Limitation of responsibility**

- The remediation plan, findings and reports are **recommendations only**. Any change to the Azure estate, including any change based on ClearLanding output, is decided, approved, tested and carried out by the customer or its partner, under the customer's own change management, backup and rollback procedures.
- The ClearLanding maintainers and the agent are **not responsible** for any creation, modification, deletion, outage, data loss or cost resulting from changes made to Azure resources by the customer, the assessor, a partner, or any tool or person acting on the agent's output.
- The ClearLanding maintainers are not responsible for changes made with a privileged identity that the assessor chose to use against the guidance above, or for commands the assessor approved in a Copilot CLI session.
- The software is provided "as is", under the terms of the repository's licence. 

## 3. Accounts and permissions

| Account | Used for | Notes |
|---|---|---|
| Microsoft Entra identity of the assessor, in the assessed tenant | Reading environment metadata from Azure Resource Manager, Azure Resource Graph and, through AzGovViz, Microsoft Graph | Sign-in is interactive with MFA (browser or device code). Required role: **Reader**, and no write role. Member users need no Entra roles; guests and service principals need Microsoft Graph read permissions. Reader gives no access to business content in data-plane services. |
| GitHub account with a Copilot licence | Copilot CLI session and AI analysis | The Copilot plan, and whether the account belongs to a data-residency enterprise, decide the GitHub terms and processing location that apply. See [AI processing](#5-ai-processing). |

**Tokens.** Sign-in tokens are held by Az PowerShell / Azure CLI in the assessor's user profile, as with any Azure tooling. The plugin instructs Copilot never to print, log or store access tokens.

**Recommended practice.** Use a named, time-bound, Reader-only identity for each engagement, for example a guest account or a PIM-eligible Reader assignment that the customer grants and removes afterwards.

## 4. Where environment metadata and assessment results are stored

Everything is written to one run folder on the assessor's machine:

```
azgov-assessments/<tenant>_<timestamp>/
  run.json, intake.json            run settings and questionnaire answers
  azgovviz/                        AzGovViz HTML/CSV/JSON/MD output and console log
  inventory.json                   Resource Graph and ARM configuration properties
  checklists/                      checklist verdicts
  analysis/                        findings, layers, remediation plan, brief, AI insights
  report/                          Word, PDF and HTML deliverables
```

- The plugin does not send the run folder to GitHub, Microsoft, the maintainers or any other service, apart from the AI processing described below.
- Although it holds no business content, the run folder describes the customer's security posture: tenant and subscription IDs, resource names, role holders, network layout, **IP address ranges and public IP addresses**, firewall and NSG rules, and gaps. Treat it as **Confidential**. Store and share it only in locations your engagement allows, and apply a sensitivity label where available.
- **IP addresses.** IP addresses can be personal data under GDPR when they can be linked to a person (for example an administrator's home or office IP in a firewall allow-list or a "client IP" rule). Public IPs and address ranges also reveal the attack surface. `--scrub-pii` does **not** mask IP addresses. *[Maintainers: no IP-masking option exists today; consider adding one. Until then, treat this as a known limitation.]*
- `--scrub-pii` reduces user names in role-assignment records.
- Retention and deletion are the assessor's responsibility. Delete the run folder when it is no longer needed.

## 5. AI processing

**What is sent.** In the AI analysis step, Copilot reads the assessment results and writes `analysis/ai-insights.json`. The files it reads are `analysis/brief.md`, `findings.json`, `layers.json`, `remediation-plan.json` and `checklists.assessed.json`. For drill-down questions it may also read the AzGovViz CSV files, which can contain user names, UPNs and IP addresses. Whatever Copilot reads, and command output shown in the session, becomes part of the prompt sent to the GitHub Copilot service. The questionnaire answers are sent too (regulations, classification level, targets, day rates). Business content is never part of the prompt, because the agent never reads it.

**Where the model runs.** GitHub Copilot sends the request to the model selected in the Copilot CLI session. GitHub's [model hosting reference](https://docs.github.com/en/copilot/reference/ai-models/model-hosting) lists, per model family:

- OpenAI models: hosted by OpenAI and GitHub's Azure infrastructure.
- Anthropic models: hosted by Amazon Web Services, Anthropic PBC and Google Cloud Platform.
- Google models: hosted on Google Cloud Platform.

The same page describes GitHub's zero data retention and no-training agreements with these providers, and their exceptions. Check it for the model you use; some models and preview features are not covered by default.

**Choose the plan deliberately.**

- **Copilot Business / Enterprise (recommended for customer engagements):** GitHub states that it does not use Business or Enterprise customer prompts to train AI models. Administrators can restrict which models are available.
- **Individual plans (Free, Student, Pro, Pro+, Max):** GitHub's terms differ and can include use of prompts and responses for model improvement unless the user opts out. Check the current GitHub Privacy Statement and the GitHub Copilot Trust Center before using an individual plan for customer work. Not recommended for customer engagements.

**Processing location and data residency.**

- **GitHub Enterprise Cloud with data residency (GHE.com, EU or US region):** the enterprise administrator can enable the policy **"Restrict Copilot to data residency compliant models"**. With this policy on, GitHub states that Copilot inference and the related prompts, responses and logs stay in the enterprise's region, and only models certified for that region are offered. The policy is **off by default**, may affect Copilot billing, and only applies when the assessor signs in to Copilot CLI with an account that belongs to that data-residency enterprise. See [GitHub Copilot with data residency](https://docs.github.com/en/enterprise-cloud@latest/admin/data-residency/github-copilot-with-data-residency).
- **All other GitHub accounts and plans:** no processing region is guaranteed. Requests may be processed outside the EU by GitHub and its model providers.
- **If the customer requires EU-only processing,** agree before the run that the assessor uses an EU data-residency GitHub enterprise with the policy enabled, and record the plan and model used in the engagement file.
- **If no compliant option is available,** skip the AI step. The engine produces the scored findings, layers and plan deterministically, without AI. For a run with no Copilot processing at all, start the engine directly from a terminal rather than through a Copilot session.

#### Running ClearLanding directly from a terminal

The assessor can run the ClearLanding assessment engine directly from a terminal, without starting GitHub Copilot CLI. In this mode, the engine runs on the assessor’s machine. It uses the assessor’s Microsoft Entra identity and read-only Azure permissions to collect environment metadata from the Azure scope being assessed. It produces scored findings, checklist results and a remediation plan without AI, and saves the assessment outputs to the local run folder. No assessment data is sent to GitHub Copilot for model processing in this mode.

Running without Copilot does not mean running offline. The engine still connects to Azure to collect environment metadata, and the first run may download dependencies if they are not already available locally.

#### Retention when using GitHub Copilot CLI

If the assessor chooses to use GitHub Copilot CLI for AI analysis, assessment evidence and command output that Copilot reads may be included in the prompt sent for model processing. Running Copilot CLI in a local terminal does not make model processing local.

**GitHub service retention.** For GitHub Copilot Business and Enterprise, GitHub does not retain CLI inputs and outputs by default. GitHub may retain them for a limited period to investigate confirmed policy violations or protect the security and integrity of the service. GitHub does not publish a fixed duration for those exceptions. Do not assume the same default applies to individual Copilot plans, and check the retention terms for the selected model.

**CLI session history.** Copilot CLI stores conversation history locally and may sync a copy to the assessor’s GitHub account. For Business and Enterprise, session history stays local if the **Store local sessions in the Cloud** policy is disabled or unconfigured. The assessor can also start a single run with `copilot --sync-session=off`. This disables history sync for that run; it does not disable model processing or remove copies already uploaded. GitHub’s session documentation does not specify an automatic expiry for local or synced CLI history.

**For customer engagements.** If the customer does not approve sending assessment data to Copilot for processing, run the assessment engine directly from a terminal outside Copilot CLI. If Copilot is approved, confirm the plan, model and session-sync settings before the run. Manage retention of the local assessment run folder and CLI session history separately: deleting the run folder does not delete the session history.


**What the AI does not do.** It does not call Azure, and it does not create, change or delete resources. The engine collects the environment metadata before the AI step. The plugin requires that every AI statement trace back to the run's evidence files.

## 6. Network endpoints contacted

| Destination | Purpose |
|---|---|
| `login.microsoftonline.com` | Microsoft Entra sign-in |
| `management.azure.com` | Azure Resource Manager and Azure Resource Graph (read only) |
| `graph.microsoft.com` | Role-holder identities read by AzGovViz (read only) |
| `github.com` / `raw.githubusercontent.com` | Download AzGovViz and review checklists (optional with local paths) |
| PowerShell Gallery | Install Az.Accounts and AzAPICall on first run |
| GitHub Copilot service (`*.githubcopilot.com`, or the GHE.com regional endpoint for data-residency enterprises) | Copilot CLI session and AI analysis |

The assessor's public IP address is visible to each of these services, as with any connection to them.

*[Maintainers: confirm this list against the code, and state whether the plugin sends any usage telemetry of its own.]*

## 7. Responsibilities

| Party | Responsible for |
|---|---|
| Customer (tenant owner) | Granting and removing Reader access; approving that assessment results may be processed by GitHub Copilot (plan, model and processing region); deciding, approving and carrying out any change to its Azure estate |
| Assessor / partner | Running the tool on a managed device with a Reader-only identity; not approving write commands in Copilot CLI; choosing the Copilot plan, model and data residency option; storing and deleting the run folder; sharing reports securely |
| ClearLanding maintainers | Keeping the code read-only and control-plane only; documenting what is read and sent; fixing reported issues. Not responsible for changes made to Azure resources by others (see [section 2](#2-read-only-by-design-no-changes-to-azure-resources)) |

## 8. Contact

Report a privacy or security concern by opening an issue in this repository. *[Maintainers: add a private contact or a SECURITY.md for sensitive reports.]*
