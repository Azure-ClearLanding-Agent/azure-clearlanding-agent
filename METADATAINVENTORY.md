# Environment metadata inventory

**ClearLanding agent** (operationalizing Azure infra and sovereign assessment)

This file lists the environment metadata the ClearLanding agent reads from an Azure estate, where it is stored and whether it can reach the AI model. For accounts, hosting, data residency, retention and the read-only guarantee, see [PRIVACY.md](PRIVACY.md).

> **Status: draft for maintainer review.** Based on the version 2 documentation. Maintainers should confirm it against the code for each release.

## Scope in one sentence

ClearLanding reads **environment metadata**: control-plane configuration properties and settings that describe *how* the Azure estate is built and governed. It never reads **business content**: the company information stored *inside* Azure services. It **never creates, modifies or deletes** anything in Azure.

| Read (environment metadata) | Never read (business content) |
|---|---|
| A storage account's name, region, SKU, encryption and network settings | The blobs, files, tables or queues in it |
| A SQL server's firewall, auditing and backup configuration | The databases' rows, schemas' contents or query results |
| A key vault's existence, RBAC and network settings | Its secrets, keys or certificates |
| A VM's size, region, disk encryption and extensions | The disk contents, guest OS files or memory |
| An Azure OpenAI account's deployments, network and identity settings | Prompts, completions, fine-tuning files or indexes |
| Log Analytics workspace configuration and diagnostic settings | The log records stored in the workspace |

## Read-only guarantee

- Access is **read-only** throughout. Nothing is written to the tenant: no resource, policy, role assignment, PIM setting, Defender plan, budget, tag or lock is created, modified or deleted.
- The only Azure role required is **Reader**. Azure RBAC blocks any write or delete attempted with this role.
- The remediation plan is a recommendation. Implementing it is the customer's responsibility, outside the agent. The ClearLanding maintainers are not responsible for changes made to Azure resources by the customer, the assessor or any partner (see PRIVACY.md, section 2).

**Key for the tables below**

- **Stored:** `R` = run folder on the assessor's machine (`azgov-assessments/<tenant>_<timestamp>/`)
- **To AI:** whether the item can appear in a prompt sent to GitHub Copilot. *Summarised* = included as findings, counts and evidence rows in the assessment results. *On request* = only if Copilot opens the raw file for a drill-down question.
- **Personal data (GDPR):** whether the item can identify a person, directly or indirectly. This is the legal term; it applies to the people who hold roles, are named as contacts, or can be linked to an IP address, not to business content.

## 1. Environment metadata read from the tenant

| # | Category | Example property values | Source | Stored | To AI | Personal data (GDPR) |
|---|---|---|---|---|---|---|
| 1 | Tenant and scope identifiers | Tenant ID, management group IDs and names, subscription IDs and names | ARM, AzGovViz | R | Yes | No |
| 2 | Management-group hierarchy | Tree, subscription placement | AzGovViz | R | Summarised | No |
| 3 | Azure Policy settings | Definitions, initiatives, assignments, exemptions, compliance state, Sovereignty Baseline initiatives | AzGovViz, Resource Graph | R | Summarised | No |
| 4 | Role assignments (RBAC) | Principal, role, scope, custom role definitions, orphaned and classic admins | AzGovViz | R | Summarised; on request | **Yes:** user names, UPNs, object IDs of role holders (reduce with `--scrub-pii`) |
| 5 | Role-holder identities | Users, guests, groups and service principals that hold Azure roles | AzGovViz (Microsoft Graph) | R | Summarised; on request | **Yes** |
| 6 | Privileged Identity Management settings | Eligible and active assignments (needs Entra ID P2) | AzGovViz | R | Summarised; on request | **Yes** |
| 7 | Defender for Cloud settings | Plans per subscription, secure score, recommendations, security contacts | AzGovViz, Resource Graph | R | Summarised | **Possible:** security contact e-mail addresses |
| 8 | Resource inventory | Resource types, names, IDs, regions, SKUs, tags | Resource Graph | R | Summarised | Possible, if names or tags contain people's names |
| 9 | Resource configuration properties | Settings tested by ALZ / WAF / APRL / AKS checklist queries (encryption on/off, HTTPS only, diagnostics, zones, backup policy) | Resource Graph | R | Summarised | No |
| 10 | Network configuration | VNets, address ranges, peerings, **public IP addresses**, NSG rules, firewall and service firewall allow-lists (including client IP rules), private endpoints | AzGovViz, Resource Graph | R | Summarised; on request | **Possible:** IP addresses in allow-lists or client IP rules can identify an administrator or a site. Not reduced by `--scrub-pii`. Also security-sensitive (attack surface) |
| 11 | Monitoring configuration | Diagnostic settings, activity-log export, Log Analytics workspaces, alert rules (not the log records) | AzGovViz, Resource Graph | R | Summarised | No |
| 12 | Advisor recommendations | Reliability, security, cost, performance, service upgrade and retirement notices | Resource Graph | R | Summarised | No |
| 13 | Cost and budget settings | Budgets; consumption totals only with `--consumption` | AzGovViz | R | Summarised | No |
| 14 | Sovereignty configuration | Approved regions, customer-managed keys / Managed HSM in use, Customer Lockbox, the tenant's Azure Resource Manager data boundary (EU or Global), confidential VMs and containers, Azure Local and Arc estate | Resource Graph, ARM | R | Summarised | No |
| 15 | AI estate configuration | Azure OpenAI / AI Services, AI Foundry, Machine Learning, AI Search, model deployments, online and serverless model endpoints (authentication mode, public access), network and identity settings | Resource Graph, AzGovViz | R | Summarised | No |
| 16 | Migration tooling configuration | Azure Migrate (Azure Catalyst) projects, discovery sites, replication status | Resource Graph | R | Summarised | No |

This version does not read AI content-filter policies (including Prompt Shields), and system prompts are not visible in Azure Resource Manager; the report marks them for manual review.

A custom checklist (`--custom-checklist`, for example an ISV's requirements) runs the Resource Graph queries its author wrote, read-only like the official checklists; review those queries before a customer run.

## 2. Engagement inputs from the assessor

| # | Category | Examples | Stored | To AI | Personal data (GDPR) |
|---|---|---|---|---|---|
| 17 | Questionnaire answers | Regulations (GDPR, NIS2, DORA and others), classification level, sovereign target and boundary, AI frameworks, migration tools, checklists, output formats | R (`intake.json`) | Yes | No |
| 18 | Commercial inputs | Currency, partner day rates, contingency | R (`intake.json`) | Yes | No (commercially sensitive) |
| 19 | Session prompts | What the assessor types in Copilot CLI | Copilot CLI session | Yes | Whatever the assessor types |

## 3. Assessment results generated by the engine

| # | Output | Contents | Stored | To AI |
|---|---|---|---|---|
| 20 | `analysis/findings.json` | ~60 scored findings, domain scores, evidence rows | R | Yes |
| 21 | `analysis/layers.json` | Sovereignty, AI security and migration requirements, status and actions | R | Yes |
| 22 | `analysis/remediation-plan.json` | Work packages, schedule, partner effort and cost (recommendations only; never executed by the agent) | R | Yes |
| 23 | `analysis/checklists.assessed.json` | Checklist item verdicts and queries | R | Yes |
| 24 | `analysis/brief.md` | Compact summary for the AI step | R | Yes |
| 25 | `analysis/ai-insights.json` | AI-written summary, risks, roadmap, commentary | R | Returned by the model |
| 26 | `report/*.docx, .pdf, .html` | Assessment report, remediation plan, questionnaire | R | No (rendered locally) |

## 4. Options to read and send less

| Option | Effect |
|---|---|
| `--scrub-pii` | Reduces user names in role-assignment records. Does **not** mask IP addresses or e-mail addresses in other records |
| `--subscriptions` / `--management-group` | Limits the scope to selected subscriptions or a management group |
| `--skip-azgovviz` | Resource Graph and checklists only: no Microsoft Graph role-holder identities, no raw AzGovViz CSVs for drill-down, fewer findings |
| Omit `--consumption` (default) | No consumption totals |
| `--no-pim` | Skips PIM eligibility settings |
| EU data-residency Copilot | Assessor uses a GitHub Enterprise Cloud account with EU data residency and the policy "Restrict Copilot to data residency compliant models" enabled, so AI processing stays in the EU (see PRIVACY.md, section 5) |
| Skip the AI step | Nothing goes to GitHub Copilot. Run the engine directly from a terminal, then write `ai-insights.json` by hand or render the reports without the AI narrative |

**Known limitation: IP addresses.** No option masks IP addresses today. If the customer considers IP addresses personal or too sensitive to send, either skip the AI step or avoid drill-down questions on network CSV files. *[Maintainers: consider adding an IP-masking option.]*

## 5. Checklist before a customer run

- [ ] Customer understands that only environment metadata is read, never business content.
- [ ] Customer understands that the agent is **read-only**: it never creates, modifies or deletes Azure resources or settings, and implementing the remediation plan is the customer's responsibility, under its own change management.
- [ ] Assessor uses a **Reader-only** identity for the engagement (no Owner, Contributor or other write role), named and time-bound.
- [ ] Assessor will not approve any Copilot CLI command that writes to Azure.
- [ ] Customer has approved the scope, the read-only identity and the processing of assessment results by GitHub Copilot (plan, model and processing region named).
- [ ] Assessor uses Copilot Business or Enterprise. Individual plans are not used for customer work.
- [ ] If the customer requires EU processing: assessor's GitHub account belongs to an EU data-residency enterprise with the Copilot data residency policy enabled; otherwise the AI step is skipped.
- [ ] Customer agrees how IP addresses are handled (sent to Copilot, or AI step skipped).
- [ ] The engagement's data processing terms cover GitHub (and its model providers) as a sub-processor, or the AI step is skipped.
- [ ] Options to read and send less agreed (`--scrub-pii`, scope, `--skip-azgovviz`).
- [ ] Storage location and retention period for the run folder agreed.
- [ ] Access removed and run folder deleted or archived at the end of the engagement.
