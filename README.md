# Azure ClearLanding Agent

[![tests](https://github.com/Azure-ClearLanding-Agent/azure-clearlanding-agent/actions/workflows/tests.yml/badge.svg)](https://github.com/Azure-ClearLanding-Agent/azure-clearlanding-agent/actions/workflows/tests.yml)

A GitHub Copilot CLI plugin that assesses an Azure tenant the way a landing-zone consultant would: a short
questionnaire, AzGovViz and the Azure review checklists evaluated with Resource Graph, sovereignty, AI security and
migration readiness layers, an AI-written analysis, and Word / PDF / HTML deliverables with a remediation project
plan and a partner time and cost estimate. Read-only - it never changes Azure resources. No access to the tenant?
It also assesses an existing AzGovViz export (output folder, zip or HTML report) and says what that evidence cannot
cover ([details](versions/v2/README.md#without-access-to-the-tenant-azgovviz-export)).

**[Read the current version's documentation](versions/v2/README.md)** ·
**[Sample report (PDF)](versions/v2/docs/sample-report.pdf)** ·
**[Sample report (Word)](versions/v2/docs/sample-report.docx)** ·
**[Sample remediation plan (Word)](versions/v2/docs/sample-remediation-plan.docx)**

## Disclaimer

The ClearLanding Agent is not a Microsoft product or service.

The agent is intended to support assessments, not to replace professional judgment. We strongly recommend that a qualified professional review all findings and recommendations in the context of your environment before you implement any recommended changes.

## Requirements

**GitHub Copilot plan.** ClearLanding agent runs in GitHub Copilot CLI, which is included in every Copilot plan.

| Plan | Works | Recommended use |
|---|---|---|
| Copilot Free / Student | Yes | Try it out: auto model selection only, small AI credit allowance |
| Copilot Pro | Yes | Individual trials |
| Copilot Pro+ / Max | Yes | Consultants running regular assessments with premium models |
| Copilot Business / Enterprise | Yes, if allowed by your admin | Partner teams. Your organization's Copilot policies must allow Copilot CLI, the models you use and this plugin marketplace |

Not supported: GitHub Enterprise Server (Copilot is not available there).

Each full assessment uses GitHub AI credits. For customer work, we recommend Copilot Pro+, Business or Enterprise.

**Azure access.** Read-only access to the tenant you assess - or, without any access, the customer's AzGovViz output ([AzGovViz-only assessment](versions/v2/README.md#without-access-to-the-tenant-azgovviz-export)).

## Install

```bash
copilot plugin marketplace add Azure-ClearLanding-Agent/azure-clearlanding-agent
copilot plugin install azgovviz-assessment@azure-clearlanding-agent
copilot plugin list        # -> azgovviz-assessment@azure-clearlanding-agent (v2.1.0)
```

Then start `copilot` and run `/azgov-doctor <tenant-id>`. Prerequisites, permissions, sign-in and usage are in
the [version 2 documentation](versions/v2/README.md#install).

Update later with `copilot plugin marketplace update azure-clearlanding-agent` and
`copilot plugin update azgovviz-assessment@azure-clearlanding-agent`.

Installed from the earlier repository `kloba/azgovviz-assessment-plugin`? It moved here. Switch once:

```bash
copilot plugin uninstall azgovviz-assessment@azgovviz-assessment-marketplace
copilot plugin marketplace remove azgovviz-assessment-marketplace
# then the install commands above
```

## Versions

The repository keeps every major version side by side; the marketplace publishes one of them.

| Folder | Version | Status | What it adds |
|---|---|---|---|
| [`versions/v2`](versions/v2/README.md) | 2.1.0 | **published** | Questionnaire, Word deliverables, sovereignty / AI security / migration layers, remediation project plan with partner estimate; 2.1: assessment from an AzGovViz export without tenant access |
| [`versions/v1`](versions/v1/README.md) | 1.1.0 | kept | AzGovViz + review checklists, scored findings, AI analysis, PDF and HTML report |

A kept version can still be installed straight from its folder, for example
`copilot plugin install Azure-ClearLanding-Agent/azure-clearlanding-agent:versions/v1` (uninstall the published
plugin first - every version uses the plugin name `azgovviz-assessment`).

### Working with versions

- Fixes to the published version go into its folder (`versions/v2`); bump `version` in its `plugin.json` and in
  `.github/plugin/marketplace.json` together.
- A new major version starts as a copy of the current folder (`versions/v3`), is developed and tested there, and
  is published by pointing the marketplace entry's `source` (and `version`) at it. The previous folder stays.
- CI checks that every version's `plugin.json` is valid, that exactly one version is published and that its
  manifest matches the marketplace (`.github/scripts/check_marketplace.py`), and runs the unit tests of every
  version (`.github/scripts/test_plugins.py`).

```
.github/plugin/marketplace.json   the published version (source: ./versions/v2)
.github/workflows/tests.yml       CI: manifests + unit tests of every version (Linux, Windows, macOS)
versions/v2/                      plugin.json, agents/, commands/, skills/, tests/, docs/, README.md
versions/v1/                      the same layout, frozen at 1.1.0
```

## Authors

- Taras Kloba ([@kloba](https://github.com/kloba))
- Roman Russev ([@RomanR-Tech](https://github.com/RomanR-Tech))

## License

[MIT](LICENSE). AzGovViz and the Azure review checklists are downloaded at run time from their own repositories and
are not redistributed; see the credits in each version's README.
