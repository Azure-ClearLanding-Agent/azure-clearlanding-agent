# Custom checklists (an ISV's or the customer's own requirements)

Use a custom checklist when the assessment must also answer "does this tenant meet *our* requirements?" - for
example the prerequisites an ISV sets for deploying its solution, or a customer's internal standard. Pass the file
with `--custom-checklist <file>` (repeatable) to `run`, `checklists` or `import`. The engine evaluates it next to the
review checklists, keeps a copy in `<run>/checklists/custom/`, lists it in the report as "<name> (custom)" and puts
failing items into the remediation plan. It is **not scored**, so maturity scores stay comparable across tenants.

## Format (the review-checklists JSON format)

```json
{
  "metadata": {"name": "Fabrikam SaaS prerequisites"},
  "items": [
    {"id": "ISV-01", "category": "Governance", "severity": "High",
     "text": "Every resource group carries the 'app' tag",
     "graph": "resourcecontainers | where type =~ 'microsoft.resources/subscriptions/resourcegroups' | project id, compliant = isnotempty(tostring(tags['app']))",
     "link": "https://contoso.example/requirements#tags"},
    {"id": "ISV-02", "category": "Network", "severity": "Medium",
     "text": "A private connection (ExpressRoute or VPN) to the ISV's network is agreed"}
  ]
}
```

- `text` is required; `id`, `category`, `subcategory`, `severity` (High / Medium / Low), `description` and `link`
  are optional. Items without a `guid` get a stable one.
- `graph` is an Azure Resource Graph query that returns **one row per resource with an `id` and a `compliant`
  column** (true / 1 when the resource meets the item). No rows means not applicable. Items without `graph` are
  listed for manual review (decisions, contracts, processes).
- Queries run read-only through Resource Graph, exactly like the official checklists. Test each one in Resource Graph
  Explorer first; prefer `=~` / `in~` for case-insensitive matches and `tostring(...)` around property paths.

`docs/custom-checklist-example.json` in the plugin is a starting point (tags, approved regions, TLS, Key Vault RBAC,
private access to storage, and a manual item).

## Writing one from a list of parameters

When the user gives you the parameters (for example "resources only in West Europe and Sweden Central, every
resource group tagged with `costcenter`, storage private"), turn each into one item: write the query for what Azure
Resource Graph can see and leave the rest as manual items. Show the file to the user before the run and mention in
the report notes which parameters could only be checked manually.
