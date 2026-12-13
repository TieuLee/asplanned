# Azure: every azurerm type (README text)

Replace the "How tightly each change is limited" list and the "Supported so far" paragraph in the README's "Azure (preview)" section with:

---

How tightly each change is limited:

- **Changes and deletes:** on the exact resource ID from the plan, for that resource's type only. asplanned checks that the ID really is a resource of the planned type, in the subscription you apply to.
- **Creates:** on the resource the new one goes in, when it already exists (a new subnet is granted `subnets/write` on its virtual network only). Otherwise, on the resource group, limited to the resource's type. A role can't be assigned on something that doesn't exist yet. Create resource groups in their own apply first: asplanned refuses a plan that creates a group and resources in it.
- **What a create grant also covers:** a grant on a group or parent covers the existing resources of that type there too. For most types this is the price of creating something. For two kinds of type it is too much, so before granting, asplanned lists the existing resources of the type at that scope (as the granter) and refuses if any isn't changed by the plan:
  - Types that **run code or carry a managed identity**, and the code their parent runs: virtual machines and scale sets, logic apps, container groups, Batch, Databricks, HDInsight, Spring apps, ML computes, automation runbooks, schedules and webhooks, data factory pipelines and the like. Rewriting an existing one would run code as its identity.
  - **Network security settings:** virtual networks and subnets, network interfaces, security groups and rules, route tables and routes, firewall rules on databases and caches, Azure Firewall and WAF policies, load balancers. Rewriting an existing one could open the network.
  - **Links** to resources created in the same plan (the `join` grant goes on the group for that type).
  For example, adding a rule to a security group that already has rules outside the plan is refused. Apply it with a reviewed change to the other rules, or without asplanned. Something created by someone else while the run is in progress isn't caught. The list is shown in `--dry-run`.
- **Links:** when a change refers to another resource by ID (a network interface's subnet, a subnet's network security group, a rule's application security group), asplanned grants Azure's `join` action on exactly that resource. If the linked resource is created in the same plan, the grant goes on its resource group instead, with the check above. Join actions come only from attributes that hold IDs (`subnet_id`, `*_ids`), never from tags or descriptions. A join granted at a scope can be used by any resource in the run, but only on resources the plan links to. Associations, such as a route table on a subnet, write the subnet, and removing one never grants a delete. The only associations supported are the subnet ones (security group, route table, NAT gateway).
- **Deleting a resource group** deletes everything in it, without Azure checking permissions on each resource. asplanned refuses unless everything in the group is also deleted by the plan. Deleting any other parent (a SQL server, an automation account) deletes its children too: that is what the reviewed delete does.
- **Code the plan hides:** `custom_data`, `user_data` and extension blocks on virtual machines and scale sets show as "(sensitive value)" in a plan. Creating or changing them is refused for now.
- **Creating a resource group** grants `resourceGroups/write` on the subscription, so during that run a provider could also create other groups or change tags on existing ones. Apply resource groups in a small run of their own.
- **Reads** stay broad: `*/read` on each resource group the run touches. Some resources return settings in plain text when read (automation variables that aren't encrypted, container environment variables that aren't secure, literal parameters in logic app definitions). A provider could read those.
- **Never granted:** `Microsoft.Authorization` actions (role assignments, role definitions, policy, locks), `assign/action` on managed identities, wildcards, and anything outside the target subscription.

The granter's login: Terraform runs as the same OS user as asplanned. asplanned clears `ARM_*` and `AZURE_*` variables and points the Azure CLI at an empty directory, but a provider can still read the granter's Azure CLI token cache from `~/.azure` by its path. asplanned warns when it finds one. In CI, have a separate job or step do the granting, or run the apply as another OS user or in a container without that directory. With `--github-oidc`, Terraform gets the apply identity's GitHub token, so the granter's federated credential must not accept it: give it a different audience **and** a different subject (for example a GitHub `environment:` the apply job doesn't use).

Supported types: asplanned covers 667 of the 1,141 resource types in `hashicorp/azurerm` v4.81.0. The table comes from `tools/genazure`, which reads the provider's source (documented import IDs, and each resource's Create function for the attributes that build the ID), the provider schema, and `az provider operation list`. A type is supported only if Azure defines `<type>/write` for it. Real applies, updates and destroys were tested with networking, compute placement, identity, gallery and SSH key types. `--dry-run` marks the other types. A type may need Azure actions beyond its own write and delete (starting, publishing, validating), and those fail the apply until asplanned maps them.

These stop the run, with the reason. Support for them is planned, with checks after the apply:

- Role assignments and definitions, other access grants (database AD administrators, Kusto principal assignments, users), Key Vault, policy, locks, federated identity credentials, Defender and Sentinel settings, and template deployments.
- VM and scale set extensions and run commands: they run code that can use the machine's identity.
- Types whose ID is another resource's (an API's policy, for example), so a grant would cover the whole resource.
- Types whose provider reads back keys, secrets or connection strings with list-keys style POST actions, for example storage accounts, Cosmos DB, container registries and AKS.
- Data-plane resources (storage containers and blobs, Key Vault secrets).
- Resources that attach a user-assigned managed identity. These need `assign/action`.
- Associations other than the subnet ones, for example storage account network rules and customer-managed keys. These need write on the whole account.
- Extension resources, subscription-level resources, Terraform IDs that join two resources, and types whose ID asplanned can't build from the plan.

`asplanned exec --dry-run` shows each resource's tier (exact, parent resource, resource group, subscription), every scope and action, and the checks the granter runs before anything is granted.

Regenerating the table:

```bash
git clone --depth 1 --branch v4.81.0 --filter=blob:none --sparse https://github.com/hashicorp/terraform-provider-azurerm.git azurerm
(cd azurerm && git sparse-checkout set website/docs/r internal/services)
terraform providers schema -json | gzip > schema.json.gz   # in a stack pinning azurerm 4.81.0
az provider operation list -o json | gzip > ops.json.gz
az provider list --query "[].{ns:namespace, types:resourceTypes[].{t:resourceType, v:apiVersions}}" -o json | gzip > api.json.gz
go run ./tools/genazure -src azurerm -schema schema.json.gz -ops ops.json.gz -api api.json.gz
```
