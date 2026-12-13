# Azure: every azurerm type (README text)

Replace the "How tightly each change is limited" list and the "Supported so far" paragraph in the README's "Azure (preview)" section with:

---

How tightly each change is limited:

- **Changes and deletes:** on the exact resource ID from the plan, for that resource's type only. asplanned checks that the ID really is a resource of the planned type, in the subscription you apply to.
- **Creates:** on the resource the new one goes in, when it already exists (a new subnet is granted `subnets/write` on its virtual network only). Otherwise, on the resource group, limited to the resource's type. A role can't be assigned on something that doesn't exist yet. Create resource groups in their own apply first: asplanned refuses a plan that creates a group and resources in it.
- **Links:** when a change refers to another resource by ID (a network interface's subnet, a subnet's network security group, a rule's application security group), asplanned grants Azure's `join` action on exactly that resource. If the linked resource is created in the same plan, the grant goes on its resource group instead. Associations, such as a route table on a subnet, write the subnet. Removing one never grants a delete.
- Join actions come only from attributes that hold IDs (`subnet_id`, `*_ids`), never from tags or descriptions.
- **Creating a resource group** grants `resourceGroups/write` on the subscription, so during that run a provider could also create other groups or change tags on existing ones. Apply resource groups in a small run of their own.
- **Never granted:** `Microsoft.Authorization` actions (role assignments, role definitions, policy, locks), `assign/action` on managed identities, wildcards, and anything outside the target subscription.

Supported types: asplanned covers 675 of the 1,141 resource types in `hashicorp/azurerm` v4.81.0. The table comes from `tools/genazure`, which reads the provider's source (documented import IDs, and each resource's Create function for the attributes that build the ID), the provider schema, and `az provider operation list`. A type is supported only if Azure defines `<type>/write` for it. Real applies, updates and destroys were tested with networking, compute placement, identity, gallery and SSH key types.

These stop the run, with the reason. Support for them is planned, with checks after the apply:

- Role assignments and definitions, other access grants (database AD administrators, Kusto principal assignments, users), Key Vault, policy, locks, federated identity credentials, Defender and Sentinel settings, and template deployments.
- VM and scale set extensions and run commands: they run code that can use the machine's identity.
- Types whose ID is another resource's (an API's policy, for example), so a grant would cover the whole resource.
- Types whose provider reads back keys, secrets or connection strings with list-keys style POST actions, for example storage accounts, Cosmos DB, container registries and AKS.
- Data-plane resources (storage containers and blobs, Key Vault secrets).
- Resources that attach a user-assigned managed identity. These need `assign/action`.
- Extension resources, subscription-level resources, Terraform IDs that join two resources, and types whose ID asplanned can't build from the plan.

`asplanned exec --dry-run` shows each resource's tier (exact, parent resource, resource group, subscription) and every scope and action before anything is granted.

Regenerating the table:

```bash
git clone --depth 1 --branch v4.81.0 --filter=blob:none --sparse https://github.com/hashicorp/terraform-provider-azurerm.git azurerm
(cd azurerm && git sparse-checkout set website/docs/r internal/services)
terraform providers schema -json | gzip > schema.json.gz   # in a stack pinning azurerm 4.81.0
az provider operation list -o json | gzip > ops.json.gz
go run ./tools/genazure -src azurerm -schema schema.json.gz -ops ops.json.gz
```
