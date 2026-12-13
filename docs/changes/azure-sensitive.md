# Azure: role assignments, managed identities, Key Vault, storage accounts (README text)

Add to the README's "Azure (preview)" section, after "How tightly each change is limited". In the "Never granted" bullet of `docs/changes/azure-engine.md`, replace "`Microsoft.Authorization` actions (role assignments, role definitions, policy, locks), `assign/action` on managed identities" with "`Microsoft.Authorization` actions other than conditioned role assignment writes (below), `assign/action` on anything but the identities the plan uses". Remove "Role assignments", "Key Vault", "storage accounts" and "Resources that attach a user-assigned managed identity" from the list of types that stop the run.

---

### Access-control and secret-bearing types

These types can give someone access the plan doesn't show, so each is limited more tightly than a normal resource and checked again after the apply. The check runs after asplanned has removed its own roles and Azure has stopped honouring them, so nothing still running as the apply identity can change things behind it. If the check finds anything the plan didn't contain, asplanned says **ACCESS CHANGED OUTSIDE THE PLAN**, lists it, and exits with an error. It doesn't undo the change: review and undo it yourself.

**Role assignments (`azurerm_role_assignment`)**

- The run gets `roleAssignments/write` (and `/delete` for planned removals) at exactly each planned scope, through a role assignment carrying an Azure ABAC condition. The condition allows only the planned pairs of role definition and principal: assigning another role, or the planned role to anyone else, is refused by Azure. Removals are limited the same way, checked against the assignment being removed.
- The scope must already exist and be the subscription, a resource group or a resource in it. Management groups, other subscriptions and cross-tenant delegation are refused. `role_definition_id` or `role_definition_name`, `principal_id`, `scope` and `condition` must be known when you plan: assign a role to an identity created in the same plan in a later apply.
- Refused before anything is granted:
  - Any role assigned to the apply identity itself.
  - Roles that manage access: Owner, User Access Administrator, Role Based Access Control Administrator, and any role whose actions allow a `Microsoft.Authorization` write (role assignments or definitions, policy, locks, deny assignments, `elevateAccess`). Pass `--allow-privileged-role-assignments` if the plan really should assign one. The condition still limits the run to the planned principal.
  - asplanned's own temporary roles.
- After the apply, asplanned lists the assignments at and below each planned scope and compares them with a list taken just before: every new assignment must match a planned one exactly (scope, role, principal, condition, and name if the plan sets one), and every removed one must be a planned removal. It also checks that the apply identity has no role assignments other than asplanned's own.
- What the condition can't limit: an assignment's own `condition` and `description`, and assigning the planned pair at a scope below the planned one (the grant is inherited). The after-run check catches both, but only after the run: the planned principal could use such an assignment while the run lasts.
- What asplanned doesn't check: who is in a group the plan assigns a role to, or what a planned service principal's owners can do. Review the principals in the plan.

`azurerm_role_definition` still stops the run: Azure can't limit `roleDefinitions/write` to the planned actions, and changing a role changes every existing assignment of it. Create custom roles outside asplanned.

**User-assigned managed identities**

A resource that refers to a user-assigned identity (`identity_ids`, `user_assigned_identity_id`, …) gets `userAssignedIdentities/assign/action` on exactly that identity, nothing wider. The identity must already exist: a plan that creates an identity and attaches it is refused (apply the identity first). An identity reference that isn't known until apply is refused for the same reason. During the run, any resource the run can write could be given one of the plan's identities; all of those resources and identities are in the plan.

**Key Vault (`azurerm_key_vault`, `azurerm_key_vault_access_policy`)**

- Control plane only. Changes and deletes are exact; a new vault is granted `vaults/write` on its resource group, and asplanned first checks the group has no other vault (a group-wide write would reach their access policies) and no soft-deleted vault (a write could recover it, with its secrets and policies). After the apply, any vault or storage account that appeared in such a group without being in the plan is reported.
- A plan that writes a vault that already exists (its properties or access policies) is refused unless you pass `--allow-key-vault-writes`; see the risk below. `azurerm_key_vault_access_policy` gets `vaults/accessPolicies/write` on its vault (the group, with the same check, if the vault is new).
- Refused: access policies for the apply identity, policies whose object IDs aren't known when you plan, switching a vault from Azure RBAC back to access policies, and the deprecated `contact` block (data plane).
- Deleting a vault: the provider purges it unless purge protection is on or the provider sets `purge_soft_delete_on_destroy = false`. asplanned then grants `deletedVaults/purge/action` on exactly that vault's deleted-vault entry.
- After the apply, asplanned compares each vault's access policies, `enableRbacAuthorization` and network and deployment settings (`publicNetworkAccess`, `networkAcls.defaultAction`, `enabledFor…`) with a copy read before: a policy added or widened must match the plan exactly, a removed one must be planned, and none may name the apply identity.
- **Risk:** `vaults/write` and `accessPolicies/write` can't be limited to particular object IDs. On a vault that uses access policies, anything running as the apply identity during the run could add a policy for itself, read the vault's secrets, and remove the policy before the check runs. The check catches lasting changes only; the vault's Activity Log records the policy writes. That is why writes to existing vaults need `--allow-key-vault-writes`. Use Azure RBAC vaults (`rbac_authorization_enabled = true`) for vaults holding secrets: then access comes only through role assignments, which the condition limits.

**Storage accounts (`azurerm_storage_account`)**

- Management plane only. Set `features { storage { data_plane_available = false } }` in the azurerm provider: with the data plane on (the default), the provider reads every account's keys to call the blob and queue services, and asplanned refuses the plan. `queue_properties` and `static_website` (data plane) are refused.
- Changes and deletes are exact. A new account is granted `storageAccounts/write` on its resource group, after checking the group has no other storage account. `blobServices/write` and `fileServices/write` are added only when the configuration sets `blob_properties` or `share_properties`.
- `listKeys/action` is granted only when the configuration uses the account's keys or connection strings (`primary_access_key`, `primary_connection_string`, …) and the account already exists, on exactly that account. Without it the provider carries on and leaves the key attributes empty. After the apply, asplanned compares each planned account's access settings (`allowBlobPublicAccess`, `allowSharedKeyAccess`, `publicNetworkAccess`, `networkAcls.defaultAction`, local users, SFTP, the default share permission) with a copy read before; a change the plan doesn't make is reported. **Risk:** the keys give full access to the account's data, and anything running as the apply identity during that run can read them. A plan that uses a new account's keys is refused: apply the account first.

Tested live in a real subscription with a no-permission apply identity: identities, a storage account (create, identity change, destroy), role assignments by role name at a group and an account (create, delete, replace), identity attach, listKeys, and the refusals. A command run as the apply identity under a plan's grants was refused by Azure when it tried to assign the planned role to another principal, another role to the planned principal, Owner, any role to itself, the planned pair at a wider scope, or attach an identity the plan doesn't use. Key Vault is covered by unit tests only so far: the test subscription didn't have the Key Vault provider registered.
