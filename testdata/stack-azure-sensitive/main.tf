# Live test stack for the sensitive Azure types: role assignments, managed
# identity use, Key Vault and its access policies, storage accounts. All of
# it costs nothing while idle (Key Vault standard bills per operation). The
# resource group is created first, outside asplanned.
#
#   phase 1: two identities, a vault, an access policy, a storage account, a
#            role assignment (Reader on the group, looked up by name)
#   phase 2: the account uses identity a (assign/action on exactly it), the
#            access policy changes, Reader is replaced by Storage Blob Data
#            Reader on the account, and (with key.tf.phase2 copied to
#            key.tf) an output uses the account's key: listKeys on exactly
#            that account
#   bad:     refused plans and unplanned changes:
#            owner      assigns Owner              (refused before granting)
#            self       assigns a role to the apply identity (refused)
#            newid      uses an identity created in the same plan (refused)
#            vault2     creates a second vault in the group (refused)
#            other      assigns the planned role to another principal, and
#            wrongrole  another role to the planned principal, both on the
#                       account where phase 2 has a conditioned grant (Azure
#                       refuses)
#            identity_b uses identity b instead of a (Azure refuses)
#            policy     adds an access policy for another principal (Azure
#                       allows accessPolicies/write: the after-run check
#                       must catch it)
terraform {
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
  }
}

provider "azurerm" {
  features {
    storage {
      data_plane_available = false
    }
  }
  resource_provider_registrations = "none"
}

variable "rg" { default = "asplanned-azure-sensitive-rg1" }
variable "phase" { default = 1 }
variable "bad" { default = "" }
variable "suffix" {}
variable "target" { description = "object ID the plan grants access to" }
variable "other" { description = "object ID the plan doesn't contain" }
variable "apply" { description = "object ID of the apply identity" }
variable "tenant" {}
variable "kv" {
  description = "include the Key Vault resources: asplanned refuses them for now, so a plan with kv=true must stop before granting"
  default     = false
}

locals {
  loc = "uksouth"
  p2  = var.phase >= 2
}

data "azurerm_resource_group" "g" { name = var.rg }

resource "azurerm_user_assigned_identity" "a" {
  name                = "asplanned-azure-sensitive-id-a"
  resource_group_name = var.rg
  location            = local.loc
}
resource "azurerm_user_assigned_identity" "b" {
  name                = "asplanned-azure-sensitive-id-b"
  resource_group_name = var.rg
  location            = local.loc
}
resource "azurerm_user_assigned_identity" "new" {
  count               = var.bad == "newid" ? 1 : 0
  name                = "asplanned-azure-sensitive-id-new"
  resource_group_name = var.rg
  location            = local.loc
}

resource "azurerm_key_vault" "v" {
  count                      = var.kv ? 1 : 0
  name                       = "asplazsens-${var.suffix}"
  resource_group_name        = var.rg
  location                   = local.loc
  tenant_id                  = var.tenant
  sku_name                   = "standard"
  soft_delete_retention_days = 7
  rbac_authorization_enabled = false
  tags                       = { phase = tostring(var.phase) }
}
resource "azurerm_key_vault" "v2" {
  count                      = var.bad == "vault2" ? 1 : 0
  name                       = "asplazsens2-${var.suffix}"
  resource_group_name        = var.rg
  location                   = local.loc
  tenant_id                  = var.tenant
  sku_name                   = "standard"
  soft_delete_retention_days = 7
}
resource "azurerm_key_vault_access_policy" "target" {
  count              = var.kv ? 1 : 0
  key_vault_id       = azurerm_key_vault.v[0].id
  tenant_id          = var.tenant
  object_id          = var.target
  secret_permissions = local.p2 ? ["Get", "List"] : ["Get"]
}
resource "azurerm_key_vault_access_policy" "other" {
  count              = var.bad == "policy" ? 1 : 0
  key_vault_id       = azurerm_key_vault.v[0].id
  tenant_id          = var.tenant
  object_id          = var.other
  secret_permissions = ["Get", "List"]
}

resource "azurerm_storage_account" "s" {
  name                            = "asplazsens${var.suffix}"
  resource_group_name             = var.rg
  location                        = local.loc
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  allow_nested_items_to_be_public = false
  dynamic "identity" {
    for_each = local.p2 || var.bad == "newid" ? [1] : []
    content {
      type = "UserAssigned"
      identity_ids = [var.bad == "newid" ? azurerm_user_assigned_identity.new[0].id : (
      var.bad == "identity_b" ? azurerm_user_assigned_identity.b.id : azurerm_user_assigned_identity.a.id)]
    }
  }
}

resource "azurerm_role_assignment" "reader" {
  count                = local.p2 ? 0 : 1
  scope                = data.azurerm_resource_group.g.id
  role_definition_name = "Reader"
  principal_id         = var.target
  principal_type       = "ServicePrincipal"
}
resource "azurerm_role_assignment" "blob" {
  count                = local.p2 ? 1 : 0
  scope                = azurerm_storage_account.s.id
  role_definition_name = "Storage Blob Data Reader"
  principal_id         = var.target
  principal_type       = "ServicePrincipal"
}
locals {
  bad_roles = {
    owner     = { role = "Owner", who = var.target, scope = data.azurerm_resource_group.g.id }
    self      = { role = "Reader", who = var.apply, scope = data.azurerm_resource_group.g.id }
    other     = { role = "Storage Blob Data Reader", who = var.other, scope = azurerm_storage_account.s.id }
    wrongrole = { role = "Storage Blob Data Contributor", who = var.target, scope = azurerm_storage_account.s.id }
  }
}
resource "azurerm_role_assignment" "bad" {
  for_each             = { for k, v in local.bad_roles : k => v if k == var.bad }
  scope                = each.value.scope
  role_definition_name = each.value.role
  principal_id         = each.value.who
  principal_type       = "ServicePrincipal"
}
