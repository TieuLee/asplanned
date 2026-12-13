# Azure Verified Module for user-assigned managed identities (azurerm and
# azapi).
terraform {
  required_providers {
    azapi   = { source = "Azure/azapi", version = "= 2.14.0" }
    azurerm = { source = "hashicorp/azurerm", version = "= 4.81.0" }
  }
}

provider "azapi" {
  subscription_id = var.subscription_id
}

module "identity" {
  source = "git::https://github.com/Azure/terraform-azurerm-avm-res-managedidentity-userassignedidentity.git?ref=7a0c461789f0177a0b666378924cd5d33196ef8a" # v0.6.0

  name                = "${var.prefix}-avm-id"
  location            = var.location
  resource_group_name = var.resource_group_name
  enable_telemetry    = false
  tags                = local.tags
}
