# Azure Verified Module for network security groups. Like most current AVM
# resource modules it uses the azapi provider, not azurerm.
terraform {
  required_providers {
    azapi   = { source = "Azure/azapi", version = "= 2.14.0" }
    azurerm = { source = "hashicorp/azurerm", version = "= 4.81.0" }
  }
}

provider "azapi" {
  subscription_id = var.subscription_id
}

module "nsg" {
  source = "git::https://github.com/Azure/terraform-azurerm-avm-res-network-networksecuritygroup.git?ref=716c5c3f3cb6ee0867a94cce247e03587bb8120f" # v0.7.0

  name             = "${var.prefix}-avm-nsg"
  location         = var.location
  parent_id        = local.rg_id
  enable_telemetry = false
  tags             = local.tags
}
