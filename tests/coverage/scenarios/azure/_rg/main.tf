terraform {
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "= 4.81.0" }
  }
}

# The resource group each Azure scenario deploys into. asplanned refuses a
# plan that creates a group and resources in it, so it is applied first, on
# its own.
resource "azurerm_resource_group" "this" {
  name     = var.resource_group_name
  location = var.location
  tags     = local.base_tags
}
