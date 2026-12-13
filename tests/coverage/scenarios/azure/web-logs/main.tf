terraform {
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "= 4.81.0" }
  }
}

# Common free azurerm resources outside networking: a Linux App Service plan
# on the free F1 tier and a Log Analytics workspace (billed only for data
# sent to it; this scenario sends none).
resource "azurerm_service_plan" "this" {
  name                = "${var.prefix}-plan"
  resource_group_name = var.resource_group_name
  location            = var.location
  os_type             = "Linux"
  sku_name            = "F1"
  tags                = local.tags
}

resource "azurerm_log_analytics_workspace" "this" {
  name                = "${var.prefix}-logs"
  resource_group_name = var.resource_group_name
  location            = var.location
  sku                 = "PerGB2018"
  retention_in_days   = 30
  daily_quota_gb      = local.updated ? 0.1 : 0.05
  tags                = local.tags
}
