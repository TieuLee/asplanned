# Test stack for Azure: networking and identity types, all free when idle.
# The resource group is created first, outside asplanned (see the README).
terraform {
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
  }
}

provider "azurerm" {
  features {}
  resource_provider_registrations = "none"
}

locals {
  rg  = "asplanned-test-rg"
  loc = "uksouth"
}

resource "azurerm_virtual_network" "v" {
  name                = "asplanned-vnet"
  resource_group_name = local.rg
  location            = local.loc
  address_space       = ["10.50.0.0/16"]
}
resource "azurerm_subnet" "s" {
  name                 = "app"
  resource_group_name  = local.rg
  virtual_network_name = azurerm_virtual_network.v.name
  address_prefixes     = ["10.50.1.0/24"]
}
resource "azurerm_network_security_group" "n" {
  name                = "asplanned-nsg"
  resource_group_name = local.rg
  location            = local.loc
}
resource "azurerm_network_security_rule" "https" {
  name                        = "https"
  resource_group_name         = local.rg
  network_security_group_name = azurerm_network_security_group.n.name
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "443"
  source_address_prefix       = "10.50.0.0/16"
  destination_address_prefix  = "*"
}
resource "azurerm_subnet_network_security_group_association" "a" {
  subnet_id                 = azurerm_subnet.s.id
  network_security_group_id = azurerm_network_security_group.n.id
}
resource "azurerm_route_table" "r" {
  name                = "asplanned-rt"
  resource_group_name = local.rg
  location            = local.loc
}
resource "azurerm_route" "local" {
  name                = "to-vnet"
  resource_group_name = local.rg
  route_table_name    = azurerm_route_table.r.name
  address_prefix      = "10.60.0.0/16"
  next_hop_type       = "VnetLocal"
}
resource "azurerm_subnet_route_table_association" "a" {
  subnet_id      = azurerm_subnet.s.id
  route_table_id = azurerm_route_table.r.id
}
resource "azurerm_application_security_group" "g" {
  name                = "asplanned-asg"
  resource_group_name = local.rg
  location            = local.loc
}
resource "azurerm_user_assigned_identity" "i" {
  name                = "asplanned-id"
  resource_group_name = local.rg
  location            = local.loc
}
