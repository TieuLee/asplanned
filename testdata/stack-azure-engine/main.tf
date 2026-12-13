# Live test stack for the generic Azure mapping: types that cost nothing
# while idle. The resource group is created first, outside asplanned.
#
#   phase 1: create everything (creates in the group, links to new resources)
#   phase 2: change tags, add a child to an existing parent, link to existing
#            resources (parent-tier creates, exact joins)
#   sibling: a new security rule and subnet next to existing ones the plan
#            doesn't change: asplanned refuses before granting
#   extra:   an unplanned resource, for the refused-change test
terraform {
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
  }
}

provider "azurerm" {
  features {}
  resource_provider_registrations = "none"
}

variable "rg" { default = "asplanned-azure-engine-rg" }
variable "phase" { default = 1 }
variable "extra" { default = false }
variable "sibling" { default = false }

locals {
  loc  = "uksouth"
  tags = { phase = tostring(var.phase) }
  p2   = var.phase >= 2 ? 1 : 0
}

resource "azurerm_virtual_network" "v" {
  name                = "asplanned-azure-engine-vnet"
  resource_group_name = var.rg
  location            = local.loc
  address_space       = ["10.70.0.0/16"]
  tags                = local.tags
}
resource "azurerm_subnet" "s" {
  name                 = "app"
  resource_group_name  = var.rg
  virtual_network_name = azurerm_virtual_network.v.name
  address_prefixes     = ["10.70.1.0/24"]
}
resource "azurerm_subnet" "later" {
  count                = var.sibling ? 1 : 0
  name                 = "later"
  resource_group_name  = var.rg
  virtual_network_name = azurerm_virtual_network.v.name
  address_prefixes     = ["10.70.2.0/24"]
}
resource "azurerm_application_security_group" "web" {
  name                = "asplanned-azure-engine-asg"
  resource_group_name = var.rg
  location            = local.loc
  tags                = local.tags
}
resource "azurerm_network_security_group" "n" {
  name                = "asplanned-azure-engine-nsg"
  resource_group_name = var.rg
  location            = local.loc
  tags                = local.tags
}
resource "azurerm_network_security_rule" "https" {
  name                                       = "https"
  resource_group_name                        = var.rg
  network_security_group_name                = azurerm_network_security_group.n.name
  priority                                   = 100
  direction                                  = "Inbound"
  access                                     = "Allow"
  protocol                                   = "Tcp"
  source_port_range                          = "*"
  destination_port_range                     = "443"
  source_address_prefix                      = "10.70.0.0/16"
  destination_application_security_group_ids = [azurerm_application_security_group.web.id]
}
resource "azurerm_network_security_rule" "ssh" {
  count                                      = var.sibling ? 1 : 0
  name                                       = "ssh"
  resource_group_name                        = var.rg
  network_security_group_name                = azurerm_network_security_group.n.name
  priority                                   = 110
  direction                                  = "Inbound"
  access                                     = "Allow"
  protocol                                   = "Tcp"
  source_port_range                          = "*"
  destination_port_range                     = "22"
  source_address_prefix                      = "10.70.0.0/16"
  destination_application_security_group_ids = [azurerm_application_security_group.web.id]
}
resource "azurerm_subnet_network_security_group_association" "a" {
  subnet_id                 = azurerm_subnet.s.id
  network_security_group_id = azurerm_network_security_group.n.id
}
resource "azurerm_route_table" "r" {
  name                = "asplanned-azure-engine-rt"
  resource_group_name = var.rg
  location            = local.loc
  tags                = local.tags
}
resource "azurerm_route" "local" {
  name                = "to-vnet"
  resource_group_name = var.rg
  route_table_name    = azurerm_route_table.r.name
  address_prefix      = "10.80.0.0/16"
  next_hop_type       = "VnetLocal"
}
resource "azurerm_subnet_route_table_association" "a" {
  subnet_id      = azurerm_subnet.s.id
  route_table_id = azurerm_route_table.r.id
}
resource "azurerm_network_interface" "nic" {
  name                = "asplanned-azure-engine-nic"
  resource_group_name = var.rg
  location            = local.loc
  tags                = local.tags
  ip_configuration {
    name                          = "ip"
    subnet_id                     = azurerm_subnet.s.id
    private_ip_address_allocation = "Dynamic"
  }
}
resource "azurerm_network_interface" "nic2" {
  count               = local.p2
  name                = "asplanned-azure-engine-nic2"
  resource_group_name = var.rg
  location            = local.loc
  ip_configuration {
    name                          = "ip"
    subnet_id                     = azurerm_subnet.s.id
    private_ip_address_allocation = "Dynamic"
  }
}
resource "azurerm_user_assigned_identity" "i" {
  name                = "asplanned-azure-engine-id"
  resource_group_name = var.rg
  location            = local.loc
  tags                = local.tags
}
resource "azurerm_availability_set" "as" {
  name                         = "asplanned-azure-engine-as"
  resource_group_name          = var.rg
  location                     = local.loc
  platform_fault_domain_count  = 2
  platform_update_domain_count = 2
  tags                         = local.tags
}
resource "azurerm_proximity_placement_group" "ppg" {
  name                = "asplanned-azure-engine-ppg"
  resource_group_name = var.rg
  location            = local.loc
  tags                = local.tags
}
resource "azurerm_ip_group" "ips" {
  name                = "asplanned-azure-engine-ipg"
  resource_group_name = var.rg
  location            = local.loc
  cidrs               = ["10.90.0.0/24"]
  tags                = local.tags
}
resource "azurerm_local_network_gateway" "onprem" {
  name                = "asplanned-azure-engine-lng"
  resource_group_name = var.rg
  location            = local.loc
  gateway_address     = "203.0.113.10"
  address_space       = ["10.99.0.0/16"]
  tags                = local.tags
}
resource "azurerm_route_filter" "rf" {
  name                = "asplanned-azure-engine-rf"
  resource_group_name = var.rg
  location            = local.loc
  tags                = local.tags
}
resource "azurerm_shared_image_gallery" "g" {
  name                = "asplanned_azure_engine_gal"
  resource_group_name = var.rg
  location            = local.loc
  tags                = local.tags
}
resource "azurerm_shared_image" "img" {
  count               = local.p2
  name                = "asplanned-azure-engine-img"
  gallery_name        = azurerm_shared_image_gallery.g.name
  resource_group_name = var.rg
  location            = local.loc
  os_type             = "Linux"
  identifier {
    publisher = "asplanned"
    offer     = "test"
    sku       = "test"
  }
}
resource "azurerm_ssh_public_key" "k" {
  name                = "asplanned-azure-engine-key"
  resource_group_name = var.rg
  location            = local.loc
  public_key          = file("${path.module}/test_key.pub")
  tags                = local.tags
}

# Not in the reviewed plan: the refused-change test applies a plan with it
# using the grants for one without.
resource "azurerm_network_security_group" "extra" {
  count               = var.extra ? 1 : 0
  name                = "asplanned-azure-engine-unplanned"
  resource_group_name = var.rg
  location            = local.loc
}
