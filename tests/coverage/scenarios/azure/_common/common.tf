# Copied into every Azure scenario by run.sh. Do not add resources here.
# Each scenario declares its providers (a module may have only one
# required_providers block), always including azurerm = 4.81.0.
terraform {
  required_version = ">= 1.6"
}

variable "prefix" {
  description = "Name prefix for everything the scenario creates."
  type        = string
  validation {
    condition     = startswith(var.prefix, "asplanned-coverage-ci-")
    error_message = "prefix must start with asplanned-coverage-ci-."
  }
}

variable "stage" {
  type    = string
  default = "apply"
  validation {
    condition     = contains(["apply", "update"], var.stage)
    error_message = "stage is apply or update."
  }
}

variable "subscription_id" {
  type = string
}

variable "resource_group_name" {
  description = "Resource group the scenario deploys into, created first by the _rg scenario."
  type        = string
  validation {
    condition     = startswith(var.resource_group_name, "asplanned-coverage-ci-")
    error_message = "resource_group_name must start with asplanned-coverage-ci-."
  }
}

variable "location" {
  type    = string
  default = "northeurope"
}

provider "azurerm" {
  features {}
  subscription_id                 = var.subscription_id
  resource_provider_registrations = "none"
}

locals {
  updated   = var.stage == "update"
  rg_id     = "/subscriptions/${var.subscription_id}/resourceGroups/${var.resource_group_name}"
  base_tags = { "asplanned-coverage" = "true" }
  tags      = merge(local.base_tags, local.updated ? { stage = "update" } : {})
}
