# Copied into every AWS scenario by run.sh. Do not add resources here.
terraform {
  required_version = ">= 1.6"
}

variable "prefix" {
  description = "Name prefix for everything the scenario creates, such as asplanned-coverage-ci-1a2b3c-vpc."
  type        = string
  validation {
    condition     = startswith(var.prefix, "asplanned-coverage-ci-")
    error_message = "prefix must start with asplanned-coverage-ci-."
  }
}

variable "stage" {
  description = "apply for the first apply, update for the small change after it."
  type        = string
  default     = "apply"
  validation {
    condition     = contains(["apply", "update"], var.stage)
    error_message = "stage is apply or update."
  }
}

variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "boundary_arn" {
  description = "Permissions boundary every role the scenario creates must have (asplanned exec --boundary). null for none."
  type        = string
  default     = null
}

variable "tag_key" {
  description = "Tag every resource carries, passed to asplanned exec --tag."
  type        = string
  default     = "asplanned-coverage-run"
}

variable "tag_value" {
  type = string
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { (var.tag_key) = var.tag_value }
  }
}

locals {
  updated = var.stage == "update"
}
