# terraform-aws-modules/step-functions: a state machine and its role.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.75.0" }
  }
}

module "sfn" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-step-functions.git?ref=16c7a1ffaa72643d714a7b3924216edce9413482" # v5.1.1

  name                      = "${var.prefix}-sfn"
  role_permissions_boundary = var.boundary_arn
  definition = jsonencode({
    StartAt = "Hello"
    States = {
      Hello = { Type = "Pass", Result = local.updated ? "updated" : "created", End = true }
    }
  })
}
