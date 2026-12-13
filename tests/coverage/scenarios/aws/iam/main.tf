# terraform-aws-modules/iam: a role with a trust policy and inline policy,
# and a managed policy attached to it. Roles and policies only.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.75.0" }
  }
}

module "policy" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-iam.git//modules/iam-policy?ref=b14e67d712ffe778cee3e6861b39e6a9c0502fe7" # v6.12.0

  name        = "${var.prefix}-policy"
  description = "asplanned coverage test"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = local.updated ? ["s3:ListBucket", "s3:GetObject"] : ["s3:ListBucket"]
      Resource = "arn:aws:s3:::${var.prefix}-none"
    }]
  })
}

module "role" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-iam.git//modules/iam-role?ref=b14e67d712ffe778cee3e6861b39e6a9c0502fe7" # v6.12.0

  name                 = "${var.prefix}-role"
  use_name_prefix      = false
  permissions_boundary = var.boundary_arn

  trust_policy_permissions = {
    lambda = {
      actions    = ["sts:AssumeRole"]
      principals = [{ type = "Service", identifiers = ["lambda.amazonaws.com"] }]
    }
  }

  create_inline_policy = true
  inline_policy_permissions = {
    logs = {
      actions   = local.updated ? ["logs:CreateLogStream", "logs:PutLogEvents"] : ["logs:CreateLogStream"]
      resources = ["arn:aws:logs:${var.region}:*:log-group:/aws/lambda/${var.prefix}*"]
    }
  }

  policies = {
    coverage = module.policy.arn
  }
}
