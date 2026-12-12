# Live test stack for the sensitive mappers (aws-sensitive). Free resources
# except the KMS key ($1/month prorated; destroy schedules deletion in 7 days).
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.74.0" }
  }
}

provider "aws" {
  region = "eu-west-1"
  default_tags {
    tags = { "asplanned-test" = "aws-sensitive" }
  }
}

data "aws_caller_identity" "me" {}

locals {
  p = "asplanned-aws-sensitive"
}

resource "aws_iam_openid_connect_provider" "test" {
  url            = "https://${local.p}.example.com"
  client_id_list = ["sts.amazonaws.com"]
}

resource "aws_iam_user" "u" {
  name = "${local.p}-user"
  path = "/asplanned/"
}

resource "aws_iam_group" "g" {
  name = "${local.p}-group"
}

resource "aws_iam_user_group_membership" "m" {
  user   = aws_iam_user.u.name
  groups = [aws_iam_group.g.name]
}

resource "aws_iam_user_policy" "p" {
  name = "read-own-user"
  user = aws_iam_user.u.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "iam:GetUser", Resource = aws_iam_user.u.arn }]
  })
}

resource "aws_iam_group_policy_attachment" "ro" {
  group      = aws_iam_group.g.name
  policy_arn = "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"
}

resource "aws_kms_key" "k" {
  description             = "${local.p} test key"
  deletion_window_in_days = 7
  enable_key_rotation     = true
  tags                    = { Name = "${local.p}-key" }
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "Account"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.me.account_id}:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}

resource "aws_kms_alias" "a" {
  name          = "alias/${local.p}"
  target_key_id = aws_kms_key.k.key_id
}
