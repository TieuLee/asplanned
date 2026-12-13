# terraform-aws-modules/sqs with a dead-letter queue and a queue policy.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.75.0" }
  }
}

data "aws_caller_identity" "current" {}

module "sqs" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-sqs.git?ref=dd73a96c0155bc324dda5256f3e7a9ea2c710195" # v5.2.2

  name       = "${var.prefix}-q"
  create_dlq = true

  visibility_timeout_seconds = local.updated ? 60 : 30

  create_queue_policy = true
  queue_policy_statements = {
    account = {
      sid     = "AccountSend"
      actions = ["sqs:SendMessage"]
      principals = [{
        type        = "AWS"
        identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
      }]
    }
  }
}
