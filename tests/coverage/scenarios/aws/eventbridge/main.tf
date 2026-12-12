# terraform-aws-modules/eventbridge: a custom bus, a rule and an SQS target.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.75.0" }
  }
}

resource "aws_sqs_queue" "target" {
  name = "${var.prefix}-evt"
}

module "eventbridge" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-eventbridge.git?ref=6c61052393e80bb89cf4e2e08249f1f441ec2951" # v4.4.1

  bus_name    = "${var.prefix}-bus"
  create_role = false

  rules = {
    orders = {
      description   = local.updated ? "updated" : "created"
      event_pattern = jsonencode({ source = ["asplanned.coverage"] })
    }
  }
  targets = {
    orders = [{
      name = "to-sqs"
      arn  = aws_sqs_queue.target.arn
    }]
  }
}
