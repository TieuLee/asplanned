# terraform-aws-modules/sns: topic, topic policy and an SQS subscription.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.75.0" }
  }
}

resource "aws_sqs_queue" "sub" {
  name = "${var.prefix}-sub"
}

module "sns" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-sns.git?ref=4538b7e208f5bbd6c9972f427f85c9bd735aedad" # v7.2.0

  name         = "${var.prefix}-topic"
  display_name = local.updated ? "updated" : "created"

  subscriptions = {
    sqs = {
      protocol = "sqs"
      endpoint = aws_sqs_queue.sub.arn
    }
  }
}
