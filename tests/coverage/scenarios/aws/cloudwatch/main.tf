# terraform-aws-modules/cloudwatch: a log group and a metric filter. No
# alarms, because they are billed.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.75.0" }
  }
}

module "log_group" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-cloudwatch.git//modules/log-group?ref=f6dff9f79a5f4d2653b359182364f30db638ad48" # v6.0.0

  name              = "/${var.prefix}/app"
  retention_in_days = local.updated ? 3 : 1
}

module "metric_filter" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-cloudwatch.git//modules/log-metric-filter?ref=f6dff9f79a5f4d2653b359182364f30db638ad48" # v6.0.0

  name                            = "${var.prefix}-errors"
  log_group_name                  = module.log_group.cloudwatch_log_group_name
  pattern                         = local.updated ? "?ERROR ?FATAL" : "ERROR"
  metric_transformation_name      = "Errors"
  metric_transformation_namespace = "asplanned-coverage"
}
