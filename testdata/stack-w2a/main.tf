# Live test stack for the aws-exact types: S3 bucket settings, DynamoDB
# resource policy, SNS/SQS, Secrets Manager, EC2 key pair and placement group,
# CloudWatch, EventBridge and Scheduler. Everything here is free or costs
# cents for an hour. Apply with gen=1, then gen=2 to update, then destroy.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.74.0" }
  }
}

provider "aws" { region = "eu-west-1" }

variable "gen" {
  type    = number
  default = 1
}

data "aws_caller_identity" "me" {}

locals {
  p    = "asplanned-aws-exact-a"
  acct = data.aws_caller_identity.me.account_id
  g    = var.gen
}

# --- S3 ---------------------------------------------------------------------

resource "aws_s3_bucket" "src" {
  bucket        = "${local.p}-src-${local.acct}"
  force_destroy = true
}
resource "aws_s3_bucket" "dst" {
  bucket        = "${local.p}-dst-${local.acct}"
  force_destroy = true
}
resource "aws_s3_bucket_versioning" "src" {
  bucket = aws_s3_bucket.src.id
  versioning_configuration { status = "Enabled" }
}
resource "aws_s3_bucket_versioning" "dst" {
  bucket = aws_s3_bucket.dst.id
  versioning_configuration { status = "Enabled" }
}
resource "aws_iam_role" "repl" {
  name = "${local.p}-repl"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "s3.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_s3_bucket_replication_configuration" "src" {
  bucket = aws_s3_bucket.src.id
  role   = aws_iam_role.repl.arn
  rule {
    id     = "all-${local.g}"
    status = "Enabled"
    filter {}
    delete_marker_replication { status = "Disabled" }
    destination { bucket = aws_s3_bucket.dst.arn }
  }
  depends_on = [aws_s3_bucket_versioning.src, aws_s3_bucket_versioning.dst]
}
resource "aws_s3_bucket_accelerate_configuration" "src" {
  bucket = aws_s3_bucket.src.id
  status = local.g == 1 ? "Enabled" : "Suspended"
}
resource "aws_s3_bucket_object_lock_configuration" "dst" {
  bucket = aws_s3_bucket.dst.id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = local.g
    }
  }
  depends_on = [aws_s3_bucket_versioning.dst]
}
resource "aws_s3_bucket_intelligent_tiering_configuration" "src" {
  bucket = aws_s3_bucket.src.id
  name   = "archive"
  tiering {
    access_tier = "ARCHIVE_ACCESS"
    days        = 90 + local.g
  }
}
resource "aws_s3_bucket_inventory" "src" {
  bucket                   = aws_s3_bucket.src.id
  name                     = "all"
  included_object_versions = "Current"
  schedule { frequency = local.g == 1 ? "Daily" : "Weekly" }
  destination {
    bucket {
      format     = "CSV"
      bucket_arn = aws_s3_bucket.dst.arn
    }
  }
}
resource "aws_s3_bucket_analytics_configuration" "src" {
  bucket = aws_s3_bucket.src.id
  name   = "all"
  filter { prefix = "gen${local.g}/" }
}
resource "aws_s3_bucket_metric" "src" {
  bucket = aws_s3_bucket.src.id
  name   = "all"
  filter { prefix = "gen${local.g}/" }
}
resource "aws_s3_bucket_object" "o" {
  bucket  = aws_s3_bucket.src.id
  key     = "hello.txt"
  content = "hello ${local.g}"
}

# --- DynamoDB ---------------------------------------------------------------

resource "aws_dynamodb_table" "t" {
  name         = "${local.p}-table"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
}
resource "aws_dynamodb_resource_policy" "t" {
  resource_arn = aws_dynamodb_table.t.arn
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Sid = "read${local.g}", Effect = "Allow", Principal = { AWS = "arn:aws:iam::${local.acct}:root" }, Action = "dynamodb:GetItem", Resource = aws_dynamodb_table.t.arn }]
  })
}

# --- SNS and SQS ------------------------------------------------------------

resource "aws_sns_topic" "t" { name = "${local.p}-topic" }
resource "aws_sqs_queue" "main" { name = "${local.p}-main" }
resource "aws_sqs_queue" "dlq" { name = "${local.p}-dlq" }
resource "aws_sqs_queue_redrive_policy" "main" {
  queue_url      = aws_sqs_queue.main.id
  redrive_policy = jsonencode({ deadLetterTargetArn = aws_sqs_queue.dlq.arn, maxReceiveCount = 3 + local.g })
}
resource "aws_sqs_queue_redrive_allow_policy" "dlq" {
  queue_url            = aws_sqs_queue.dlq.id
  redrive_allow_policy = jsonencode({ redrivePermission = "byQueue", sourceQueueArns = [aws_sqs_queue.main.arn] })
}
resource "aws_sns_topic_subscription" "q" {
  topic_arn            = aws_sns_topic.t.arn
  protocol             = "sqs"
  endpoint             = aws_sqs_queue.main.arn
  raw_message_delivery = local.g == 2
}
# --- Secrets Manager --------------------------------------------------------

resource "aws_secretsmanager_secret" "s" {
  name                    = "${local.p}-secret"
  recovery_window_in_days = 0
}
resource "aws_secretsmanager_secret_version" "s" {
  secret_id     = aws_secretsmanager_secret.s.id
  secret_string = "value-${local.g}"
}
resource "aws_secretsmanager_secret_policy" "s" {
  secret_arn = aws_secretsmanager_secret.s.arn
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Sid = "read${local.g}", Effect = "Allow", Principal = { AWS = "arn:aws:iam::${local.acct}:root" }, Action = "secretsmanager:GetSecretValue", Resource = "*" }]
  })
}

# --- EC2 --------------------------------------------------------------------

resource "aws_key_pair" "k" {
  key_name_prefix = "${local.p}-"
  public_key      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIuRE3wCeYOxQbK7KfGVy6DxRIvulQCSZMh26Wgi+t36 asplanned-test"
  tags            = { gen = tostring(local.g) }
}
resource "aws_placement_group" "pg" {
  name     = "${local.p}-pg"
  strategy = "spread"
  tags     = { gen = tostring(local.g) }
}

# --- CloudWatch, EventBridge, Scheduler -------------------------------------

resource "aws_cloudwatch_metric_alarm" "a" {
  alarm_name          = "${local.p}-errors"
  namespace           = local.p
  metric_name         = "Errors"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
}
resource "aws_cloudwatch_dashboard" "d" {
  dashboard_name = "${local.p}-dash"
  dashboard_body = jsonencode({ widgets = [{ type = "text", x = 0, y = 0, width = 6, height = 2, properties = { markdown = "gen ${local.g}" } }] })
}
resource "aws_cloudwatch_event_bus" "b" {
  name        = "${local.p}-bus"
  description = "gen ${local.g}"
}
resource "aws_cloudwatch_event_archive" "a" {
  name             = "${local.p}-archive"
  event_source_arn = aws_cloudwatch_event_bus.b.arn
  retention_days   = local.g
}
resource "aws_scheduler_schedule_group" "g" { name = "${local.p}-group" }
resource "aws_iam_role" "sched" {
  name = "${local.p}-sched"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "scheduler.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_scheduler_schedule" "s" {
  name                = "${local.p}-tick"
  group_name          = aws_scheduler_schedule_group.g.name
  schedule_expression = "rate(1 day)"
  state               = "DISABLED"
  description         = "gen ${local.g}"
  flexible_time_window { mode = "OFF" }
  target {
    arn      = aws_sqs_queue.main.arn
    role_arn = aws_iam_role.sched.arn
  }
}
