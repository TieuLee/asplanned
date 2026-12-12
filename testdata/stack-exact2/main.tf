# Test stack for the resource types added in 0.1.0-alpha.3. Everything here
# is free when idle.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.74.0" }
  }
}

provider "aws" { region = "eu-west-1" }

data "aws_caller_identity" "me" {}

locals {
  p    = "asplanned-x2"
  acct = data.aws_caller_identity.me.account_id
}

resource "aws_s3_bucket" "b" {
  bucket        = "${local.p}-bucket-${local.acct}"
  force_destroy = true
}
resource "aws_s3_bucket_cors_configuration" "b" {
  bucket = aws_s3_bucket.b.id
  cors_rule {
    allowed_methods = ["GET"]
    allowed_origins = ["https://example.com"]
  }
}
resource "aws_s3_bucket_website_configuration" "b" {
  bucket = aws_s3_bucket.b.id
  index_document { suffix = "index.html" }
}
resource "aws_s3_bucket_logging" "b" {
  bucket        = aws_s3_bucket.b.id
  target_bucket = aws_s3_bucket.b.id
  target_prefix = "logs/"
}
resource "aws_s3_object" "o" {
  bucket  = aws_s3_bucket.b.id
  key     = "index.html"
  content = "hello"
}
resource "aws_sqs_queue" "q" { name = "${local.p}-queue" }
resource "aws_sqs_queue_policy" "q" {
  queue_url = aws_sqs_queue.q.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "s3.amazonaws.com" }, Action = "sqs:SendMessage", Resource = aws_sqs_queue.q.arn, Condition = { ArnEquals = { "aws:SourceArn" = aws_s3_bucket.b.arn } } }]
  })
}
resource "aws_s3_bucket_notification" "b" {
  bucket = aws_s3_bucket.b.id
  queue {
    queue_arn = aws_sqs_queue.q.arn
    events    = ["s3:ObjectCreated:*"]
  }
  depends_on = [aws_sqs_queue_policy.q]
}

resource "aws_sns_topic" "t" { name = "${local.p}-topic" }
resource "aws_sns_topic_policy" "t" {
  arn = aws_sns_topic.t.arn
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::${local.acct}:root" }, Action = "sns:Publish", Resource = aws_sns_topic.t.arn }]
  })
}

resource "aws_ecr_repository" "r" {
  name         = "${local.p}-repo"
  force_delete = true
}
resource "aws_ecr_repository_policy" "r" {
  repository = aws_ecr_repository.r.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Sid = "pull", Effect = "Allow", Principal = { AWS = "arn:aws:iam::${local.acct}:root" }, Action = ["ecr:BatchGetImage"] }]
  })
}

resource "aws_cloudwatch_log_group" "l" {
  name              = "/${local.p}/app"
  retention_in_days = 1
}
resource "aws_cloudwatch_log_metric_filter" "l" {
  name           = "${local.p}-errors"
  log_group_name = aws_cloudwatch_log_group.l.name
  pattern        = "ERROR"
  metric_transformation {
    name      = "Errors"
    namespace = local.p
    value     = "1"
  }
}

resource "aws_iam_role" "fn" {
  name = "${local.p}-fn"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_lambda_function" "f" {
  function_name = "${local.p}-fn"
  role          = aws_iam_role.fn.arn
  runtime       = "python3.12"
  handler       = "index.handler"
  filename      = "fn.zip"
}
resource "aws_cloudwatch_event_rule" "e" {
  name                = "${local.p}-tick"
  schedule_expression = "rate(1 day)"
  state               = "DISABLED"
}
resource "aws_cloudwatch_event_target" "e" {
  rule = aws_cloudwatch_event_rule.e.name
  arn  = aws_lambda_function.f.arn
}
resource "aws_lambda_permission" "e" {
  statement_id  = "events"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.f.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.e.arn
}

resource "aws_iam_role" "sfn" {
  name = "${local.p}-sfn"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "states.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_sfn_state_machine" "s" {
  name     = "${local.p}-flow"
  role_arn = aws_iam_role.sfn.arn
  definition = jsonencode({
    StartAt = "Done"
    States  = { Done = { Type = "Pass", End = true } }
  })
}

resource "aws_ecs_cluster" "c" { name = "${local.p}-cluster" }

resource "aws_iam_role" "ec2" {
  name = "${local.p}-ec2"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_iam_instance_profile" "p" {
  name = "${local.p}-profile"
  role = aws_iam_role.ec2.name
}

resource "aws_s3_bucket_ownership_controls" "b" {
  bucket = aws_s3_bucket.b.id
  rule { object_ownership = "BucketOwnerPreferred" }
}
resource "aws_s3_bucket_acl" "b" {
  bucket     = aws_s3_bucket.b.id
  acl        = "private"
  depends_on = [aws_s3_bucket_ownership_controls.b]
}
resource "aws_s3_bucket_request_payment_configuration" "b" {
  bucket = aws_s3_bucket.b.id
  payer  = "BucketOwner"
}
