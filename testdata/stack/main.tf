# Fixture stack: the plan JSON in testdata/plan-create.json was made from this.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.74.0" }
  }
}

provider "aws" {
  region = "eu-west-1"
}

resource "aws_s3_bucket" "b" {
  bucket        = "asplanned-fixture-bucket"
  force_destroy = true
}
resource "aws_s3_bucket_versioning" "b" {
  bucket = aws_s3_bucket.b.id
  versioning_configuration { status = "Enabled" }
}
resource "aws_sqs_queue" "q" { name = "asplanned-fixture-queue" }
resource "aws_sns_topic" "t" { name = "asplanned-fixture-topic" }
resource "aws_cloudwatch_log_group" "l" {
  name              = "/asplanned/fixture"
  retention_in_days = 1
}
resource "aws_iam_role" "r" {
  name = "asplanned-fixture-role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_iam_role_policy" "r" {
  name = "read-queue"
  role = aws_iam_role.r.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sqs:ReceiveMessage"], Resource = aws_sqs_queue.q.arn }]
  })
}
