# Live test stack for the aws-exact types: Lambda aliases, URLs, settings and
# layers, secret rotation, log streams and subscription filters, and ECS
# services and capacity providers. Free or cents for an hour. Apply with
# gen=1, then gen=2 to update, then destroy.
terraform {
  required_providers {
    aws     = { source = "hashicorp/aws", version = "= 6.74.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.4" }
  }
}

provider "aws" { region = "eu-west-1" }

variable "gen" {
  type    = number
  default = 1
}

locals {
  p = "asplanned-aws-exact-b"
  g = var.gen
}

data "archive_file" "fn" {
  type        = "zip"
  output_path = "${path.module}/fn.zip"
  source {
    filename = "index.py"
    content  = "def handler(event, context):\n    return {'ok': True}\n"
  }
}

# --- Lambda -----------------------------------------------------------------

resource "aws_iam_role" "fn" {
  name = "${local.p}-fn"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_lambda_layer_version" "deps" {
  layer_name          = "${local.p}-deps"
  filename            = data.archive_file.fn.output_path
  source_code_hash    = data.archive_file.fn.output_base64sha256
  compatible_runtimes = ["python3.12"]
}
resource "aws_lambda_function" "f" {
  function_name    = "${local.p}-fn"
  role             = aws_iam_role.fn.arn
  runtime          = "python3.12"
  handler          = "index.handler"
  filename         = data.archive_file.fn.output_path
  source_code_hash = data.archive_file.fn.output_base64sha256
  layers           = [aws_lambda_layer_version.deps.arn]
  memory_size      = 128
  publish          = true
}
resource "aws_lambda_alias" "live" {
  name             = "live"
  function_name    = aws_lambda_function.f.function_name
  function_version = aws_lambda_function.f.version
  description      = "gen ${local.g}"
}
resource "aws_lambda_function_event_invoke_config" "f" {
  function_name                = aws_lambda_function.f.function_name
  maximum_retry_attempts       = local.g
  maximum_event_age_in_seconds = 3600
}
resource "aws_lambda_function_url" "f" {
  function_name      = aws_lambda_function.f.function_name
  qualifier          = aws_lambda_alias.live.name
  authorization_type = "AWS_IAM"
  cors {
    allow_origins = ["https://gen${local.g}.example.com"]
  }
}
resource "aws_lambda_function_recursion_config" "f" {
  function_name  = aws_lambda_function.f.function_name
  recursive_loop = local.g == 1 ? "Terminate" : "Allow"
}
# aws_lambda_provisioned_concurrency_config is mapped but not in this stack:
# labs-dev's concurrency limit is too low for it. Its first test run got past
# IAM (Lambda refused the value, not the permission).

# --- Secret rotation --------------------------------------------------------

resource "aws_secretsmanager_secret" "s" {
  name                    = "${local.p}-secret"
  recovery_window_in_days = 0
}
resource "aws_secretsmanager_secret_version" "s" {
  secret_id     = aws_secretsmanager_secret.s.id
  secret_string = "initial"
}
resource "aws_lambda_permission" "rotate" {
  statement_id  = "secretsmanager"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.f.function_name
  principal     = "secretsmanager.amazonaws.com"
}
resource "aws_secretsmanager_secret_rotation" "s" {
  secret_id           = aws_secretsmanager_secret.s.id
  rotation_lambda_arn = aws_lambda_function.f.arn
  rotate_immediately  = false
  rotation_rules { automatically_after_days = 30 + local.g }
  depends_on = [aws_lambda_permission.rotate, aws_secretsmanager_secret_version.s]
}

# --- Logs -------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "l" {
  name              = "/${local.p}/app"
  retention_in_days = 1
}
resource "aws_cloudwatch_log_stream" "s" {
  name           = "stream-1"
  log_group_name = aws_cloudwatch_log_group.l.name
}
resource "aws_lambda_permission" "logs" {
  statement_id  = "logs"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.f.function_name
  principal     = "logs.amazonaws.com"
  source_arn    = "${aws_cloudwatch_log_group.l.arn}:*"
}
resource "aws_cloudwatch_log_subscription_filter" "f" {
  name            = "ship"
  log_group_name  = aws_cloudwatch_log_group.l.name
  filter_pattern  = local.g == 1 ? "ERROR" : "WARN"
  destination_arn = aws_lambda_function.f.arn
  depends_on      = [aws_lambda_permission.logs]
}

# --- ECS --------------------------------------------------------------------

resource "aws_ecs_cluster" "c" { name = "${local.p}-cluster" }
resource "aws_ecs_cluster_capacity_providers" "c" {
  cluster_name       = aws_ecs_cluster.c.name
  capacity_providers = local.g == 1 ? ["FARGATE"] : ["FARGATE", "FARGATE_SPOT"]
}
resource "aws_ecs_task_definition" "t" {
  family       = "${local.p}-task"
  network_mode = "bridge"
  container_definitions = jsonencode([{
    name = "app", image = "public.ecr.aws/docker/library/busybox:latest", memory = 64, essential = true
  }])
}
resource "aws_ecs_service" "s" {
  name                   = "${local.p}-svc"
  cluster                = aws_ecs_cluster.c.id
  task_definition        = aws_ecs_task_definition.t.arn
  launch_type            = "EC2"
  desired_count          = 0
  enable_execute_command = false
  tags                   = { gen = tostring(local.g) }
}
