# terraform-aws-modules/lambda: function, execution role and policies, log
# group. The package is built here with the archive provider, so the
# module's Python packaging isn't needed.
terraform {
  required_providers {
    aws     = { source = "hashicorp/aws", version = "= 6.75.0" }
    archive = { source = "hashicorp/archive", version = "= 2.8.1" }
  }
}

data "archive_file" "fn" {
  type        = "zip"
  output_path = "${path.module}/fn.zip"
  source {
    filename = "index.py"
    content  = "def handler(event, context):\n    return {'ok': True}\n"
  }
}

module "lambda" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-lambda.git?ref=a3aef1392880f02f6b52bbd553c4d12f565541db" # v8.13.4

  function_name = "${var.prefix}-fn"
  handler       = "index.handler"
  runtime       = "python3.13"

  create_package         = false
  local_existing_package = data.archive_file.fn.output_path

  memory_size                       = local.updated ? 256 : 128
  environment_variables             = local.updated ? { STAGE = "update" } : {}
  cloudwatch_logs_retention_in_days = 1
  role_permissions_boundary         = var.boundary_arn
}
