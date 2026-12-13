# terraform-aws-modules/dynamodb-table, on demand.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.75.0" }
  }
}

module "table" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-dynamodb-table.git?ref=0be573f36fa436cc2953a2615eba89239c033e6c" # v5.5.3

  name         = "${var.prefix}-tbl"
  hash_key     = "id"
  billing_mode = "PAY_PER_REQUEST"
  attributes   = [{ name = "id", type = "S" }]

  ttl_enabled        = local.updated
  ttl_attribute_name = local.updated ? "expires" : ""
}
