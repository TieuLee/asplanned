# terraform-aws-modules/security-group in a VPC of its own.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.75.0" }
  }
}

resource "aws_vpc" "this" {
  cidr_block = "10.43.0.0/16"
  tags       = { Name = var.prefix }
}

module "sg" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-security-group.git?ref=58d8e895915f5573767081142d063b7caf7a2b47" # v6.0.0

  name        = var.prefix
  description = "asplanned coverage test"
  vpc_id      = aws_vpc.this.id

  ingress_cidr_blocks = ["10.43.0.0/16"]
  ingress_rules       = local.updated ? ["https-443-tcp", "http-80-tcp"] : ["https-443-tcp"]
  egress_rules        = ["all-all"]
}
