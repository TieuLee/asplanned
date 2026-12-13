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

  ingress_rules = merge(
    {
      https = { from_port = 443, to_port = 443, ip_protocol = "tcp", cidr_ipv4 = "10.43.0.0/16", description = "HTTPS from the VPC" }
    },
    local.updated ? {
      http = { from_port = 80, to_port = 80, ip_protocol = "tcp", cidr_ipv4 = "10.43.0.0/16", description = "HTTP from the VPC" }
    } : {}
  )
  egress_rules = {
    all = { ip_protocol = "-1", cidr_ipv4 = "0.0.0.0/0", description = "All outbound" }
  }
}
