# Live test stack for the aws-exact types that need a VPC or a hosted zone:
# RDS, ElastiCache and Redshift subnet and parameter groups, and Route 53
# records. The VPC, subnets and zone are limited by tag (run with
# --tag asplanned-test=aws-exact). All free; the zone is free if deleted
# within 12 hours.
#
# Records need the zone's id at plan time, so apply in two steps:
#   terraform apply -target=aws_route53_zone.z   (without asplanned: the tag
#     tier can't tag a hosted zone, as route53:ChangeTagsForResource has no
#     tag condition)
#   terraform plan -out=plan.tfplan              (then apply with asplanned)
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.74.0" }
  }
}

provider "aws" {
  region = "eu-west-1"
  default_tags { tags = { "asplanned-test" = "aws-exact" } }
}

variable "gen" {
  type    = number
  default = 1
}

locals {
  p = "asplanned-aws-exact-c"
  g = var.gen
}

resource "aws_vpc" "v" { cidr_block = "10.42.0.0/16" }
resource "aws_subnet" "a" {
  vpc_id            = aws_vpc.v.id
  cidr_block        = "10.42.1.0/24"
  availability_zone = "eu-west-1a"
}
resource "aws_subnet" "b" {
  vpc_id            = aws_vpc.v.id
  cidr_block        = "10.42.2.0/24"
  availability_zone = "eu-west-1b"
}

# --- RDS --------------------------------------------------------------------

resource "aws_db_subnet_group" "g" {
  name_prefix = "${local.p}-"
  description = "gen ${local.g}"
  subnet_ids  = [aws_subnet.a.id, aws_subnet.b.id]
}
resource "aws_db_parameter_group" "g" {
  name_prefix = "${local.p}-"
  family      = "postgres16"
  parameter {
    name  = "log_min_duration_statement"
    value = tostring(1000 * local.g)
  }
  lifecycle { create_before_destroy = true }
}
resource "aws_rds_cluster_parameter_group" "g" {
  name   = "${local.p}-cluster"
  family = "aurora-postgresql16"
  parameter {
    name  = "log_min_duration_statement"
    value = tostring(1000 * local.g)
  }
}
resource "aws_db_option_group" "g" {
  name                     = "${local.p}-options"
  engine_name              = "mysql"
  major_engine_version     = "8.0"
  option_group_description = "asplanned test"
  tags                     = { gen = tostring(local.g) }
}

# --- ElastiCache and Redshift -----------------------------------------------

resource "aws_elasticache_subnet_group" "g" {
  name        = "${local.p}-cache"
  description = "gen ${local.g}"
  subnet_ids  = [aws_subnet.a.id, aws_subnet.b.id]
}
resource "aws_elasticache_parameter_group" "g" {
  name   = "${local.p}-cache"
  family = "redis7"
  parameter {
    name  = "maxmemory-policy"
    value = local.g == 1 ? "allkeys-lru" : "volatile-lru"
  }
}
resource "aws_redshift_subnet_group" "g" {
  name        = "${local.p}-rs"
  description = "gen ${local.g}"
  subnet_ids  = [aws_subnet.a.id, aws_subnet.b.id]
}
resource "aws_redshift_parameter_group" "g" {
  name   = "${local.p}-rs"
  family = "redshift-1.0"
  parameter {
    name  = "require_ssl"
    value = local.g == 1 ? "true" : "false"
  }
}

# --- Route 53 ---------------------------------------------------------------

resource "aws_route53_zone" "z" {
  name          = "asplanned-aws-exact.test"
  force_destroy = true
}
resource "aws_route53_record" "www" {
  zone_id = aws_route53_zone.z.zone_id
  name    = "www"
  type    = "A"
  ttl     = 60 * local.g
  records = ["192.0.2.1"]
}
resource "aws_route53_record" "wild" {
  zone_id = aws_route53_zone.z.zone_id
  name    = "*.apps.asplanned-aws-exact.test"
  type    = "CNAME"
  ttl     = 300
  records = ["www.asplanned-aws-exact.test"]
}
resource "aws_route53_record" "txt" {
  zone_id = aws_route53_zone.z.zone_id
  name    = "asplanned-aws-exact.test"
  type    = "TXT"
  ttl     = 300
  records = ["gen=${local.g}"]
}
