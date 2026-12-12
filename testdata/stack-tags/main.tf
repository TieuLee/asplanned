# Test stack for --tag: EC2 networking types have no exact mapping, so with
# --tag their writes are limited to resources carrying the tag. Everything
# here is free.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.74.0" }
  }
}

provider "aws" {
  region = "eu-west-1"
  default_tags {
    tags = { "asplanned-run" = "tags-e2e" }
  }
}

resource "aws_vpc" "v" { cidr_block = "10.42.0.0/16" }
resource "aws_subnet" "s" {
  vpc_id     = aws_vpc.v.id
  cidr_block = "10.42.1.0/24"
}
resource "aws_internet_gateway" "g" { vpc_id = aws_vpc.v.id }
resource "aws_route_table" "r" { vpc_id = aws_vpc.v.id }
resource "aws_route" "default" {
  route_table_id         = aws_route_table.r.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.g.id
}
resource "aws_route_table_association" "a" {
  subnet_id      = aws_subnet.s.id
  route_table_id = aws_route_table.r.id
}
resource "aws_security_group" "sg" {
  name   = "asplanned-tags-e2e"
  vpc_id = aws_vpc.v.id
}
resource "aws_vpc_security_group_ingress_rule" "https" {
  security_group_id = aws_security_group.sg.id
  cidr_ipv4         = "10.42.0.0/16"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}
resource "aws_sqs_queue" "q" { name = "asplanned-tags-e2e" }
