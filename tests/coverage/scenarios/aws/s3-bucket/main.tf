# terraform-aws-modules/s3-bucket: versioning, encryption, public access
# block, ownership controls and a bucket policy that denies insecure transport.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.75.0" }
  }
}

module "s3" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-s3-bucket.git?ref=65413ddedcd584e8e7601bc72792a827ec773c23" # v5.18.0

  bucket        = "${var.prefix}-s3"
  force_destroy = true

  versioning = { enabled = true }
  server_side_encryption_configuration = {
    rule = { apply_server_side_encryption_by_default = { sse_algorithm = "AES256" } }
  }
  attach_deny_insecure_transport_policy = true
  attach_require_latest_tls_policy      = true

  lifecycle_rule = local.updated ? [{
    id                                     = "abort-uploads"
    enabled                                = true
    abort_incomplete_multipart_upload_days = 1
  }] : []
}
