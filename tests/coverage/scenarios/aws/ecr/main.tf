# terraform-aws-modules/ecr: a private repository with a lifecycle policy.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.75.0" }
  }
}

module "ecr" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-ecr.git?ref=f05e615fa452e813935986295e7770f8fa96948b" # v3.2.1

  repository_name                 = "${var.prefix}-repo"
  repository_image_tag_mutability = local.updated ? "IMMUTABLE" : "MUTABLE"
  repository_force_delete         = true
  create_repository_policy        = false

  repository_lifecycle_policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep last ${local.updated ? 5 : 10} images"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = local.updated ? 5 : 10 }
      action       = { type = "expire" }
    }]
  })
}
