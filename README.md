# asplanned

**Terraform applies exactly as planned.**

asplanned limits the credentials used for `terraform apply` (or `tofu apply`) to the changes in the reviewed plan. Anything the plan didn't mention gets AccessDenied, even if a provider tries it.

> **Status: early development.** `asplanned policy` and `asplanned exec` work for 7 AWS resource types. A real apply and destroy of a 7-resource stack have run through `exec`, and in the same run an attempt to create an IAM user and an unplanned queue both got AccessDenied. Don't use it in production yet. v0.1 is planned for January 2027.

## Try it

```bash
go install github.com/geek0ps/asplanned/cmd/asplanned@latest

terraform plan -out=plan.tfplan

# See the session policy the plan needs
terraform show -json plan.tfplan > plan.json
asplanned policy --region eu-west-1 --account 111122223333 plan.json

# Apply with credentials limited to the plan
asplanned exec --role arn:aws:iam::111122223333:role/apply --plan plan.tfplan --region eu-west-1 \
  -- terraform apply plan.tfplan
```

Supported resource types (`asplanned types`): `aws_s3_bucket`, `aws_s3_bucket_versioning`, `aws_sqs_queue`, `aws_sns_topic`, `aws_cloudwatch_log_group`, `aws_iam_role`, `aws_iam_role_policy`. Anything else stops the run.

## The problem

Most Terraform pipelines apply with `AdministratorAccess` or something close to it. Scoping the role properly is hard, because nobody knows exactly which API calls a provider makes. Getting it right takes many rounds of trial and error, so teams give up and grant everything.

That makes the apply role the most powerful identity in the account, and every provider runs with it. Providers are programs downloaded from a registry. If one is malicious or compromised, it can do anything the role can: create an IAM user, add a trust policy for an outside account, or turn off CloudTrail. The plan you reviewed never mentioned any of that.

This isn't theoretical. In September 2026 malicious look-alike providers were published to the public Terraform Registry, and in December 2026 HashiCorp reported malicious activity in its CI systems and suspended HCP Terraform after unauthorised access.

## Threat model

**v0.1 protects against** a malicious or compromised provider. The provider only ever sees credentials limited to the plan.

**It does not protect against:**
- **A compromised CI runner.** An attacker on the runner can skip asplanned and use the runner's own credentials. That needs a separate broker, which is future work.
- **A plan changed before review.** asplanned trusts the plan it's given.
- **Reading data the plan touches.** Reads stay broad (see below), so a provider can still read secrets in resources it manages.

## How it works

1. `terraform plan -out=plan.tfplan`
2. asplanned reads the plan as JSON (running `terraform show -json` with no credentials, because it starts provider code) and works out the API actions and resource ARNs each change needs, including delete actions. It follows references between resources created in the same plan, such as `bucket = aws_s3_bucket.b.id`.
3. It assumes the apply role with an STS session policy that allows only those writes, plus read-only access.
4. It starts Terraform with a clean environment: only the narrowed credentials. It removes AWS profiles, credential files, web identity token files and GitHub OIDC request variables, so a provider can't find broader credentials. On EC2 runners, the instance metadata service must also be unreachable from the job.
5. `terraform apply plan.tfplan` runs. Anything outside the plan fails.

## What early experiments showed

- **Policy size:** an inline session policy is limited to 2,048 characters. That fits about 10 resources with one statement each, or about 30 when grouped. Larger plans need splitting or per-run managed policies (up to 10 per session).
- **New resources** have no ARN at plan time. Both exact names from the plan and a required run tag (`aws:RequestTag/asplanned-run`) worked to allow only the planned resources.
- **Reads have to stay broad.** Applying one S3 bucket made 16 read calls, and several are expected to return "not found". Denying reads breaks the apply.
- **Destroy needs unexpected writes,** such as `s3:PutBucketVersioning` before a bucket is deleted.
- **CloudTrail misses some calls** (no SQS reads appeared), so the action mapping will be built from provider debug logs.

## Design choices

- **Fail closed:** an unknown resource type stops the run.
- **Reads broad, writes exact.** Most of the damage an attacker can do needs writes.
- **AWS first,** with Terraform and OpenTofu plan JSON.

## Licence

Apache-2.0
