# asplanned

**Terraform applies exactly as planned.**

asplanned limits the credentials used for `terraform apply` (or `tofu apply`) to the changes in the reviewed plan. Anything the plan didn't mention gets AccessDenied, even if a provider tries it.

> **Status: early development.** `asplanned policy` and `asplanned exec` work. Real applies and destroys have run through `exec`, including an EKS cluster with a node group. Don't use it in production yet. v0.1 is planned for January 2027.

## Try it

```bash
go install github.com/geek0ps/asplanned/cmd/asplanned@latest

terraform plan -out=plan.tfplan

# See the session policy the plan needs, and how tightly each resource is limited
terraform show -json plan.tfplan > plan.json
asplanned policy --region eu-west-1 --account 111122223333 plan.json

# Apply with credentials limited to the plan
asplanned exec --role arn:aws:iam::111122223333:role/apply --plan plan.tfplan --region eu-west-1 \
  -- terraform apply plan.tfplan
```

## In CI with OIDC

`exec` can start from credentials an earlier step set up, or use an OIDC token itself.

**Directly (one role).** asplanned assumes `--role` with the OIDC token and the plan's session policy in one step:

```yaml
permissions:
  id-token: write
  contents: read
steps:
  # terraform plan needs its own read-only credentials, for example from
  # aws-actions/configure-aws-credentials with a read-only role.
  - run: |
      asplanned exec --github-oidc --role arn:aws:iam::111122223333:role/apply \
        --plan plan.tfplan --region eu-west-1 -- terraform apply plan.tfplan
```

For other CI systems, write the token to a file and use `--web-identity-token-file FILE`. The file is read again each time, so platforms that refresh it keep working. The apply role's trust policy must allow your OIDC provider, limited to the repository and branch that may apply. GitHub repositories may use the newer subject format with IDs (`repo:OWNER@ID/REPO@ID:ref:refs/heads/main`); if AWS refuses the token, CloudTrail's failed `AssumeRoleWithWebIdentity` event shows the exact subject GitHub sent.

**Through a launcher role.** If an earlier step already assumed a role (for example with `aws-actions/configure-aws-credentials`), leave out the OIDC flags. asplanned uses those credentials to assume `--role`. Keep the launcher role read-only plus `sts:AssumeRole` on the apply role, because `terraform plan` runs providers with its credentials. AWS limits sessions to 1 hour when one role assumes another.

Either way, the OIDC token variables (`ACTIONS_ID_TOKEN_REQUEST_*`) and all `AWS_*` variables are removed before Terraform starts, so a provider can't get its own token or broader credentials. For large plans, asplanned uses a short unscoped session of the apply role, inside its own process only, to create and delete the temporary policies.

## How tightly each resource is limited

asplanned works with about 1,580 AWS resource types, in two tiers. It tells you which tier each resource in your plan got.

- **Exact (22 types):** writes are limited to the exact ARNs in the plan. These types are mapped by hand: S3 buckets and their settings, SQS, SNS, CloudWatch log groups and alarms, DynamoDB, Lambda, ECR, SSM parameters, Secrets Manager secrets, and IAM roles, policies and attachments. Lambda may only pass its own role, and an attachment may only attach the policy in the plan. Run `asplanned types` for the list.
- **Actions only (about 1,560 types, including EKS, VPC, EC2, RDS and KMS):** writes are limited to the actions the resource type needs, on any resource of that kind. For example, a plan with an EKS cluster can create EKS clusters, but it can't create IAM users or touch S3. Run `asplanned types --all` for the list.

For actions-only resources, some actions are too dangerous to allow on any resource:

- `iam:PassRole` is limited to the role ARNs the resource names in the plan (such as `role_arn` or `node_role_arn`).
- Other writes to IAM, STS, Organizations, CloudTrail, GuardDuty and Config are never allowed on any resource. asplanned lists anything it leaves out. If an apply then fails with AccessDenied, please open an issue.

Resource types from those services that aren't mapped exactly (such as `aws_iam_user` or `aws_cloudtrail`) stop the run, because on any resource they would let a provider give itself access or turn off audit logs. Resource types in neither tier stop the run.

### IAM roles and policies

IAM can limit which roles and policies a session writes, but not what they say. So asplanned does two more things:

- **IAM check after every apply.** asplanned compares the roles, trust policies, inline policies and managed policies in AWS with the plan. It also checks that roles the plan created have no inline or attached policies the plan didn't include. Any difference fails the run and is printed next to the plan's version. Documents not known at plan time (for example ones that use another resource's ARN) are listed as not checked.
- **Permissions boundary (`--boundary ARN`, optional).** With this set, asplanned only allows `iam:CreateRole`, `iam:PutRolePolicy`, `iam:AttachRolePolicy` and `iam:PutRolePermissionsBoundary` on roles that have this boundary. Every role in the plan must set `permissions_boundary` to it, or asplanned stops. A provider can then never give a role more than the boundary allows, even with a changed trust policy. Changes to the boundary policy itself are refused.

```bash
asplanned exec --boundary arn:aws:iam::111122223333:policy/app-boundary \
  --role arn:aws:iam::111122223333:role/apply --plan plan.tfplan --region eu-west-1 \
  -- terraform apply plan.tfplan
```

### Large plans

An inline session policy is limited to 2,048 characters, which fits about 10 resources. For larger plans, asplanned splits the policy into up to 10 temporary managed policies under the IAM path `/asplanned/`, uses them for the run, and deletes them afterwards. The identity running asplanned needs `iam:CreatePolicy` and `iam:DeletePolicy` on `arn:aws:iam::ACCOUNT:policy/asplanned/*`.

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
- **Changing what a planned IAM role or policy says, without a boundary.** IAM can't limit what a trust policy or policy document says. asplanned's IAM check (below) catches this after the apply, but can't stop it. Use `--boundary` to cap what any planned role can do.
- **Misusing actions-only permissions.** For actions-only resources, a provider can act on any resource of that kind, not only the planned one. For example, a plan with an EKS node group allows `ec2:RunInstances`, so a provider could launch extra instances (though not with a role the plan doesn't name).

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
- **Exact where it matters:** high-risk types (IAM, Lambda, S3 policies) are mapped by hand first.

## Credits

The actions-only tier uses resource mappings from [pike](https://github.com/JamesWoolfenden/pike) by James Woolfenden (Apache-2.0). See [`third_party/pike`](third_party/pike) for the version and changes. asplanned adds a few fixes of its own on top (in `internal/awsmap/pike.go`), found by testing real applies.

## Licence

Apache-2.0
