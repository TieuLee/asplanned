# coverage-ci: README changes for the coordinator to merge

Suggested addition to the README, after "How tightly each resource is limited" (or near the
status note):

> ### Coverage tests
>
> Popular public modules (`terraform-aws-modules` vpc, security-group, s3-bucket, sqs, sns,
> lambda, dynamodb-table, iam, eventbridge, step-functions, ecr and cloudwatch; Azure Verified
> Modules and common `azurerm` resources) are applied, updated and destroyed through
> `asplanned exec` every week, and the missing actions are reported. See
> [docs/coverage.md](docs/coverage.md) to run them yourself.

Suggested addition to "In CI with OIDC" (a hardening note the coverage workflow found it
needed; see the security finding in the coverage-ci report before wording it as a guarantee):

> On Linux, a process can read the environment of other processes of the same user from
> `/proc/PID/environ`, including `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, even after asplanned removes
> it from Terraform's environment. With `--github-oidc`, run Terraform as a different OS user
> (for example through a `sudo -u` wrapper named `terraform-…`), as
> `.github/workflows/coverage.yml` does, or a provider could request its own token for the apply
> role.
