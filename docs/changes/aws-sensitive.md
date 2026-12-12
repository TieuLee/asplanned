# aws-sensitive (draft)

New exact types: IAM OIDC providers, service-linked roles, IAM users and groups with their policies, attachments and memberships, KMS keys and aliases, CloudTrail trails, the GuardDuty detector, and the AWS Config recorder, recorder status and delivery channel.

- Credentials (access keys, console passwords) are never granted.
- Plans that stop or delete audit logging need `--allow-audit-off ADDRESS`.
- After the apply asplanned compares users, groups, new KMS keys (policy and tags), aliases, OIDC providers and audit settings with the plan and a snapshot taken before the apply.
