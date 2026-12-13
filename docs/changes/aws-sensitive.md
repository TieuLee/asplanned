# Sensitive AWS types (aws-sensitive)

For the README sections "IAM roles and policies", "How tightly each resource is limited" and "Threat model".

## New exact types

| Type | How it is limited |
|---|---|
| `aws_iam_openid_connect_provider` | The provider's exact ARN, from `url`. For an EKS cluster in the same plan (`url = aws_eks_cluster.x.identity[0].oidc[0].issuer`): only EKS issuers in this Region; after the apply the new provider must be the cluster's issuer. |
| `aws_iam_service_linked_role` | `iam:CreateServiceLinkedRole` only for the named service (`iam:AWSServiceName`). |
| `aws_iam_user`, `aws_iam_group` | The exact user or group ARN. With `--boundary`, a user must set `permissions_boundary` to it. |
| `aws_iam_user_policy`, `aws_iam_group_policy` | The exact user or group. The document is compared after the apply. A document that isn't known at plan time is refused unless the plan creates the user or group. |
| `aws_iam_user_policy_attachment`, `aws_iam_group_policy_attachment` | The exact user or group, and only the planned policy (`iam:PolicyARN`). |
| `aws_iam_user_group_membership`, `aws_iam_group_membership` | The exact groups. IAM can't limit which user is added, so members are compared after the apply. |
| `aws_kms_key` | See "KMS keys" below. |
| `aws_kms_alias` | The exact alias. Its key is either the exact key or a key in the plan, found by its tags; the alias's target is checked after the apply. |
| `aws_cloudtrail`, `aws_guardduty_detector`, `aws_config_configuration_recorder`, `aws_config_configuration_recorder_status`, `aws_config_delivery_channel` | The exact trail or recorder. A detector or delivery channel has one per account and Region, so it is limited to that one. Settings are compared after the apply. |

For an IAM user, group or role that is named without a path, asplanned allows `KIND/NAME` and `KIND/*/NAME`. Names are unique in an account whatever the path, so these match exactly one entity.

Tag changes are limited to the exact tags the plan adds or removes, because tags can give access through tag-based policies.

## KMS keys

A new key's ID is random, so:

- `kms:CreateKey` is limited to the planned key spec, usage, origin, multi-Region setting, the lockout safety check, and exactly the planned tags.
- A new key needs tags (its own or the provider's `default_tags`).
- KMS needs `kms:TagResource` on every key to tag on create, and refuses to create a key whose policy the caller couldn't change afterwards. So `TagResource` (only the planned tags), `PutKeyPolicy` and rotation are allowed on keys with the new key's tags.
- After the apply, asplanned:
  - finds the new key by the snapshot and its tags;
  - compares its key policy with the plan (with no policy in the plan, the default key policy);
  - checks that no unplanned key was created;
  - checks that no existing key's tags or policy changed.

All other `aws_kms_*` types now fail closed. Other resources' KMS actions are left out (previously `kms:*` writes from pike data were allowed on any key).

## Turning off audit logging: `--allow-audit-off ADDRESS[,ADDRESS]`

These plans are refused unless every such resource is named in `--allow-audit-off`:

- deleting a trail, a detector, the Config recorder or the delivery channel;
- stopping a trail (`enable_logging = false`);
- turning off multi-Region or global service events;
- stopping management-event logging;
- turning a detector off;
- stopping the Config recorder.

The actions that stop logging are only granted then. Example:

    asplanned exec ... --allow-audit-off aws_cloudtrail.main -- terraform apply plan.tfplan

## After the apply

As well as roles, asplanned now compares these with the plan and with a snapshot it takes before the apply:

- **Users the plan creates:** must have only the planned inline policies, attachments and groups, and no credentials (access keys, console password, SSH keys, signing certificates, service credentials, MFA devices).
- **Existing users and groups:** may only gain what the plan adds, and their other inline policies must be unchanged.
- **OIDC providers:** none may appear that the plan doesn't create, and the planned client IDs must match.
- **KMS keys:** as above.
- **Trails, the detector and Config:** bucket, prefix, KMS key, log group and role, SNS topic, multi-Region, global events, log validation, logging on or off, and management events.

`iam:CreateAccessKey`, `iam:CreateLoginProfile` and `sts:*` writes are never granted. `aws_iam_access_key`, `aws_iam_user_login_profile` and other credential types still fail closed.
