package awsmap

// KMS keys and aliases.
//
// Updating and deleting a key is limited to its ARN, and only the actions for
// what the plan changes are granted (PutKeyPolicy only with the lockout
// safety check on). Creating a key fails closed: its ID is random, so the
// only way to scope the writes KMS needs while creating it (TagResource and
// PutKeyPolicy, for the lockout check) is by tags, and any existing key that
// has, or is given, the same tags could then have its policy replaced during
// the apply. An alias may only point at a key whose ID or ARN is known.

import (
	"fmt"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// kmsReads are the reads the provider and the post-apply check make.
var kmsReads = []string{"kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListResourceTags", "kms:ListAliases"}

func init() {
	// KMS writes are never allowed on any key: other KMS types (key policies,
	// grants, replica and external keys) fail closed until mapped exactly,
	// and other resources' KMS actions are left out.
	guardedServices["kms"] = "aws_kms_"

	registerType("aws_kms_key", mapper{
		delete: []string{"kms:ScheduleKeyDeletion"},
		arns: func(c ctx) ([]string, error) {
			if c.op != tfplan.OpDelete {
				return nil, nil // see extra
			}
			a, err := c.need("arn")
			if err != nil {
				return nil, err
			}
			return []string{a}, nil
		},
		extra: kmsKeyGrants,
	})

	registerType("aws_kms_alias", mapper{
		arns: func(c ctx) ([]string, error) { return nil, nil },
		extra: func(c ctx) ([]Grant, error) {
			name, err := c.need("name")
			if err != nil {
				return nil, err
			}
			if !strings.HasPrefix(name, "alias/") || strings.HasPrefix(name, "alias/aws/") || strings.ContainsAny(name, "*?") {
				return nil, fmt.Errorf("alias name %q must start with alias/ and not alias/aws/", name)
			}
			alias := fmt.Sprintf("arn:%s:kms:%s:%s:%s", c.t.Partition, c.t.Region, c.t.Account, name)
			gs := []Grant{readGrant(kmsReads...)}
			switch c.op {
			case tfplan.OpCreate:
				keys, cond, err := c.aliasTarget()
				if err != nil {
					return nil, err
				}
				gs = append(gs, Grant{Actions: []string{"kms:CreateAlias"}, Resources: []string{alias}},
					Grant{Actions: []string{"kms:CreateAlias"}, Resources: keys, Condition: cond})
			case tfplan.OpUpdate:
				keys, cond, err := c.aliasTarget()
				if err != nil {
					return nil, err
				}
				old, ok := c.rc.Change.Before["target_key_arn"].(string)
				if !ok || old == "" {
					return nil, fmt.Errorf("can't tell which key the alias points at now")
				}
				gs = append(gs, Grant{Actions: []string{"kms:UpdateAlias"}, Resources: []string{alias, old}},
					Grant{Actions: []string{"kms:UpdateAlias"}, Resources: keys, Condition: cond})
			case tfplan.OpDelete:
				old, ok := c.rc.Change.Before["target_key_arn"].(string)
				if !ok || old == "" {
					return nil, fmt.Errorf("can't tell which key the alias points at")
				}
				gs = append(gs, Grant{Actions: []string{"kms:DeleteAlias"}, Resources: []string{alias, old}})
			}
			return gs, nil
		},
	})
}

// kmsKeyGrants: create is limited by conditions; update grants only what the
// plan changes, on the key's ARN.
func kmsKeyGrants(c ctx) ([]Grant, error) {
	gs := []Grant{readGrant(kmsReads...)}
	if c.op == tfplan.OpDelete {
		return gs, nil
	}
	for _, k := range []string{"custom_key_store_id", "xks_key_id"} {
		if _, ok := c.rc.Value(c.op, k); ok || c.rc.Change.AfterUnknown[k] == true {
			return nil, fmt.Errorf("keys in custom key stores (%s) aren't supported yet", k)
		}
	}
	if bypass, ok := boolAttr(c.rc, c.op, "bypass_policy_lockout_safety_check", false); !ok || bypass {
		return nil, fmt.Errorf("bypass_policy_lockout_safety_check must be false: it lets a key policy lock out the account")
	}
	enabled, ok := boolAttr(c.rc, c.op, "is_enabled", true)
	if !ok {
		return nil, fmt.Errorf("%q is not known until apply, so asplanned can't scope it", "is_enabled")
	}
	rotate, ok := boolAttr(c.rc, c.op, "enable_key_rotation", false)
	if !ok {
		return nil, fmt.Errorf("%q is not known until apply, so asplanned can't scope it", "enable_key_rotation")
	}

	if c.op == tfplan.OpUpdate {
		a, err := c.need("arn")
		if err != nil {
			return nil, err
		}
		var acts []string
		changed := func(k string) bool { return c.changed(k) }
		if changed("description") {
			acts = append(acts, "kms:UpdateKeyDescription")
		}
		if changed("policy") {
			if _, ok := c.rc.Value(c.op, "policy"); !ok {
				return nil, fmt.Errorf("the new key policy is not known until apply, so asplanned can't check it on this existing key; make it known at plan time")
			}
			acts = append(acts, "kms:PutKeyPolicy")
		}
		if changed("enable_key_rotation") || changed("rotation_period_in_days") {
			if rotate {
				acts = append(acts, "kms:EnableKeyRotation")
			} else {
				acts = append(acts, "kms:DisableKeyRotation")
			}
		}
		if changed("is_enabled") {
			if enabled {
				acts = append(acts, "kms:EnableKey")
			} else {
				acts = append(acts, "kms:DisableKey")
			}
		}
		if len(acts) > 0 {
			gs = append(gs, Grant{Actions: acts, Resources: []string{a},
				Condition: map[string]map[string][]string{"BoolIfExists": {"kms:BypassPolicyLockoutSafetyCheck": {"false"}}}})
		}
		tg, err := c.tagChangeGrants("kms:TagResource", "kms:UntagResource", []string{a})
		return append(gs, tg...), err
	}

	// Create.
	return nil, fmt.Errorf("creating KMS keys isn't supported: KMS needs TagResource and PutKeyPolicy on the new key while creating it, and IAM can only tell the new key from existing ones by its tags, which an existing key may share or be given; create the key with a broader role, then manage it here")
}

// aliasTarget returns the key an alias may point at, which must be known.
func (c ctx) aliasTarget() ([]string, map[string]map[string][]string, error) {
	id, ok := c.rc.Value(c.op, "target_key_id")
	if !ok {
		return nil, nil, fmt.Errorf("%q is not known until apply, so asplanned can't scope it; use a fixed key ID or ARN", "target_key_id")
	}
	if err := policySafe("target_key_id", id); err != nil {
		return nil, nil, err
	}
	if strings.HasPrefix(id, "alias/") {
		return nil, nil, fmt.Errorf("target_key_id must be a key ID or ARN, not an alias")
	}
	if strings.HasPrefix(id, "arn:") {
		if !strings.HasPrefix(id, fmt.Sprintf("arn:%s:kms:%s:%s:key/", c.t.Partition, c.t.Region, c.t.Account)) {
			return nil, nil, fmt.Errorf("target_key_id %q is not a key in this account and Region", id)
		}
		return []string{id}, nil, nil
	}
	return []string{fmt.Sprintf("arn:%s:kms:%s:%s:key/%s", c.t.Partition, c.t.Region, c.t.Account, id)}, nil, nil
}
