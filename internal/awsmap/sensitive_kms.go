package awsmap

// KMS keys and aliases.
//
// A new key's ID is random, so its ARN isn't known at plan time. CreateKey
// has no resource; asplanned limits it with conditions instead: the key spec,
// usage, origin and multi-Region setting in the plan, the lockout safety check
// on, and exactly the planned tags. Its key policy can't be limited by IAM, so
// it is compared with the plan after the apply, like a role's trust policy.
// PutKeyPolicy is never granted on a key whose ARN isn't known.
//
// Tagging a key while creating it needs kms:TagResource on every key. That is
// limited to exactly the planned tags, and the post-apply check compares the
// tags of every existing key before and after the apply, because a copied tag
// could give access to a key through a tag-based (ABAC) policy.

import (
	"fmt"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// kmsReads are the reads the provider and the post-apply check make.
var kmsReads = []string{"kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListResourceTags", "kms:ListAliases", "kms:ListKeys"}

func init() {
	// KMS writes are never allowed on any key: other KMS types (key policies,
	// grants, replica and external keys) fail closed until mapped exactly,
	// and other resources' KMS actions are left out.
	guardedServices["kms"] = "aws_kms_"

	register("aws_kms_key", mapper{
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

	register("aws_kms_alias", mapper{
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
		changed := func(k string) bool {
			return fmt.Sprint(c.rc.Change.Before[k]) != fmt.Sprint(c.rc.Change.After[k]) || c.rc.Change.AfterUnknown[k] == true
		}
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
	if !enabled {
		return nil, fmt.Errorf("creating a disabled key isn't supported: disabling it would need access to other keys")
	}
	spec := c.optional("customer_master_key_spec", "SYMMETRIC_DEFAULT")
	usage := c.optional("key_usage", "ENCRYPT_DECRYPT")
	if c.rc.Change.AfterUnknown["customer_master_key_spec"] == true || c.rc.Change.AfterUnknown["key_usage"] == true {
		return nil, fmt.Errorf("the key spec and usage must be known at plan time")
	}
	multi, ok := boolAttr(c.rc, c.op, "multi_region", false)
	if !ok && !configured(c.p, c.rc, "multi_region") {
		multi, ok = false, true // not set: the provider creates a single-Region key
	}
	if !ok {
		return nil, fmt.Errorf("%q is not known until apply, so asplanned can't scope it", "multi_region")
	}
	tags, ok := knownTags(c.rc, c.op)
	if !ok || len(tags) == 0 {
		return nil, fmt.Errorf("a new key needs tags known at plan time (tags or the provider's default_tags): its ID is random, so asplanned finds it by its tags")
	}
	cond := map[string]map[string][]string{
		"StringEquals":              {"kms:KeySpec": {spec}, "kms:KeyUsage": {usage}},
		"StringEqualsIfExists":      {"kms:KeyOrigin": {"AWS_KMS"}},
		"BoolIfExists":              {"kms:BypassPolicyLockoutSafetyCheck": {"false"}, "kms:MultiRegion": {fmt.Sprint(multi)}},
		"ForAllValues:StringEquals": {"aws:TagKeys": sortedKeys(tags)},
	}
	for _, k := range sortedKeys(tags) {
		cond["StringEquals"]["aws:RequestTag/"+k] = []string{tags[k]}
	}
	keys := fmt.Sprintf("arn:%s:kms:%s:%s:key/*", c.t.Partition, c.t.Region, c.t.Account)
	gs = append(gs, Grant{Actions: []string{"kms:CreateKey"}, Resources: []string{"*"}, Condition: cond})
	{
		// Tag-on-create needs TagResource on every key; only these exact tags.
		tagCond := map[string]map[string][]string{
			"StringEquals":              {},
			"ForAllValues:StringEquals": {"aws:TagKeys": sortedKeys(tags)},
		}
		for _, k := range sortedKeys(tags) {
			tagCond["StringEquals"]["aws:RequestTag/"+k] = []string{tags[k]}
		}
		gs = append(gs, Grant{Actions: []string{"kms:TagResource"}, Resources: []string{keys}, Condition: tagCond})
	}
	// Writes on the new key are limited to keys with its tags. KMS refuses
	// to create a key whose policy the caller couldn't change afterwards, so
	// PutKeyPolicy is needed even though the provider doesn't call it. The
	// post-apply check compares the policy and tags of every key this
	// account can read with the snapshot from before the apply.
	byTag := map[string]map[string][]string{"StringEquals": {}}
	for _, k := range sortedKeys(tags) {
		byTag["StringEquals"]["aws:ResourceTag/"+k] = []string{tags[k]}
	}
	acts := []string{"kms:PutKeyPolicy"}
	if rotate {
		acts = append(acts, "kms:EnableKeyRotation")
	}
	gs = append(gs, Grant{Actions: acts, Resources: []string{keys}, Condition: byTag})
	return gs, nil
}

// aliasTarget returns the key resources an alias may point at: the exact key
// if it is known, or for a key created in the same plan any key with that
// key's tags (the post-apply check makes sure it is the new key).
func (c ctx) aliasTarget() ([]string, map[string]map[string][]string, error) {
	if id, ok := c.rc.Value(c.op, "target_key_id"); ok {
		if strings.ContainsAny(id, "*?") {
			return nil, nil, fmt.Errorf("target_key_id %q has a wildcard", id)
		}
		if strings.HasPrefix(id, "arn:") {
			return []string{id}, nil, nil
		}
		if strings.HasPrefix(id, "alias/") {
			return nil, nil, fmt.Errorf("target_key_id must be a key ID or ARN, not an alias")
		}
		return []string{fmt.Sprintf("arn:%s:kms:%s:%s:key/%s", c.t.Partition, c.t.Region, c.t.Account, id)}, nil, nil
	}
	k, ok := c.refTarget("target_key_id", "aws_kms_key")
	if !ok {
		return nil, nil, fmt.Errorf("%q is not known until apply, so asplanned can't scope it; point it at a key in this plan or a fixed key ID", "target_key_id")
	}
	tags, ok := knownTags(k, tfplan.OpCreate)
	if !ok || len(tags) == 0 {
		return nil, nil, fmt.Errorf("the alias points at %s, which has no tags known at plan time; give the key tags so asplanned can limit the alias to it", k.Address)
	}
	cond := map[string]map[string][]string{"StringEquals": {}}
	for _, key := range sortedKeys(tags) {
		cond["StringEquals"]["aws:ResourceTag/"+key] = []string{tags[key]}
	}
	return []string{fmt.Sprintf("arn:%s:kms:%s:%s:key/*", c.t.Partition, c.t.Region, c.t.Account)}, cond, nil
}
