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
	register("aws_kms_key", mapper{
		update: []string{"kms:TagResource", "kms:UntagResource"},
		delete: []string{"kms:ScheduleKeyDeletion"},
		arns: func(c ctx) ([]string, error) {
			if c.op == tfplan.OpCreate {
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
		return gs, nil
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
	if !ok {
		return nil, fmt.Errorf("%q is not known until apply, so asplanned can't scope it", "multi_region")
	}
	tags, ok := knownTags(c.rc, c.op)
	if !ok {
		return nil, fmt.Errorf("the key's tags must be known at plan time")
	}
	cond := map[string]map[string][]string{
		"StringEquals":              {"kms:KeySpec": {spec}, "kms:KeyUsage": {usage}},
		"StringEqualsIfExists":      {"kms:KeyOrigin": {"AWS_KMS"}},
		"BoolIfExists":              {"kms:BypassPolicyLockoutSafetyCheck": {"false"}, "kms:MultiRegion": {fmt.Sprint(multi)}},
		"ForAllValues:StringEquals": {"aws:TagKeys": sortedKeys(tags)},
	}
	if len(tags) == 0 {
		delete(cond, "ForAllValues:StringEquals")
		cond["Null"] = map[string][]string{"aws:TagKeys": {"true"}}
	}
	for _, k := range sortedKeys(tags) {
		cond["StringEquals"]["aws:RequestTag/"+k] = []string{tags[k]}
	}
	keys := fmt.Sprintf("arn:%s:kms:%s:%s:key/*", c.t.Partition, c.t.Region, c.t.Account)
	gs = append(gs, Grant{Actions: []string{"kms:CreateKey"}, Resources: []string{"*"}, Condition: cond})
	if len(tags) > 0 {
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
	if rotate {
		// The new key's ID isn't known. Turning rotation on for another key
		// with the same tags does no harm.
		rc := map[string]map[string][]string{}
		if len(tags) > 0 {
			rc["StringEquals"] = map[string][]string{}
			for _, k := range sortedKeys(tags) {
				rc["StringEquals"]["aws:ResourceTag/"+k] = []string{tags[k]}
			}
		}
		if p, ok := c.rc.Change.After["rotation_period_in_days"].(float64); ok && p > 0 {
			rc["NumericEquals"] = map[string][]string{"kms:RotationPeriodInDays": {fmt.Sprint(int(p))}}
		}
		g := Grant{Actions: []string{"kms:EnableKeyRotation"}, Resources: []string{keys}}
		if len(rc) > 0 {
			g.Condition = rc
		}
		gs = append(gs, g)
	}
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
