package verify

import (
	"context"
	"fmt"
	"maps"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/geek0ps/asplanned/internal/awsmap"
)

func createsKeys(e awsmap.Sensitive) bool {
	for _, k := range e.Keys {
		if k.Created {
			return true
		}
	}
	return false
}

func keyIDs(ctx context.Context, c KMSAPI) (map[string]bool, error) {
	ids := map[string]bool{}
	var marker *string
	for {
		out, err := c.ListKeys(ctx, &kms.ListKeysInput{Marker: marker})
		if err != nil {
			return nil, err
		}
		for _, k := range out.Keys {
			ids[aws.ToString(k.KeyId)] = true
		}
		if marker = out.NextMarker; !out.Truncated {
			return ids, nil
		}
	}
}

// keyTags returns a key's tags. ok is false if the key policy doesn't let
// this account read them.
func keyTags(ctx context.Context, c KMSAPI, id string) (map[string]string, bool, error) {
	tags := map[string]string{}
	var marker *string
	for {
		out, err := c.ListResourceTags(ctx, &kms.ListResourceTagsInput{KeyId: aws.String(id), Marker: marker})
		if accessDenied(err) || apiCode(err) == "NotFoundException" {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		for _, t := range out.Tags {
			tags[aws.ToString(t.TagKey)] = aws.ToString(t.TagValue)
		}
		if marker = out.NextMarker; !out.Truncated {
			return tags, true, nil
		}
	}
}

// customerKeys records the tags and key policies of every customer managed
// key this account can read. Creating a key needs kms:TagResource on every
// key and PutKeyPolicy on keys with its tags, so the check makes sure no
// other key's tags or policy changed.
func customerKeys(ctx context.Context, c KMSAPI, ids map[string]bool) (map[string]map[string]string, map[string]string, error) {
	out, pols := map[string]map[string]string{}, map[string]string{}
	for _, id := range sortedNames(ids) {
		d, err := c.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(id)})
		if accessDenied(err) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if d.KeyMetadata.KeyManager != kmstypes.KeyManagerTypeCustomer || d.KeyMetadata.KeyState == kmstypes.KeyStatePendingDeletion {
			continue
		}
		t, ok, err := keyTags(ctx, c, id)
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			continue
		}
		out[id] = t
		p, err := c.GetKeyPolicy(ctx, &kms.GetKeyPolicyInput{KeyId: aws.String(id), PolicyName: aws.String("default")})
		if err != nil && !accessDenied(err) {
			return nil, nil, err
		}
		if err == nil {
			pols[id] = aws.ToString(p.Policy)
		}
	}
	return out, pols, nil
}

// DefaultKeyPolicy is the key policy KMS gives a key created without one.
func DefaultKeyPolicy(partition, account string) string {
	return fmt.Sprintf(`{"Version":"2012-10-17","Id":"key-default-1","Statement":[{"Sid":"Enable IAM User Permissions","Effect":"Allow","Principal":{"AWS":"arn:%s:iam::%s:root"},"Action":"kms:*","Resource":"*"}]}`, partition, account)
}

func samePolicy(a, b string) bool {
	var r Report
	return r.same("", a, b)
}

// checkKeys finds the keys created during the apply by the snapshot, matches
// each to a planned key by its tags, and compares key policies; it compares
// updated keys' policies, the tags of existing keys, and aliases' targets.
func checkKeys(ctx context.Context, c Clients, e awsmap.Sensitive, before *Snapshot, r *Result) error {
	if len(e.Keys)+len(e.Aliases) == 0 {
		return nil
	}
	policy := func(k awsmap.KeyExpect) string {
		if k.Policy == "" {
			return DefaultKeyPolicy(e.Partition, e.Account)
		}
		return k.Policy
	}
	// newKeys maps a new key's ARN to the planned key addresses it could be.
	newKeys := map[string][]string{}
	if createsKeys(e) {
		after, err := keyIDs(ctx, c.KMS)
		if err != nil {
			return err
		}
		seen := map[string]int{} // new keys per planned tag set
		for _, id := range sortedNames(after) {
			if before.keys[id] {
				continue
			}
			d, err := c.KMS.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(id)})
			if accessDenied(err) {
				r.mismatch("KMS key %s was created during the apply and its key policy doesn't let this account read it; check it now", id)
				continue
			}
			if err != nil {
				return err
			}
			if d.KeyMetadata.KeyManager != kmstypes.KeyManagerTypeCustomer {
				continue // an AWS managed key a service created
			}
			arn := aws.ToString(d.KeyMetadata.Arn)
			tags, ok, err := keyTags(ctx, c.KMS, id)
			if err != nil {
				return err
			}
			if !ok {
				r.mismatch("KMS key %s was created during the apply and its key policy doesn't let this account read it; check it now", arn)
				continue
			}
			var cands []awsmap.KeyExpect
			for _, k := range e.Keys {
				if k.Created && maps.Equal(k.Tags, tags) {
					cands = append(cands, k)
				}
			}
			if len(cands) == 0 {
				// The session can only create keys with a planned set of tags.
				r.mismatch("KMS key %s was created during the apply with tags %v, which match no key in the plan; check it now", arn, tags)
				continue
			}
			got, err := c.KMS.GetKeyPolicy(ctx, &kms.GetKeyPolicyInput{KeyId: aws.String(id), PolicyName: aws.String("default")})
			if accessDenied(err) {
				r.mismatch("KMS key %s (%s): its key policy doesn't let this account read it", arn, cands[0].Address)
				continue
			}
			if err != nil {
				return err
			}
			var matched []string
			unknown := false
			for _, k := range cands {
				if !k.PolicyKnown {
					unknown = true
					matched = append(matched, k.Address)
				} else if samePolicy(policy(k), aws.ToString(got.Policy)) {
					matched = append(matched, k.Address)
				}
			}
			switch {
			case len(matched) == 0:
				r.same(cands[0].Address+" ("+arn+"): key policy", policy(cands[0]), aws.ToString(got.Policy))
			case unknown:
				r.Unchecked = append(r.Unchecked, cands[0].Address+": key policy")
			}
			newKeys[arn] = matched
			seen[tagSet(tags)]++
			r.Checked++
		}
		// More new keys than planned for a tag set means an unplanned key.
		for _, set := range sortedNames(seen) {
			planned := 0
			for _, k := range e.Keys {
				if k.Created && tagSet(k.Tags) == set {
					planned++
				}
			}
			if seen[set] > planned {
				r.mismatch("%d KMS keys with tags %s were created during the apply; the plan creates %d; delete the extra ones now", seen[set], set, planned)
			}
		}
		// No existing key may have gained the plan's tags or a new policy.
		for _, id := range sortedNames(before.tags) {
			if updatedHere(e, id) {
				continue
			}
			t, ok, err := keyTags(ctx, c.KMS, id)
			if err != nil {
				return err
			}
			if ok && !maps.Equal(t, before.tags[id]) {
				r.mismatch("KMS key %s had its tags changed during the apply (before %v, after %v), which isn't in the plan", id, before.tags[id], t)
			}
			old, had := before.policy[id]
			if !had {
				continue
			}
			p, err := c.KMS.GetKeyPolicy(ctx, &kms.GetKeyPolicyInput{KeyId: aws.String(id), PolicyName: aws.String("default")})
			if err != nil || !samePolicy(old, aws.ToString(p.Policy)) {
				r.mismatch("KMS key %s had its key policy changed during the apply, which isn't in the plan; check it now", id)
				r.restore("KMS key "+id+" key policy", old, "aws kms put-key-policy --key-id %s --policy-name default --policy file://{doc}", id)
			}
		}
	}
	for _, k := range e.Keys {
		if k.Created || !k.PolicyKnown {
			if !k.Created {
				r.Unchecked = append(r.Unchecked, k.Address+": key policy")
			}
			continue
		}
		got, err := c.KMS.GetKeyPolicy(ctx, &kms.GetKeyPolicyInput{KeyId: aws.String(k.ARN), PolicyName: aws.String("default")})
		if err != nil {
			return fmt.Errorf("reading the policy of %s: %w", k.ARN, err)
		}
		if !r.same(k.Address+": key policy", policy(k), aws.ToString(got.Policy)) {
			r.restore(k.Address+" key policy (as planned)", policy(k), "aws kms put-key-policy --key-id %s --policy-name default --policy file://{doc}", k.ARN)
		}
		r.Checked++
	}
	for _, a := range e.Aliases {
		d, err := c.KMS.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(a.Name)})
		if apiCode(err) == "NotFoundException" {
			continue
		}
		if err != nil {
			return err
		}
		arn := aws.ToString(d.KeyMetadata.Arn)
		switch {
		case a.TargetARN != "":
			if arn != a.TargetARN && !strings.HasSuffix(a.TargetARN, ":key/"+aws.ToString(d.KeyMetadata.KeyId)) {
				r.mismatch("%s: %s points at %s, plan says %s", a.Address, a.Name, arn, a.TargetARN)
			}
		case a.TargetAddress != "":
			ok := false
			for _, addr := range newKeys[arn] {
				ok = ok || addr == a.TargetAddress
			}
			if !ok {
				r.mismatch("%s: %s points at %s, which isn't the key %s created", a.Address, a.Name, arn, a.TargetAddress)
			}
		}
		r.Checked++
	}
	return nil
}

// tagSet is a stable string for a set of tags.
func tagSet(t map[string]string) string {
	return fmt.Sprint(t) // fmt sorts map keys
}

func updatedHere(e awsmap.Sensitive, id string) bool {
	for _, k := range e.Keys {
		if !k.Created && strings.HasSuffix(k.ARN, ":key/"+id) {
			return true
		}
	}
	return false
}
