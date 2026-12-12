// Package verify compares IAM after an apply with what the plan said.
//
// IAM can limit which roles and policies a session may write, but not what
// their trust policies and documents say. A malicious provider could create
// the planned role with a trust policy that lets another account in. This
// check catches that after the fact.
package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"sort"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/geek0ps/asplanned/internal/awsmap"
)

// IAMAPI is the part of the IAM client the check uses.
type IAMAPI interface {
	GetRole(context.Context, *iam.GetRoleInput, ...func(*iam.Options)) (*iam.GetRoleOutput, error)
	GetRolePolicy(context.Context, *iam.GetRolePolicyInput, ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error)
	GetPolicy(context.Context, *iam.GetPolicyInput, ...func(*iam.Options)) (*iam.GetPolicyOutput, error)
	GetPolicyVersion(context.Context, *iam.GetPolicyVersionInput, ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error)
	ListRolePolicies(context.Context, *iam.ListRolePoliciesInput, ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error)
	ListAttachedRolePolicies(context.Context, *iam.ListAttachedRolePoliciesInput, ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error)
}

// Report is the outcome. Mismatches mean IAM doesn't match the plan.
// Unchecked lists documents that weren't known at plan time.
type Report struct {
	Mismatches []string
	Unchecked  []string
	Checked    int
}

// IAM checks every planned role, inline policy and managed policy.
func IAM(ctx context.Context, c IAMAPI, e awsmap.IAMExpect) (Report, error) {
	var r Report
	for _, want := range e.Roles {
		out, err := c.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(want.Name)})
		if notFound(err) {
			continue // not created (the apply may have stopped early)
		}
		if err != nil {
			return r, err
		}
		if !want.TrustKnown {
			r.Unchecked = append(r.Unchecked, want.Address+": trust policy")
		} else {
			r.same(want.Address+": trust policy", want.Trust, aws.ToString(out.Role.AssumeRolePolicyDocument))
		}
		got := ""
		if out.Role.PermissionsBoundary != nil {
			got = aws.ToString(out.Role.PermissionsBoundary.PermissionsBoundaryArn)
		}
		if want.BoundaryKnown && got != want.Boundary {
			r.Mismatches = append(r.Mismatches, fmt.Sprintf("%s: permissions boundary is %q, plan says %q", want.Address, got, want.Boundary))
		}
		r.Checked++
	}
	for _, want := range e.Inline {
		out, err := c.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(want.Role), PolicyName: aws.String(want.Name)})
		if notFound(err) {
			continue
		}
		if err != nil {
			return r, err
		}
		if !want.Known {
			r.Unchecked = append(r.Unchecked, want.Address+": policy")
		} else {
			r.same(want.Address+": policy", want.Document, aws.ToString(out.PolicyDocument))
		}
		r.Checked++
	}
	for _, want := range e.Policies {
		p, err := c.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: aws.String(want.ARN)})
		if notFound(err) {
			continue
		}
		if err != nil {
			return r, err
		}
		if !want.Known {
			r.Unchecked = append(r.Unchecked, want.Address+": policy")
			continue
		}
		v, err := c.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{PolicyArn: aws.String(want.ARN), VersionId: p.Policy.DefaultVersionId})
		if err != nil {
			return r, err
		}
		r.same(want.Address+": policy", want.Document, aws.ToString(v.PolicyVersion.Document))
		r.Checked++
	}
	// Roles this plan created should have only the planned inline and
	// managed policies.
	for _, role := range sortedKeys(e.InlineNames) {
		out, err := c.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: aws.String(role)})
		if notFound(err) {
			continue
		}
		if err != nil {
			return r, err
		}
		for _, n := range extra(out.PolicyNames, e.InlineNames[role]) {
			r.Mismatches = append(r.Mismatches, fmt.Sprintf("role %s has inline policy %q, which isn't in the plan", role, n))
		}
	}
	for _, role := range sortedKeys(e.AttachedARNs) {
		out, err := c.ListAttachedRolePolicies(ctx, &iam.ListAttachedRolePoliciesInput{RoleName: aws.String(role)})
		if notFound(err) {
			continue
		}
		if err != nil {
			return r, err
		}
		var got []string
		for _, p := range out.AttachedPolicies {
			got = append(got, aws.ToString(p.PolicyArn))
		}
		for _, a := range extra(got, e.AttachedARNs[role]) {
			r.Mismatches = append(r.Mismatches, fmt.Sprintf("role %s has policy %s attached, which isn't in the plan", role, a))
		}
	}
	return r, nil
}

// same records a mismatch if two policy documents differ in meaning.
func (r *Report) same(what, plan, live string) bool {
	if dec, err := url.QueryUnescape(live); err == nil {
		live = dec // IAM returns documents URL-encoded
	}
	a, errA := Normalize(plan)
	b, errB := Normalize(live)
	if errA == nil && errB == nil && reflect.DeepEqual(a, b) {
		return true
	}
	r.Mismatches = append(r.Mismatches, fmt.Sprintf("%s in AWS doesn't match the plan\n      plan: %s\n      AWS:  %s", what, compact(plan), compact(live)))
	return false
}

func compact(s string) string {
	var v any
	if json.Unmarshal([]byte(s), &v) == nil {
		b, _ := json.Marshal(v)
		return string(b)
	}
	return s
}

// Normalize parses a policy document into a form where equivalent documents
// are equal: a single statement or value becomes a list, lists of strings
// are sorted, and numbers and booleans become strings.
func Normalize(doc string) (any, error) {
	var v any
	if err := json.Unmarshal([]byte(doc), &v); err != nil {
		return nil, err
	}
	return norm(v, ""), nil
}

var scalarKeys = map[string]bool{"Version": true, "Effect": true, "Sid": true, "Id": true}

func norm(v any, key string) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, c := range x {
			out[k] = norm(c, k)
		}
		if key == "Statement" {
			return []any{out}
		}
		return out
	case []any:
		out := make([]any, 0, len(x))
		allStrings := true
		for _, c := range x {
			n := norm(c, "")
			if _, ok := n.(string); !ok {
				allStrings = false
			}
			out = append(out, n)
		}
		if allStrings {
			sort.Slice(out, func(i, j int) bool { return out[i].(string) < out[j].(string) })
		}
		return out
	case nil:
		return nil
	default:
		s := fmt.Sprint(x)
		if key == "" || scalarKeys[key] {
			return s
		}
		return []any{s} // "Action": "x" means the same as "Action": ["x"]
	}
}

func notFound(err error) bool {
	var nse *iamtypes.NoSuchEntityException
	return errors.As(err, &nse)
}

func extra(got, want []string) []string {
	ok := map[string]bool{}
	for _, w := range want {
		ok[w] = true
	}
	var out []string
	for _, g := range got {
		if !ok[g] {
			out = append(out, g)
		}
	}
	return out
}

func sortedKeys(m map[string][]string) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
