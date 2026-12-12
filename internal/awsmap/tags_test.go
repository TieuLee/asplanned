package awsmap

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

var tagTarget = Target{Partition: "aws", Region: "eu-west-1", Account: "111122223333", Tag: Tag{"run", "r1"}}

// find returns the conditions of grants that allow action on a resource
// pattern containing res.
func find(gs []Grant, action, res string) []string {
	var out []string
	for _, g := range gs {
		for _, a := range g.Actions {
			if !strings.EqualFold(a, action) {
				continue
			}
			for _, r := range g.Resources {
				if strings.Contains(r, res) {
					b, _ := json.Marshal(g.Condition)
					out = append(out, string(b))
				}
			}
		}
	}
	return out
}

func TestTagGrants(t *testing.T) {
	gs, _ := tagGrants([]string{"ec2:CreateVpc", "ec2:DeleteVpc", "ec2:CreateSubnet", "ec2:CreateTags", "ec2:AuthorizeSecurityGroupIngress"}, tagTarget)
	cases := []struct{ action, res, want string }{
		// A VPC being created must be created with the tag.
		{"ec2:CreateVpc", ":vpc/", `{"StringEquals":{"aws:RequestTag/run":["r1"]}}`},
		// An existing VPC must have it.
		{"ec2:DeleteVpc", ":vpc/", `{"StringEquals":{"aws:ResourceTag/run":["r1"]}}`},
		// A subnet is created with the tag, inside a VPC that has it.
		{"ec2:CreateSubnet", ":subnet/", `{"StringEquals":{"aws:RequestTag/run":["r1"]}}`},
		{"ec2:CreateSubnet", ":vpc/", `{"StringEquals":{"aws:ResourceTag/run":["r1"]}}`},
		// A rule needs no tag of its own; its security group must have it.
		{"ec2:AuthorizeSecurityGroupIngress", ":security-group-rule/", `null`},
		{"ec2:AuthorizeSecurityGroupIngress", ":security-group/", `{"StringEquals":{"aws:ResourceTag/run":["r1"]}}`},
	}
	for _, c := range cases {
		got := find(gs, c.action, c.res)
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s on %s: got %v, want [%s]", c.action, c.res, got, c.want)
		}
	}
	// Tagging an untagged resource is only allowed while creating it.
	for _, c := range find(gs, "ec2:CreateTags", ":vpc/") {
		if strings.Contains(c, "RequestTag") && !strings.Contains(c, `"ec2:CreateAction"`) {
			t.Errorf("CreateTags with only the request tag lets anything be tagged: %s", c)
		}
	}
	// All patterns are in the run's account and region (or global).
	for _, g := range gs {
		for _, r := range g.Resources {
			if r != "*" && !strings.Contains(r, ":111122223333:") {
				t.Errorf("pattern outside the account: %s", r)
			}
		}
	}
}

func TestCheckTag(t *testing.T) {
	rc := func(before, after map[string]any) tfplan.ResourceChange {
		return tfplan.ResourceChange{Type: "aws_vpc", Change: tfplan.Change{Before: before, After: after, AfterUnknown: map[string]any{}}}
	}
	tagged := map[string]any{"tags_all": map[string]any{"run": "r1"}}
	other := map[string]any{"tags_all": map[string]any{"run": "x"}}
	if err := checkTag(rc(nil, tagged), tfplan.OpCreate, tagTarget.Tag); err != nil {
		t.Errorf("tagged create: %v", err)
	}
	if err := checkTag(rc(nil, other), tfplan.OpCreate, tagTarget.Tag); err == nil {
		t.Error("create without the tag should fail")
	}
	if err := checkTag(rc(other, tagged), tfplan.OpUpdate, tagTarget.Tag); err == nil {
		t.Error("adding the tag to an untagged resource should fail")
	}
	if err := checkTag(rc(other, nil), tfplan.OpDelete, tagTarget.Tag); err == nil {
		t.Error("deleting an untagged resource should fail")
	}
	if err := checkTag(rc(nil, map[string]any{"name": "x"}), tfplan.OpCreate, tagTarget.Tag); err != nil {
		t.Errorf("a type without tags isn't checked: %v", err)
	}
}

func TestDefaultTagsAddEC2Tagging(t *testing.T) {
	rc := tfplan.ResourceChange{Type: "aws_vpc", Change: tfplan.Change{
		After:        map[string]any{"cidr_block": "10.0.0.0/16", "tags": nil, "tags_all": map[string]any{"run": "r1"}},
		AfterUnknown: map[string]any{},
	}}
	acts, ok := pikeActions(rc, tfplan.OpCreate)
	if !ok {
		t.Fatal("aws_vpc not in pike data")
	}
	if !strings.Contains(strings.Join(acts, ","), "ec2:CreateTags") {
		t.Errorf("tags from default_tags need ec2:CreateTags: %v", acts)
	}
}

// Every action asplanned grants for exact types must exist in AWS's
// reference, so a typo can't silently grant nothing.
func TestExactActionsExist(t *testing.T) {
	sarTable()
	for typ, m := range mappers {
		for _, list := range [][]string{m.create, m.update, m.delete} {
			for _, a := range list {
				if _, ok := sar.Actions[strings.ToLower(a)]; !ok {
					t.Errorf("%s: %s is not an AWS action", typ, a)
				}
			}
		}
	}
}
