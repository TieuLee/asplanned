package awsmap

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

var target = Target{Partition: "aws", Region: "eu-west-1", Account: "111122223333"}

func load(t *testing.T, path string) *tfplan.Plan {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := tfplan.Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func parse(t *testing.T, js string) *tfplan.Plan {
	t.Helper()
	p, err := tfplan.Parse(strings.NewReader(js))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func allResources(gs []Grant) []string {
	var r []string
	for _, g := range gs {
		r = append(r, g.Resources...)
	}
	return r
}

func TestRealCreatePlan(t *testing.T) {
	r := Map(load(t, "../../testdata/plan-create.json"), target)
	grants, problems := r.Grants, r.Problems
	if len(problems) > 0 {
		t.Fatalf("unexpected problems: %v", problems)
	}
	got := allResources(grants)
	for _, want := range []string{
		"arn:aws:s3:::asplanned-fixture-bucket",
		"arn:aws:s3:::asplanned-fixture-bucket/*",
		"arn:aws:sqs:eu-west-1:111122223333:asplanned-fixture-queue",
		"arn:aws:sns:eu-west-1:111122223333:asplanned-fixture-topic",
		"arn:aws:logs:eu-west-1:111122223333:log-group:/asplanned/fixture",
		"arn:aws:iam::111122223333:role/asplanned-fixture-role",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("missing resource %s in %v", want, got)
		}
	}
	for _, g := range grants {
		for _, a := range g.Actions {
			if a == "iam:CreateUser" || strings.HasSuffix(a, ":*") {
				t.Errorf("unexpected action %s", a)
			}
		}
	}
}

func TestDeleteUsesBeforeValues(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_sqs_queue.q","mode":"managed","type":"aws_sqs_queue",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["delete"],"before":{"name":"old-queue"},"after":null}}]}`)
	r := Map(p, target)
	grants, problems := r.Grants, r.Problems
	if len(problems) > 0 || len(grants) != 1 {
		t.Fatalf("grants=%v problems=%v", grants, problems)
	}
	if grants[0].Actions[0] != "sqs:DeleteQueue" || grants[0].Resources[0] != "arn:aws:sqs:eu-west-1:111122223333:old-queue" {
		t.Errorf("got %+v", grants[0])
	}
}

func TestReplaceNeedsBothDeleteAndCreate(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_sns_topic.t","mode":"managed","type":"aws_sns_topic",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["delete","create"],"before":{"name":"old"},"after":{"name":"new"},"after_unknown":{}}}]}`)
	r := Map(p, target)
	grants, _ := r.Grants, r.Problems
	if len(grants) != 2 {
		t.Fatalf("want 2 grants, got %v", grants)
	}
}

func TestFailsClosed(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[
		{"address":"aws_made_up_thing.k","mode":"managed","type":"aws_made_up_thing","provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{}}},
		{"address":"aws_sqs_queue.q","mode":"managed","type":"aws_sqs_queue","provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{},"after_unknown":{"name":true}}}]}`)
	r := Map(p, target)
	grants, problems := r.Grants, r.Problems
	if len(grants) != 0 || len(problems) != 2 {
		t.Fatalf("grants=%v problems=%v", grants, problems)
	}
	if !strings.Contains(problems[0].Reason, "not supported") || !strings.Contains(problems[1].Reason, "not known until apply") {
		t.Errorf("problems: %v", problems)
	}
}

func TestSkipsNoOpsDataSourcesAndOtherProviders(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[
		{"address":"random_id.x","mode":"managed","type":"random_id","provider_name":"registry.terraform.io/hashicorp/random","change":{"actions":["create"],"after":{}}},
		{"address":"data.aws_caller_identity.c","mode":"data","type":"aws_caller_identity","provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["read"]}},
		{"address":"aws_sqs_queue.q","mode":"managed","type":"aws_sqs_queue","provider_name":"registry.opentofu.org/hashicorp/aws","change":{"actions":["no-op"],"before":{"name":"q"},"after":{"name":"q"}}}]}`)
	r := Map(p, target)
	grants, problems := r.Grants, r.Problems
	if len(grants) != 0 || len(problems) != 0 {
		t.Fatalf("grants=%v problems=%v", grants, problems)
	}
}

func TestActionsOnlyTier(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_eks_cluster.c","mode":"managed","type":"aws_eks_cluster","name":"c",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{"name":"demo","tags":{"a":"b"}},"after_unknown":{}}}]}`)
	r := Map(p, target)
	if len(r.Problems) != 0 {
		t.Fatalf("problems: %v", r.Problems)
	}
	if r.Tiers["aws_eks_cluster.c"] != TierActions {
		t.Errorf("tier: %v", r.Tiers)
	}
	var writes []string
	for _, g := range r.Grants {
		if len(g.Resources) != 1 || g.Resources[0] != "*" {
			t.Errorf("actions-only grant should be on *: %+v", g)
		}
		writes = append(writes, g.Actions...)
	}
	if !slices.Contains(writes, "eks:CreateCluster") || !slices.Contains(writes, "eks:TagResource") {
		t.Errorf("missing eks actions in %v", writes)
	}
	for _, a := range writes {
		if IsRead(a) || strings.HasPrefix(a, "s3:") {
			t.Errorf("unexpected write %s", a)
		}
	}
	if !slices.Contains(r.Reads, "eks:DescribeCluster") {
		t.Errorf("reads: %v", r.Reads)
	}
}

func TestExactWinsOverActionsOnly(t *testing.T) {
	r := Map(load(t, "../../testdata/plan-create.json"), target)
	for addr, tier := range r.Tiers {
		if tier != TierExact {
			t.Errorf("%s: want exact, got %s", addr, tier)
		}
	}
}

func TestEmbeddedDataLoads(t *testing.T) {
	if n := len(SupportedActionsOnly()); n < 1000 {
		t.Errorf("only %d actions-only types", n)
	}
	if !IsRead("ec2:DescribeVpcs") || IsRead("ec2:CreateVpc") || IsRead("iam:CreateUser") {
		t.Error("IsRead is wrong")
	}
}

func TestActionsOnlyGuardsPrivilegeEscalation(t *testing.T) {
	r := Map(load(t, "../../testdata/plan-eks.json"), target)
	if len(r.Problems) != 0 {
		t.Fatalf("problems: %v", r.Problems)
	}
	for _, g := range r.Grants {
		for _, a := range g.Actions {
			if a == "iam:PassRole" {
				for _, res := range g.Resources {
					if res == "*" || !strings.Contains(res, ":role/asplanned-eks-") {
						t.Errorf("iam:PassRole on %s", res)
					}
				}
			}
			if slices.Contains(g.Resources, "*") && strings.HasPrefix(a, "iam:") && a != "iam:CreateServiceLinkedRole" {
				t.Errorf("IAM write %s on *", a)
			}
		}
	}
	var passed []string
	for _, g := range r.Grants {
		if slices.Contains(g.Actions, "iam:PassRole") {
			passed = append(passed, g.Resources...)
		}
	}
	for _, want := range []string{"arn:aws:iam::111122223333:role/asplanned-eks-cluster", "arn:aws:iam::111122223333:role/asplanned-eks-nodes"} {
		if !slices.Contains(passed, want) {
			t.Errorf("PassRole missing %s (got %v)", want, passed)
		}
	}
}

func TestGuarded(t *testing.T) {
	cases := []struct {
		action, typ string
		want        bool
	}{
		{"iam:AddRoleToInstanceProfile", "aws_eks_cluster", true},
		{"iam:CreateUser", "aws_iam_user", false},
		{"iam:CreateServiceLinkedRole", "aws_eks_cluster", false},
		{"cloudtrail:StopLogging", "aws_s3_bucket_policy", true},
		{"cloudtrail:CreateTrail", "aws_cloudtrail", false},
		{"sts:AssumeRole", "aws_anything", true},
		{"ec2:RunInstances", "aws_eks_node_group", false},
	}
	for _, c := range cases {
		if got := guarded(c.action, c.typ); got != c.want {
			t.Errorf("guarded(%s, %s) = %v", c.action, c.typ, got)
		}
	}
}
