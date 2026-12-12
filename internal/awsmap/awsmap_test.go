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
	grants, problems := Map(load(t, "../../testdata/plan-create.json"), target)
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
	grants, problems := Map(p, target)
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
	grants, _ := Map(p, target)
	if len(grants) != 2 {
		t.Fatalf("want 2 grants, got %v", grants)
	}
}

func TestFailsClosed(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[
		{"address":"aws_lambda_function.f","mode":"managed","type":"aws_lambda_function","provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{}}},
		{"address":"aws_sqs_queue.q","mode":"managed","type":"aws_sqs_queue","provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{},"after_unknown":{"name":true}}}]}`)
	grants, problems := Map(p, target)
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
	grants, problems := Map(p, target)
	if len(grants) != 0 || len(problems) != 0 {
		t.Fatalf("grants=%v problems=%v", grants, problems)
	}
}
