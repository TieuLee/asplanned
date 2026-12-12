package policy

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/awsmap"
)

func TestMergesSameActions(t *testing.T) {
	d := Build([]awsmap.Grant{
		{Actions: []string{"sqs:CreateQueue", "sqs:TagQueue"}, Resources: []string{"arn:a"}},
		{Actions: []string{"sqs:TagQueue", "sqs:CreateQueue"}, Resources: []string{"arn:b"}},
	}, nil)
	if len(d.Statement) != 2 { // reads + one merged write statement
		t.Fatalf("want 2 statements, got %d", len(d.Statement))
	}
	b, _ := json.Marshal(d.Statement[1].Resource)
	if string(b) != `["arn:a","arn:b"]` {
		t.Errorf("resources: %s", b)
	}
}

func TestReadsAreBroadWritesAreNot(t *testing.T) {
	d := Build([]awsmap.Grant{{Actions: []string{"sns:CreateTopic"}, Resources: []string{"arn:t"}}}, nil)
	if d.Statement[0].Resource != "*" {
		t.Error("reads should be on *")
	}
	for _, a := range d.Statement[0].Action.([]string) {
		if !strings.Contains(a, ":Get") && !strings.Contains(a, ":List") && !strings.Contains(a, ":Describe") {
			t.Errorf("non-read action in read statement: %s", a)
		}
	}
	if d.Statement[1].Resource != "arn:t" {
		t.Errorf("write resource: %v", d.Statement[1].Resource)
	}
}

func TestSizeLimit(t *testing.T) {
	var gs []awsmap.Grant
	for i := 0; i < 60; i++ {
		gs = append(gs, awsmap.Grant{Actions: []string{"sqs:CreateQueue"}, Resources: []string{fmt.Sprintf("arn:aws:sqs:eu-west-1:111122223333:queue-number-%03d", i)}})
	}
	if _, err := Compact(Build(gs, nil)); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Errorf("want size error, got %v", err)
	}
	if s, err := Compact(Build(gs[:5], nil)); err != nil || len(s) > MaxInlineChars {
		t.Errorf("small policy failed: %v", err)
	}
}

func TestSplitFitsManagedPolicies(t *testing.T) {
	var gs []awsmap.Grant
	for i := 0; i < 300; i++ {
		gs = append(gs, awsmap.Grant{Actions: []string{"sqs:CreateQueue", "sqs:TagQueue"}, Resources: []string{fmt.Sprintf("arn:aws:sqs:eu-west-1:111122223333:queue-number-%03d", i)}})
	}
	d := Build(gs, nil)
	parts, err := Split(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) < 2 {
		t.Fatalf("want several parts, got %d", len(parts))
	}
	seen := map[string]bool{}
	for _, p := range parts {
		b, _ := json.Marshal(p)
		if len(b) > MaxManagedChars {
			t.Errorf("part is %d characters", len(b))
		}
		for _, s := range p.Statement {
			for _, r := range list(s.Resource) {
				seen[r] = true
			}
		}
	}
	if len(seen) != 301 { // 300 queues + "*" for reads
		t.Errorf("resources lost in split: %d", len(seen))
	}
}

func TestSplitRefusesTooMany(t *testing.T) {
	var gs []awsmap.Grant
	for i := 0; i < 3000; i++ {
		gs = append(gs, awsmap.Grant{Actions: []string{"sqs:CreateQueue"}, Resources: []string{fmt.Sprintf("arn:aws:sqs:eu-west-1:111122223333:a-rather-long-queue-name-%04d", i)}})
	}
	if _, err := Split(Build(gs, nil)); err == nil {
		t.Error("want error for too many policies")
	}
}
