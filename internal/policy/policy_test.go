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
	})
	if len(d.Statement) != 2 { // reads + one merged write statement
		t.Fatalf("want 2 statements, got %d", len(d.Statement))
	}
	b, _ := json.Marshal(d.Statement[1].Resource)
	if string(b) != `["arn:a","arn:b"]` {
		t.Errorf("resources: %s", b)
	}
}

func TestReadsAreBroadWritesAreNot(t *testing.T) {
	d := Build([]awsmap.Grant{{Actions: []string{"sns:CreateTopic"}, Resources: []string{"arn:t"}}})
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
	if _, err := Compact(Build(gs)); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Errorf("want size error, got %v", err)
	}
	if s, err := Compact(Build(gs[:5])); err != nil || len(s) > MaxInlineChars {
		t.Errorf("small policy failed: %v", err)
	}
}
