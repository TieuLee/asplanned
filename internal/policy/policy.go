// Package policy builds the STS session policy for a plan.
package policy

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/geek0ps/asplanned/internal/awsmap"
)

// MaxInlineChars is the STS limit on an inline session policy's plain text.
const MaxInlineChars = 2048

// Document is an IAM policy document.
type Document struct {
	Version   string      `json:"Version"`
	Statement []Statement `json:"Statement"`
}

// Statement is one IAM policy statement. Single values are written as plain
// strings to save space.
type Statement struct {
	Sid       string                         `json:"Sid,omitempty"`
	Effect    string                         `json:"Effect"`
	Action    any                            `json:"Action"`
	Resource  any                            `json:"Resource"`
	Condition map[string]map[string][]string `json:"Condition,omitempty"`
}

// readActions are the read permissions for each service. Providers make many
// reads, some of which are expected to fail with "not found", so reads stay
// broad and only writes are limited to the plan. Secrets Manager reads leave
// out GetSecretValue, which no supported resource needs.
var readActions = map[string][]string{
	"s3":             {"s3:Get*", "s3:List*"},
	"sqs":            {"sqs:Get*", "sqs:List*"},
	"sns":            {"sns:Get*", "sns:List*"},
	"logs":           {"logs:Describe*", "logs:List*"},
	"cloudwatch":     {"cloudwatch:Describe*", "cloudwatch:List*"},
	"iam":            {"iam:Get*", "iam:List*"},
	"dynamodb":       {"dynamodb:Describe*", "dynamodb:List*"},
	"lambda":         {"lambda:Get*", "lambda:List*"},
	"ecr":            {"ecr:Describe*", "ecr:Get*", "ecr:List*"},
	"ssm":            {"ssm:Describe*", "ssm:GetParameter*", "ssm:List*"},
	"events":         {"events:Describe*", "events:List*"},
	"states":         {"states:Describe*", "states:List*", "states:ValidateStateMachineDefinition"},
	"ecs":            {"ecs:Describe*", "ecs:List*"},
	"secretsmanager": {"secretsmanager:DescribeSecret", "secretsmanager:GetResourcePolicy", "secretsmanager:List*"},
}

// Build turns write grants into one policy document. Grants are merged
// exactly, without widening anything: first statements with the same actions
// and condition share their resources, then statements with the same resources
// and condition share their actions.
func Build(grants []awsmap.Grant, extraReads []string) Document {
	type stmt struct {
		actions, resources map[string]bool
		cond               map[string]map[string][]string
	}
	condKey := func(c map[string]map[string][]string) string {
		b, _ := json.Marshal(c) // map keys are sorted, so this is stable
		return string(b)
	}
	setKey := func(m map[string]bool) string { return strings.Join(sorted(m), ",") }

	// Pass 1: merge by actions + condition.
	byActions := map[string]*stmt{}
	services := map[string]bool{}
	for _, g := range grants {
		acts := map[string]bool{}
		for _, a := range g.Actions {
			acts[a] = true
			services[strings.SplitN(a, ":", 2)[0]] = true
		}
		k := setKey(acts) + "|" + condKey(g.Condition)
		s := byActions[k]
		if s == nil {
			s = &stmt{actions: acts, resources: map[string]bool{}, cond: g.Condition}
			byActions[k] = s
		}
		for _, r := range g.Resources {
			s.resources[r] = true
		}
	}
	// Pass 2: merge by resources + condition.
	byResources := map[string]*stmt{}
	for _, s := range byActions {
		k := setKey(s.resources) + "|" + condKey(s.cond)
		if t := byResources[k]; t != nil {
			for a := range s.actions {
				t.actions[a] = true
			}
			continue
		}
		byResources[k] = s
	}
	keys := make([]string, 0, len(byResources))
	for k := range byResources {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	readSet := map[string]bool{"sts:GetCallerIdentity": true}
	for svc := range services {
		for _, a := range readActions[svc] {
			readSet[a] = true
		}
	}
	for _, a := range extraReads {
		readSet[a] = true
	}
	reads := sorted(readSet)
	doc := Document{Version: "2012-10-17"}
	doc.Statement = append(doc.Statement, Statement{Sid: "Reads", Effect: "Allow", Action: one(reads), Resource: "*"})
	for _, k := range keys {
		s := byResources[k]
		doc.Statement = append(doc.Statement, Statement{Effect: "Allow", Action: one(sorted(s.actions)), Resource: one(sorted(s.resources)), Condition: s.cond})
	}
	return doc
}

func sorted(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func one(s []string) any {
	if len(s) == 1 {
		return s[0]
	}
	return s
}

// Compact returns the policy as compact JSON, and an error if it's over the
// STS inline size limit.
func Compact(d Document) (string, error) {
	b, err := json.Marshal(d)
	if err != nil {
		return "", err
	}
	if len(b) > MaxInlineChars {
		return string(b), fmt.Errorf("the session policy is %d characters, over the %d-character STS limit; split the plan into smaller applies (for example with -target)", len(b), MaxInlineChars)
	}
	return string(b), nil
}

// MaxManagedChars is the IAM limit on a customer managed policy's size.
const MaxManagedChars = 6144

// MaxManagedPolicies is how many managed policy ARNs one STS session accepts.
const MaxManagedPolicies = 10

// Split divides a policy into documents that each fit in a managed policy.
// Statements are packed in order; a statement too big on its own is split by
// resources, then by actions. It returns an error if more than
// MaxManagedPolicies documents are needed.
func Split(d Document) ([]Document, error) {
	var parts []Statement
	for _, s := range d.Statement {
		parts = append(parts, splitStatement(s)...)
	}
	var docs []Document
	cur := Document{Version: d.Version}
	for _, s := range parts {
		next := cur
		next.Statement = append(append([]Statement(nil), cur.Statement...), s)
		if size(next) > MaxManagedChars && len(cur.Statement) > 0 {
			docs = append(docs, cur)
			cur = Document{Version: d.Version, Statement: []Statement{s}}
			continue
		}
		cur = next
	}
	if len(cur.Statement) > 0 {
		docs = append(docs, cur)
	}
	if len(docs) > MaxManagedPolicies {
		return nil, fmt.Errorf("the plan needs %d managed policies, over the limit of %d per session; split it into smaller applies (for example with -target)", len(docs), MaxManagedPolicies)
	}
	return docs, nil
}

func size(d Document) int {
	b, _ := json.Marshal(d)
	return len(b)
}

func list(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []string:
		return x
	}
	return nil
}

// splitStatement halves a statement's resources (or, failing that, actions)
// until each piece fits in a managed policy on its own.
func splitStatement(s Statement) []Statement {
	if size(Document{Version: "2012-10-17", Statement: []Statement{s}}) <= MaxManagedChars {
		return []Statement{s}
	}
	res, acts := list(s.Resource), list(s.Action)
	a, b := s, s
	switch {
	case len(res) > 1:
		a.Resource, b.Resource = one(res[:len(res)/2]), one(res[len(res)/2:])
	case len(acts) > 1:
		a.Action, b.Action = one(acts[:len(acts)/2]), one(acts[len(acts)/2:])
	default:
		return []Statement{s} // can't be split further; IAM will reject it
	}
	return append(splitStatement(a), splitStatement(b)...)
}
