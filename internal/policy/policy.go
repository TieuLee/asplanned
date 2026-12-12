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
	Sid      string `json:"Sid,omitempty"`
	Effect   string `json:"Effect"`
	Action   any    `json:"Action"`
	Resource any    `json:"Resource"`
}

// readActions are allowed on every resource. Providers make many reads,
// some of which are expected to fail with "not found", so reads stay broad and
// only writes are limited to the plan.
var readActions = []string{
	"sts:GetCallerIdentity",
	"s3:Get*", "s3:List*",
	"sqs:Get*", "sqs:List*",
	"sns:Get*", "sns:List*",
	"logs:Describe*", "logs:List*",
	"iam:Get*", "iam:List*",
}

// Build turns write grants into one policy document. Grants with the same set
// of actions are merged into one statement, which keeps the policy small.
func Build(grants []awsmap.Grant) Document {
	byActions := map[string]map[string]bool{}
	actionLists := map[string][]string{}
	for _, g := range grants {
		acts := append([]string(nil), g.Actions...)
		sort.Strings(acts)
		key := strings.Join(acts, ",")
		if byActions[key] == nil {
			byActions[key] = map[string]bool{}
			actionLists[key] = acts
		}
		for _, r := range g.Resources {
			byActions[key][r] = true
		}
	}
	keys := make([]string, 0, len(byActions))
	for k := range byActions {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	doc := Document{Version: "2012-10-17"}
	doc.Statement = append(doc.Statement, Statement{Sid: "Reads", Effect: "Allow", Action: readActions, Resource: "*"})
	for _, k := range keys {
		var res []string
		for r := range byActions[k] {
			res = append(res, r)
		}
		sort.Strings(res)
		doc.Statement = append(doc.Statement, Statement{Effect: "Allow", Action: one(actionLists[k]), Resource: one(res)})
	}
	return doc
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
