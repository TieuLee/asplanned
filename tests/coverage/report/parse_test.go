package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClassifyAWS(t *testing.T) {
	msg := `creating EC2 VPC: operation error EC2: CreateTags, https response error StatusCode: 403, RequestID: 0f1e2d3c-aaaa-bbbb-cccc-111122223333, api error UnauthorizedOperation: You are not authorized to perform this operation. User: arn:aws:sts::111122223333:assumed-role/apply/asplanned-abc is not authorized to perform: ec2:CreateTags on resource: arn:aws:ec2:eu-west-1:111122223333:vpc/* because no session policy allows the ec2:CreateTags action. Encoded authorization failure message: AbCdEf0123456789_-abcdefghijklmnopqrstuv`
	f := classify(msg)
	if f.Kind != KindAccessDenied || f.Action != "ec2:CreateTags" {
		t.Fatalf("kind/action: %+v", f)
	}
	if f.Scope != "arn:aws:ec2:eu-west-1:{account}:vpc/*" {
		t.Errorf("scope %q", f.Scope)
	}
	if f.Cause != "no session policy allows" {
		t.Errorf("cause %q", f.Cause)
	}
	if f.encoded == "" {
		t.Error("encoded message not kept for decoding")
	}
	for _, leak := range []string{"111122223333", "AbCdEf0123456789", "asplanned-abc", "0f1e2d3c"} {
		if strings.Contains(f.Message, leak) {
			t.Errorf("message leaks %q: %s", leak, f.Message)
		}
	}
}

func TestClassifyAWSQuotedResource(t *testing.T) {
	f := classify(`api error AccessDenied: User: arn:aws:sts::111122223333:assumed-role/a/b is not authorized to perform: s3:PutBucketPolicy on resource: "arn:aws:s3:::asplanned-coverage-ci-x" because no session policy allows the s3:PutBucketPolicy action`)
	if f.Action != "s3:PutBucketPolicy" || f.Scope != "arn:aws:s3:::asplanned-coverage-ci-x" {
		t.Fatalf("%+v", f)
	}
}

func TestClassifyAWSExplicitDeny(t *testing.T) {
	f := classify(`AccessDeniedException: User: arn:aws:sts::111122223333:assumed-role/a/b is not authorized to perform: lambda:CreateFunction on resource: arn:aws:lambda:eu-west-1:111122223333:function:x with an explicit deny in a session policy`)
	if f.Action != "lambda:CreateFunction" || f.Kind != KindAccessDenied {
		t.Fatalf("%+v", f)
	}
}

func TestClassifyAWSEncodedOnly(t *testing.T) {
	f := classify(`api error UnauthorizedOperation: You are not authorized to perform this operation. Encoded authorization failure message: zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz`)
	if f.Kind != KindAccessDenied || f.Action != "" || f.encoded == "" {
		t.Fatalf("%+v", f)
	}
	applyDecoded(&f, decodedMessage{Context: struct {
		Action   string `json:"action"`
		Resource string `json:"resource"`
	}{"ec2:CreateRoute", "arn:aws:ec2:eu-west-1:111122223333:route-table/rtb-1"}})
	if f.Action != "ec2:CreateRoute" || f.Scope != "arn:aws:ec2:eu-west-1:{account}:route-table/rtb-1" || !f.Decoded {
		t.Fatalf("%+v", f)
	}
}

func TestClassifyAzure(t *testing.T) {
	f := classify(`creating Network Security Group: unexpected status 403 (403 Forbidden) with error: AuthorizationFailed: The client '0b0b0b0b-1111-2222-3333-444444444444' with object id '0b0b0b0b-1111-2222-3333-444444444444' does not have authorization to perform action 'Microsoft.Network/networkSecurityGroups/write' over scope '/subscriptions/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/resourceGroups/asplanned-coverage-ci-rg/providers/Microsoft.Network/networkSecurityGroups/nsg' or the scope is invalid.`)
	if f.Kind != KindAuthorizationFailed || f.Action != "Microsoft.Network/networkSecurityGroups/write" {
		t.Fatalf("%+v", f)
	}
	if f.Scope != "/subscriptions/{subscription}/resourceGroups/asplanned-coverage-ci-rg/providers/Microsoft.Network/networkSecurityGroups/nsg" {
		t.Errorf("scope %q", f.Scope)
	}
	if strings.Contains(f.Message, "0b0b0b0b") || strings.Contains(f.Message, "aaaaaaaa") {
		t.Errorf("message leaks IDs: %s", f.Message)
	}
}

func TestClassifyAzureLinked(t *testing.T) {
	f := classify(`LinkedAuthorizationFailed: The client 'x' with object id 'y' has permission to perform action 'Microsoft.Network/virtualNetworks/subnets/write' on scope '/subscriptions/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/s'; however, it does not have permission to perform action(s) 'Microsoft.Network/routeTables/join/action' on the linked scope(s) '/subscriptions/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/resourceGroups/rg/providers/Microsoft.Network/routeTables/rt' (respectively) or the linked scope(s) are invalid.`)
	if f.Kind != KindLinkedAuthorization || f.Action != "Microsoft.Network/routeTables/join/action" ||
		f.Scope != "/subscriptions/{subscription}/resourceGroups/rg/providers/Microsoft.Network/routeTables/rt" {
		t.Fatalf("%+v", f)
	}
}

func TestParseTerraformJSON(t *testing.T) {
	in := strings.Join([]string{
		`{"@level":"info","type":"apply_start","hook":{"resource":{"addr":"module.vpc.aws_vpc.this[0]","resource_type":"aws_vpc"},"action":"create"}}`,
		`{"@level":"error","type":"apply_errored","hook":{"resource":{"addr":"module.vpc.aws_vpc.this[0]","resource_type":"aws_vpc"},"action":"create"}}`,
		`{"@level":"error","type":"diagnostic","diagnostic":{"severity":"error","summary":"creating EC2 VPC","detail":"User: arn:aws:sts::111122223333:assumed-role/a/b is not authorized to perform: ec2:CreateVpc on resource: arn:aws:ec2:eu-west-1:111122223333:vpc/* because no session policy allows the ec2:CreateVpc action","address":"module.vpc.aws_vpc.this[0]"}}`,
		`{"@level":"warn","type":"diagnostic","diagnostic":{"severity":"warning","summary":"deprecated"}}`,
		`not json`,
	}, "\n")
	fs := ParseTerraformJSON(strings.NewReader(in))
	if len(fs) != 1 {
		t.Fatalf("got %d findings: %+v", len(fs), fs)
	}
	f := fs[0]
	if f.ResourceType != "aws_vpc" || f.Operation != "create" || f.Action != "ec2:CreateVpc" {
		t.Fatalf("%+v", f)
	}
}

func TestParseTerraformJSONNoAddress(t *testing.T) {
	in := `{"type":"diagnostic","diagnostic":{"severity":"error","summary":"x","detail":"AuthorizationFailed: does not have authorization to perform action 'Microsoft.KeyVault/vaults/write' over scope '/subscriptions/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/resourceGroups/rg'","snippet":{"context":"resource \"azurerm_key_vault\" \"kv\""}}}`
	fs := ParseTerraformJSON(strings.NewReader(in))
	if len(fs) != 1 || fs[0].ResourceType != "azurerm_key_vault" {
		t.Fatalf("%+v", fs)
	}
}

func TestParseAsplannedStderr(t *testing.T) {
	in := `asplanned: 3 resources limited to exact ARNs, 0 by tag, 1 to actions only
asplanned: can't scope this plan:
  - module.x.aws_iam_user.u: resource type aws_iam_user can change who has access or turn off logging, so it must be mapped to exact ARNs, and it isn't yet
  - aws_foo.bar: resource type aws_foo is not supported yet
asplanned: running "terraform apply" with credentials limited to the plan
asplanned: exit status 1
`
	fs := ParseAsplannedStderr(strings.NewReader(in))
	if len(fs) != 2 {
		t.Fatalf("got %+v", fs)
	}
	if fs[0].Kind != KindRefused || fs[0].ResourceType != "aws_iam_user" || fs[1].ResourceType != "aws_foo" {
		t.Fatalf("%+v", fs)
	}
}

func TestParseAsplannedStderrOtherError(t *testing.T) {
	fs := ParseAsplannedStderr(strings.NewReader("asplanned: operation error STS: AssumeRole, api error AccessDenied: User: arn:aws:iam::111122223333:user/me is not authorized to perform: sts:AssumeRole on resource: arn:aws:iam::111122223333:role/apply\n"))
	if len(fs) != 1 || fs[0].Action != "sts:AssumeRole" || fs[0].Address != "(asplanned)" {
		t.Fatalf("%+v", fs)
	}
}

func TestTypeFromAddress(t *testing.T) {
	for in, want := range map[string]string{
		"aws_vpc.this":                            "aws_vpc",
		"module.vpc.aws_vpc.this[0]":              "aws_vpc",
		"module.a.module.b.aws_s3_bucket.b":       "aws_s3_bucket",
		`module.x["k"].azurerm_subnet.s["a.b"]`:   "azurerm_subnet",
		"module.l.data.aws_iam_policy_document.p": "aws_iam_policy_document",
	} {
		if got := typeFromAddress(in); got != want {
			t.Errorf("%s: got %q want %q", in, got, want)
		}
	}
}

func TestBuildAndMarkdown(t *testing.T) {
	dir := t.TempDir()
	sd := filepath.Join(dir, "results", "aws", "vpc")
	if err := os.MkdirAll(sd, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(sd, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("apply.exit", "0\n")
	write("update.exit", "1\n")
	write("update.jsonl", `{"type":"diagnostic","diagnostic":{"severity":"error","summary":"s","detail":"is not authorized to perform: ec2:CreateTags on resource: arn:aws:ec2:eu-west-1:111122223333:subnet/subnet-1 because no session policy allows the ec2:CreateTags action","address":"module.vpc.aws_subnet.public[0]"}}`+"\n")
	write("destroy.exit", "1\n")
	write("destroy.log", "some unrelated failure\n")
	if err := os.WriteFile(filepath.Join(dir, "run.env"), []byte("asplanned=v0.1.0\naccount=111122223333\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Build(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Stages) != 3 || r.Stages[0].Stage != "apply" || r.Stages[1].Result != "failed" {
		t.Fatalf("%+v", r.Stages)
	}
	if len(r.Findings) != 2 || r.Findings[0].ResourceType != "aws_subnet" || r.Findings[1].Kind != KindError {
		t.Fatalf("%+v", r.Findings)
	}
	md := Markdown(r)
	if !strings.Contains(md, "`ec2:CreateTags`") || strings.Contains(md, "111122223333") {
		t.Fatalf("markdown:\n%s", md)
	}
}

func TestRedactSecrets(t *testing.T) {
	in := `token eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl Authorization: Bearer abc.def sig=AbC%2Bdef user me@example.com key wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEYzz`
	out := Redact(in)
	for _, leak := range []string{"eyJhbGci", "abc.def", "AbC%2B", "me@example.com", "wJalrXUtnFEMI"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaks %q: %s", leak, out)
		}
	}
	keep := "/subscriptions/{subscription}/resourceGroups/asplanned-coverage-ci-abc-rg/providers/Microsoft.Network/virtualNetworks/asplanned-coverage-ci-abc-network-vnet"
	if Redact(keep) != keep {
		t.Errorf("changed a scope: %s", Redact(keep))
	}
}
