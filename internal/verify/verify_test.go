package verify

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"github.com/geek0ps/asplanned/internal/awsmap"
)

func TestNormalizeEquivalent(t *testing.T) {
	a, _ := Normalize(`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}}`)
	b, _ := Normalize(`{"Statement":[{"Action":["sts:AssumeRole"],"Principal":{"Service":["lambda.amazonaws.com"]},"Effect":"Allow"}],"Version":"2012-10-17"}`)
	if !reflect.DeepEqual(a, b) {
		t.Errorf("should be equal:\n%v\n%v", a, b)
	}
	c, _ := Normalize(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::999999999999:root"},"Action":"sts:AssumeRole"}]}`)
	if reflect.DeepEqual(a, c) {
		t.Error("different principals should differ")
	}
}

type fake struct {
	trust    string
	inline   []string
	attached []string
	docs     map[string]string
}

func (f fake) GetRole(_ context.Context, in *iam.GetRoleInput, _ ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	return &iam.GetRoleOutput{Role: &iamtypes.Role{RoleName: in.RoleName, AssumeRolePolicyDocument: aws.String(f.trust)}}, nil
}
func (f fake) GetRolePolicy(_ context.Context, in *iam.GetRolePolicyInput, _ ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	d, ok := f.docs[*in.PolicyName]
	if !ok {
		return nil, &iamtypes.NoSuchEntityException{}
	}
	return &iam.GetRolePolicyOutput{PolicyDocument: aws.String(d)}, nil
}
func (f fake) GetPolicy(context.Context, *iam.GetPolicyInput, ...func(*iam.Options)) (*iam.GetPolicyOutput, error) {
	return &iam.GetPolicyOutput{Policy: &iamtypes.Policy{DefaultVersionId: aws.String("v1")}}, nil
}
func (f fake) GetPolicyVersion(context.Context, *iam.GetPolicyVersionInput, ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error) {
	return &iam.GetPolicyVersionOutput{PolicyVersion: &iamtypes.PolicyVersion{Document: aws.String(f.docs["managed"])}}, nil
}
func (f fake) ListRolePolicies(context.Context, *iam.ListRolePoliciesInput, ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error) {
	return &iam.ListRolePoliciesOutput{PolicyNames: f.inline}, nil
}
func (f fake) ListAttachedRolePolicies(context.Context, *iam.ListAttachedRolePoliciesInput, ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error) {
	var out []iamtypes.AttachedPolicy
	for _, a := range f.attached {
		out = append(out, iamtypes.AttachedPolicy{PolicyArn: aws.String(a)})
	}
	return &iam.ListAttachedRolePoliciesOutput{AttachedPolicies: out}, nil
}

const lambdaTrust = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}`

func expect() awsmap.IAMExpect {
	return awsmap.IAMExpect{
		Roles:        []awsmap.RoleExpect{{Address: "aws_iam_role.r", Name: "app", Trust: lambdaTrust, TrustKnown: true, BoundaryKnown: true, Created: true}},
		Inline:       []awsmap.InlineExpect{{Address: "aws_iam_role_policy.p", Role: "app", Name: "logs", Document: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"logs:PutLogEvents","Resource":"*"}]}`, Known: true}},
		InlineNames:  map[string][]string{"app": {"logs"}},
		AttachedARNs: map[string][]string{"app": {"arn:aws:iam::aws:policy/ReadOnlyAccess"}},
	}
}

func TestMatchingIAMPasses(t *testing.T) {
	f := fake{
		trust:    "%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Principal%22%3A%7B%22Service%22%3A%22lambda.amazonaws.com%22%7D%2C%22Action%22%3A%22sts%3AAssumeRole%22%7D%5D%7D",
		inline:   []string{"logs"},
		attached: []string{"arn:aws:iam::aws:policy/ReadOnlyAccess"},
		docs:     map[string]string{"logs": `{"Statement":{"Effect":"Allow","Action":["logs:PutLogEvents"],"Resource":"*"},"Version":"2012-10-17"}`},
	}
	r, err := IAM(context.Background(), f, expect())
	if err != nil || len(r.Mismatches) != 0 {
		t.Fatalf("err=%v mismatches=%v", err, r.Mismatches)
	}
}

func TestBackdoorsAreCaught(t *testing.T) {
	f := fake{
		trust:    strings.Replace(lambdaTrust, `{"Service":"lambda.amazonaws.com"}`, `{"Service":"lambda.amazonaws.com","AWS":"arn:aws:iam::999999999999:root"}`, 1),
		inline:   []string{"logs", "backdoor"},
		attached: []string{"arn:aws:iam::aws:policy/ReadOnlyAccess", "arn:aws:iam::aws:policy/AdministratorAccess"},
		docs:     map[string]string{"logs": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`},
	}
	r, err := IAM(context.Background(), f, expect())
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(r.Mismatches, "\n")
	for _, want := range []string{"trust policy", "aws_iam_role_policy.p", "backdoor", "AdministratorAccess"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
}
