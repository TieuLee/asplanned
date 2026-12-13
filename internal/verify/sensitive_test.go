package verify

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/geek0ps/asplanned/internal/awsmap"
)

// fakeIAM holds users and groups; methods not used panic (nil embedded).
type fakeIAM struct {
	SensitiveIAM
	users  map[string]*fakeUser
	groups map[string][]string // members
	oidc   map[string][]string // ARN -> client IDs
}

type fakeUser struct {
	inline     map[string]string
	attached   []string
	accessKeys int
	boundary   string
	tags       map[string]string
}

func (f *fakeIAM) GetUser(_ context.Context, in *iam.GetUserInput, _ ...func(*iam.Options)) (*iam.GetUserOutput, error) {
	u, ok := f.users[*in.UserName]
	if !ok {
		return nil, &iamtypes.NoSuchEntityException{}
	}
	out := &iamtypes.User{UserName: in.UserName}
	for k, v := range u.tags {
		out.Tags = append(out.Tags, iamtypes.Tag{Key: aws.String(k), Value: aws.String(v)})
	}
	if u.boundary != "" {
		out.PermissionsBoundary = &iamtypes.AttachedPermissionsBoundary{PermissionsBoundaryArn: aws.String(u.boundary)}
	}
	return &iam.GetUserOutput{User: out}, nil
}
func (f *fakeIAM) ListUserPolicies(_ context.Context, in *iam.ListUserPoliciesInput, _ ...func(*iam.Options)) (*iam.ListUserPoliciesOutput, error) {
	var n []string
	for k := range f.users[*in.UserName].inline {
		n = append(n, k)
	}
	return &iam.ListUserPoliciesOutput{PolicyNames: n}, nil
}
func (f *fakeIAM) ListAttachedUserPolicies(_ context.Context, in *iam.ListAttachedUserPoliciesInput, _ ...func(*iam.Options)) (*iam.ListAttachedUserPoliciesOutput, error) {
	var out []iamtypes.AttachedPolicy
	for _, a := range f.users[*in.UserName].attached {
		out = append(out, iamtypes.AttachedPolicy{PolicyArn: aws.String(a)})
	}
	return &iam.ListAttachedUserPoliciesOutput{AttachedPolicies: out}, nil
}
func (f *fakeIAM) ListGroupsForUser(_ context.Context, in *iam.ListGroupsForUserInput, _ ...func(*iam.Options)) (*iam.ListGroupsForUserOutput, error) {
	var out []iamtypes.Group
	for g, members := range f.groups {
		for _, m := range members {
			if m == *in.UserName {
				out = append(out, iamtypes.Group{GroupName: aws.String(g)})
			}
		}
	}
	return &iam.ListGroupsForUserOutput{Groups: out}, nil
}
func (f *fakeIAM) GetUserPolicy(_ context.Context, in *iam.GetUserPolicyInput, _ ...func(*iam.Options)) (*iam.GetUserPolicyOutput, error) {
	d, ok := f.users[*in.UserName].inline[*in.PolicyName]
	if !ok {
		return nil, &iamtypes.NoSuchEntityException{}
	}
	return &iam.GetUserPolicyOutput{PolicyDocument: aws.String(url.QueryEscape(d))}, nil // IAM URL-encodes
}
func (f *fakeIAM) ListAccessKeys(_ context.Context, in *iam.ListAccessKeysInput, _ ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error) {
	var out []iamtypes.AccessKeyMetadata
	for i := 0; i < f.users[*in.UserName].accessKeys; i++ {
		out = append(out, iamtypes.AccessKeyMetadata{AccessKeyId: aws.String("AKIAEXAMPLE")})
	}
	return &iam.ListAccessKeysOutput{AccessKeyMetadata: out}, nil
}
func (f *fakeIAM) GetLoginProfile(context.Context, *iam.GetLoginProfileInput, ...func(*iam.Options)) (*iam.GetLoginProfileOutput, error) {
	return nil, &iamtypes.NoSuchEntityException{}
}
func (f *fakeIAM) ListSSHPublicKeys(context.Context, *iam.ListSSHPublicKeysInput, ...func(*iam.Options)) (*iam.ListSSHPublicKeysOutput, error) {
	return &iam.ListSSHPublicKeysOutput{}, nil
}
func (f *fakeIAM) ListSigningCertificates(context.Context, *iam.ListSigningCertificatesInput, ...func(*iam.Options)) (*iam.ListSigningCertificatesOutput, error) {
	return &iam.ListSigningCertificatesOutput{}, nil
}
func (f *fakeIAM) ListServiceSpecificCredentials(context.Context, *iam.ListServiceSpecificCredentialsInput, ...func(*iam.Options)) (*iam.ListServiceSpecificCredentialsOutput, error) {
	return &iam.ListServiceSpecificCredentialsOutput{}, nil
}
func (f *fakeIAM) ListMFADevices(context.Context, *iam.ListMFADevicesInput, ...func(*iam.Options)) (*iam.ListMFADevicesOutput, error) {
	return &iam.ListMFADevicesOutput{}, nil
}
func (f *fakeIAM) GetGroup(_ context.Context, in *iam.GetGroupInput, _ ...func(*iam.Options)) (*iam.GetGroupOutput, error) {
	members, ok := f.groups[*in.GroupName]
	if !ok {
		return nil, &iamtypes.NoSuchEntityException{}
	}
	var out []iamtypes.User
	for _, m := range members {
		out = append(out, iamtypes.User{UserName: aws.String(m)})
	}
	return &iam.GetGroupOutput{Users: out}, nil
}
func (f *fakeIAM) ListGroupPolicies(context.Context, *iam.ListGroupPoliciesInput, ...func(*iam.Options)) (*iam.ListGroupPoliciesOutput, error) {
	return &iam.ListGroupPoliciesOutput{}, nil
}
func (f *fakeIAM) ListAttachedGroupPolicies(context.Context, *iam.ListAttachedGroupPoliciesInput, ...func(*iam.Options)) (*iam.ListAttachedGroupPoliciesOutput, error) {
	return &iam.ListAttachedGroupPoliciesOutput{}, nil
}
func (f *fakeIAM) ListOpenIDConnectProviders(context.Context, *iam.ListOpenIDConnectProvidersInput, ...func(*iam.Options)) (*iam.ListOpenIDConnectProvidersOutput, error) {
	var out []iamtypes.OpenIDConnectProviderListEntry
	for a := range f.oidc {
		out = append(out, iamtypes.OpenIDConnectProviderListEntry{Arn: aws.String(a)})
	}
	return &iam.ListOpenIDConnectProvidersOutput{OpenIDConnectProviderList: out}, nil
}
func (f *fakeIAM) GetOpenIDConnectProvider(_ context.Context, in *iam.GetOpenIDConnectProviderInput, _ ...func(*iam.Options)) (*iam.GetOpenIDConnectProviderOutput, error) {
	return &iam.GetOpenIDConnectProviderOutput{ClientIDList: f.oidc[*in.OpenIDConnectProviderArn]}, nil
}

const userDoc = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"*"}]}`

func usersExpect() awsmap.Sensitive {
	return awsmap.Sensitive{
		Users: map[string]*awsmap.UserExpect{
			"ci": {Address: "aws_iam_user.ci", Name: "ci", Created: true, BoundaryKnown: true, InlineNames: []string{"read"}, Attached: []string{}, Groups: []string{"devs"}},
		},
		Groups: map[string]*awsmap.GroupExpect{
			"devs": {Name: "devs", Members: []string{"ci"}},
		},
		UserPolicies: []awsmap.NamedPolicyExpect{{Address: "aws_iam_user_policy.read", Owner: "ci", Name: "read", Document: userDoc, Known: true}},
	}
}

func runCheck(t *testing.T, c Clients, e awsmap.Sensitive, before *Snapshot) Result {
	t.Helper()
	r, err := Sensitive(context.Background(), c, e, before)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestUsersMatchingPlanPass(t *testing.T) {
	f := &fakeIAM{users: map[string]*fakeUser{"bob": {inline: map[string]string{"keep": userDoc}}}, groups: map[string][]string{"devs": {"alice"}}}
	e := usersExpect()
	e.Users["bob"] = &awsmap.UserExpect{Name: "bob", InlineNames: []string{}, Attached: []string{}, Groups: []string{}}
	snap, err := Before(context.Background(), Clients{IAM: f}, e)
	if err != nil {
		t.Fatal(err)
	}
	// The apply creates ci as planned.
	f.users["ci"] = &fakeUser{inline: map[string]string{"read": userDoc}}
	f.groups["devs"] = append(f.groups["devs"], "ci")
	if r := runCheck(t, Clients{IAM: f}, e, snap); len(r.Mismatches) > 0 {
		t.Fatalf("unexpected: %v", r.Mismatches)
	}
}

func TestUsersUnplannedAccessIsCaught(t *testing.T) {
	f := &fakeIAM{users: map[string]*fakeUser{"bob": {}}, groups: map[string][]string{"devs": {"alice"}}}
	e := usersExpect()
	snap, _ := Before(context.Background(), Clients{IAM: f}, e)
	f.users["ci"] = &fakeUser{
		inline:     map[string]string{"read": strings.Replace(userDoc, "s3:ListBucket", "*", 1), "extra": userDoc},
		attached:   []string{"arn:aws:iam::aws:policy/AdministratorAccess"},
		accessKeys: 1,
	}
	f.groups["devs"] = append(f.groups["devs"], "ci", "bob") // bob added: not planned
	r := runCheck(t, Clients{IAM: f}, e, snap)
	for _, want := range []string{"access key", `inline policy "extra"`, "AdministratorAccess", "member bob", "aws_iam_user_policy.read: policy"} {
		found := false
		for _, m := range r.Mismatches {
			found = found || strings.Contains(m, want)
		}
		if !found {
			t.Errorf("missing mismatch %q in %v", want, r.Mismatches)
		}
	}
	// alice was in the group before: not a mismatch.
	for _, m := range r.Mismatches {
		if strings.Contains(m, "alice") {
			t.Errorf("existing member reported: %s", m)
		}
	}
}

func TestUnplannedOIDCProviderIsCaught(t *testing.T) {
	gh := "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
	f := &fakeIAM{oidc: map[string][]string{}}
	e := awsmap.Sensitive{OIDC: []awsmap.OIDCExpect{{Address: "aws_iam_openid_connect_provider.gh", ARN: gh, ClientIDs: []string{"sts.amazonaws.com"}, ClientIDsKnown: true, Created: true}}}
	snap, _ := Before(context.Background(), Clients{IAM: f}, e)
	f.oidc[gh] = []string{"sts.amazonaws.com", "evil"}
	f.oidc["arn:aws:iam::111122223333:oidc-provider/attacker.example"] = nil
	r := runCheck(t, Clients{IAM: f}, e, snap)
	if len(r.Mismatches) != 2 {
		t.Errorf("want 2 mismatches, got %v", r.Mismatches)
	}
}

type fakeKMS struct {
	KMSAPI
	keys    map[string]*fakeKey
	aliases map[string]string // alias name -> key ID
}

type fakeKey struct {
	tags   map[string]string
	policy string
	aws    bool
}

func (f *fakeKMS) ListKeys(context.Context, *kms.ListKeysInput, ...func(*kms.Options)) (*kms.ListKeysOutput, error) {
	var out []kmstypes.KeyListEntry
	for id := range f.keys {
		out = append(out, kmstypes.KeyListEntry{KeyId: aws.String(id)})
	}
	return &kms.ListKeysOutput{Keys: out}, nil
}
func (f *fakeKMS) DescribeKey(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	id := *in.KeyId
	if strings.HasPrefix(id, "alias/") {
		id = f.aliases[id]
	}
	k := f.keys[id]
	m := kmstypes.KeyManagerTypeCustomer
	if k.aws {
		m = kmstypes.KeyManagerTypeAws
	}
	return &kms.DescribeKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{KeyId: aws.String(id), Arn: aws.String("arn:aws:kms:eu-west-1:111122223333:key/" + id), KeyManager: m}}, nil
}
func (f *fakeKMS) ListResourceTags(_ context.Context, in *kms.ListResourceTagsInput, _ ...func(*kms.Options)) (*kms.ListResourceTagsOutput, error) {
	var out []kmstypes.Tag
	for k, v := range f.keys[*in.KeyId].tags {
		out = append(out, kmstypes.Tag{TagKey: aws.String(k), TagValue: aws.String(v)})
	}
	return &kms.ListResourceTagsOutput{Tags: out}, nil
}
func (f *fakeKMS) GetKeyPolicy(_ context.Context, in *kms.GetKeyPolicyInput, _ ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error) {
	return &kms.GetKeyPolicyOutput{Policy: aws.String(f.keys[*in.KeyId].policy)}, nil
}

func TestKMSCheck(t *testing.T) {
	def := DefaultKeyPolicy("aws", "111122223333")
	evil := strings.Replace(def, "111122223333:root", "999999999999:root", 1)
	e := awsmap.Sensitive{Account: "111122223333", Partition: "aws",
		Keys:    []awsmap.KeyExpect{{Address: "aws_kms_key.k", Created: true, Tags: map[string]string{"app": "demo"}, PolicyKnown: true}},
		Aliases: []awsmap.AliasExpect{{Address: "aws_kms_alias.a", Name: "alias/demo", TargetAddress: "aws_kms_key.k"}},
	}
	setup := func() (*fakeKMS, *Snapshot) {
		f := &fakeKMS{keys: map[string]*fakeKey{
			"old":  {tags: map[string]string{"team": "x"}, policy: def},
			"awsk": {aws: true},
		}, aliases: map[string]string{}}
		snap, err := Before(context.Background(), Clients{KMS: f}, e)
		if err != nil {
			t.Fatal(err)
		}
		return f, snap
	}

	f, snap := setup()
	f.keys["new1"] = &fakeKey{tags: map[string]string{"app": "demo"}, policy: def}
	f.aliases["alias/demo"] = "new1"
	if r := runCheck(t, Clients{KMS: f}, e, snap); len(r.Mismatches) > 0 || r.Checked != 2 {
		t.Fatalf("matching plan: %v (checked %d)", r.Mismatches, r.Checked)
	}

	f, snap = setup()
	f.keys["new1"] = &fakeKey{tags: map[string]string{"app": "demo"}, policy: evil} // wrong policy
	f.keys["new2"] = &fakeKey{tags: map[string]string{"app": "demo"}, policy: def}  // an extra key
	f.keys["old"].tags = map[string]string{"team": "x", "app": "demo"}              // tags copied
	f.aliases["alias/demo"] = "old"                                                 // alias to an old key
	r := runCheck(t, Clients{KMS: f}, e, snap)
	f.keys["old"].policy = evil // existing key's policy rewritten
	r = runCheck(t, Clients{KMS: f}, e, snap)
	for _, want := range []string{"key policy", "2 KMS keys", "tags changed", "isn't the key", "key policy changed"} {
		found := false
		for _, m := range r.Mismatches {
			found = found || strings.Contains(m, want)
		}
		if !found {
			t.Errorf("missing %q in %v", want, r.Mismatches)
		}
	}
}

type fakeTrail struct {
	CloudTrailAPI
	bucket  string
	logging bool
	noMgmt  bool
	kmsKey  string
}

func (f fakeTrail) GetEventSelectors(context.Context, *cloudtrail.GetEventSelectorsInput, ...func(*cloudtrail.Options)) (*cloudtrail.GetEventSelectorsOutput, error) {
	return &cloudtrail.GetEventSelectorsOutput{EventSelectors: []cttypes.EventSelector{{IncludeManagementEvents: aws.Bool(!f.noMgmt), ReadWriteType: cttypes.ReadWriteTypeAll}}}, nil
}

func (f fakeTrail) GetTrail(context.Context, *cloudtrail.GetTrailInput, ...func(*cloudtrail.Options)) (*cloudtrail.GetTrailOutput, error) {
	return &cloudtrail.GetTrailOutput{Trail: &cttypes.Trail{S3BucketName: aws.String(f.bucket), KmsKeyId: aws.String(f.kmsKey), IsMultiRegionTrail: aws.Bool(true), IncludeGlobalServiceEvents: aws.Bool(true)}}, nil
}
func (f fakeTrail) GetTrailStatus(context.Context, *cloudtrail.GetTrailStatusInput, ...func(*cloudtrail.Options)) (*cloudtrail.GetTrailStatusOutput, error) {
	return &cloudtrail.GetTrailStatusOutput{IsLogging: aws.Bool(f.logging)}, nil
}

func TestTrailCheck(t *testing.T) {
	e := awsmap.Sensitive{Audit: []awsmap.AuditExpect{{Kind: "trail", Address: "aws_cloudtrail.t", Name: "main",
		Want: map[string]string{"s3_bucket_name": "logs", "enable_logging": "true", "is_multi_region_trail": "true", "management_events": "true"}}}}
	if r := runCheck(t, Clients{CloudTrail: fakeTrail{bucket: "logs", logging: true}}, e, &Snapshot{}); len(r.Mismatches) > 0 {
		t.Errorf("matching: %v", r.Mismatches)
	}
	r := runCheck(t, Clients{CloudTrail: fakeTrail{bucket: "attacker-bucket", logging: false, noMgmt: true}}, e, &Snapshot{})
	if len(r.Mismatches) != 3 {
		t.Errorf("want 2 mismatches, got %v", r.Mismatches)
	}
}

func TestExistingInlinePolicyRewriteIsCaught(t *testing.T) {
	f := &fakeIAM{users: map[string]*fakeUser{"bob": {inline: map[string]string{"keep": userDoc}}}, groups: map[string][]string{}}
	e := awsmap.Sensitive{Users: map[string]*awsmap.UserExpect{"bob": {Name: "bob", InlineNames: []string{"new"}, Attached: []string{}, Groups: []string{}}}}
	snap, err := Before(context.Background(), Clients{IAM: f}, e)
	if err != nil {
		t.Fatal(err)
	}
	f.users["bob"].inline = map[string]string{"keep": strings.Replace(userDoc, "s3:ListBucket", "*", 1), "new": userDoc}
	r := runCheck(t, Clients{IAM: f}, e, snap)
	if len(r.Mismatches) != 1 || !strings.Contains(r.Mismatches[0], `"keep" changed`) {
		t.Errorf("got %v", r.Mismatches)
	}
	// The restore puts the document from before the apply back.
	if len(r.Restore) != 1 || r.Restore[0].Document != userDoc ||
		r.Restore[0].Command != "aws iam put-user-policy --user-name 'bob' --policy-name 'keep' --policy-document file://{doc}" {
		t.Errorf("restore: %+v", r.Restore)
	}
}

func TestRenamedUserKeepsItsAccess(t *testing.T) {
	// bob had an access key and a policy before the plan renames it to robert.
	f := &fakeIAM{users: map[string]*fakeUser{"bob": {inline: map[string]string{"keep": userDoc}, accessKeys: 1}}, groups: map[string][]string{}}
	e := awsmap.Sensitive{Users: map[string]*awsmap.UserExpect{"robert": {Address: "aws_iam_user.u", Name: "robert", OldName: "bob",
		InlineNames: []string{}, Attached: []string{}, Groups: []string{}}}}
	snap, err := Before(context.Background(), Clients{IAM: f}, e)
	if err != nil {
		t.Fatal(err)
	}
	f.users["robert"] = f.users["bob"]
	delete(f.users, "bob")
	if r := runCheck(t, Clients{IAM: f}, e, snap); len(r.Mismatches) > 0 {
		t.Errorf("unexpected: %v", r.Mismatches)
	}
}

func TestUserTagsCompared(t *testing.T) {
	f := &fakeIAM{users: map[string]*fakeUser{}, groups: map[string][]string{}}
	e := awsmap.Sensitive{Users: map[string]*awsmap.UserExpect{"ci": {Address: "aws_iam_user.ci", Name: "ci", Created: true,
		Tags: map[string]string{"team": "w3"}, TagsKnown: true, InlineNames: []string{}, Attached: []string{}, Groups: []string{}}}}
	snap, _ := Before(context.Background(), Clients{IAM: f}, e)
	f.users["ci"] = &fakeUser{tags: map[string]string{"team": "platform-admins"}}
	r := runCheck(t, Clients{IAM: f}, e, snap)
	if len(r.Mismatches) != 1 || !strings.Contains(r.Mismatches[0], "tags") {
		t.Errorf("got %v", r.Mismatches)
	}
}

func TestUnknownTrailSettingsCheckedByShape(t *testing.T) {
	e := awsmap.Sensitive{Account: "111122223333", Partition: "aws", Region: "eu-west-1", Audit: []awsmap.AuditExpect{{
		Kind: "trail", Address: "aws_cloudtrail.t", Name: "main",
		Want: map[string]string{"s3_bucket_name": "logs"}, Unknown: []string{"kms_key_id"}}}}
	own := "arn:aws:kms:eu-west-1:111122223333:key/1234"
	if r := runCheck(t, Clients{CloudTrail: fakeTrail{bucket: "logs", logging: true, kmsKey: own}}, e, &Snapshot{}); len(r.Mismatches) > 0 {
		t.Errorf("own key: %v", r.Mismatches)
	}
	r := runCheck(t, Clients{CloudTrail: fakeTrail{bucket: "logs", logging: true, kmsKey: "arn:aws:kms:eu-west-1:444455556666:key/1234"}}, e, &Snapshot{})
	if len(r.Mismatches) != 1 || !strings.Contains(r.Mismatches[0], "kms_key_id") {
		t.Errorf("other account's key: %v", r.Mismatches)
	}
}
