package verify

// The post-apply check for sensitive resources: IAM users and groups, OIDC
// providers, KMS keys and aliases, and audit logging. IAM limits which of
// these the apply may write, but not everything they contain (an inline
// policy, a group's members, a new key's policy, a trail's settings), so
// asplanned takes a snapshot before the apply and compares AWS with the plan
// afterwards. Run Before with the scoped credentials before the apply, and
// Sensitive after it, even if the apply failed part way.

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/configservice"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/smithy-go"

	"github.com/geek0ps/asplanned/internal/awsmap"
)

// SensitiveIAM is the part of the IAM client the check uses.
type SensitiveIAM interface {
	GetUser(context.Context, *iam.GetUserInput, ...func(*iam.Options)) (*iam.GetUserOutput, error)
	ListAccessKeys(context.Context, *iam.ListAccessKeysInput, ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error)
	GetLoginProfile(context.Context, *iam.GetLoginProfileInput, ...func(*iam.Options)) (*iam.GetLoginProfileOutput, error)
	ListSSHPublicKeys(context.Context, *iam.ListSSHPublicKeysInput, ...func(*iam.Options)) (*iam.ListSSHPublicKeysOutput, error)
	ListSigningCertificates(context.Context, *iam.ListSigningCertificatesInput, ...func(*iam.Options)) (*iam.ListSigningCertificatesOutput, error)
	ListServiceSpecificCredentials(context.Context, *iam.ListServiceSpecificCredentialsInput, ...func(*iam.Options)) (*iam.ListServiceSpecificCredentialsOutput, error)
	ListMFADevices(context.Context, *iam.ListMFADevicesInput, ...func(*iam.Options)) (*iam.ListMFADevicesOutput, error)
	ListUserPolicies(context.Context, *iam.ListUserPoliciesInput, ...func(*iam.Options)) (*iam.ListUserPoliciesOutput, error)
	ListAttachedUserPolicies(context.Context, *iam.ListAttachedUserPoliciesInput, ...func(*iam.Options)) (*iam.ListAttachedUserPoliciesOutput, error)
	ListGroupsForUser(context.Context, *iam.ListGroupsForUserInput, ...func(*iam.Options)) (*iam.ListGroupsForUserOutput, error)
	GetUserPolicy(context.Context, *iam.GetUserPolicyInput, ...func(*iam.Options)) (*iam.GetUserPolicyOutput, error)
	GetGroup(context.Context, *iam.GetGroupInput, ...func(*iam.Options)) (*iam.GetGroupOutput, error)
	ListGroupPolicies(context.Context, *iam.ListGroupPoliciesInput, ...func(*iam.Options)) (*iam.ListGroupPoliciesOutput, error)
	ListAttachedGroupPolicies(context.Context, *iam.ListAttachedGroupPoliciesInput, ...func(*iam.Options)) (*iam.ListAttachedGroupPoliciesOutput, error)
	GetGroupPolicy(context.Context, *iam.GetGroupPolicyInput, ...func(*iam.Options)) (*iam.GetGroupPolicyOutput, error)
	ListOpenIDConnectProviders(context.Context, *iam.ListOpenIDConnectProvidersInput, ...func(*iam.Options)) (*iam.ListOpenIDConnectProvidersOutput, error)
	GetOpenIDConnectProvider(context.Context, *iam.GetOpenIDConnectProviderInput, ...func(*iam.Options)) (*iam.GetOpenIDConnectProviderOutput, error)
}

// KMSAPI is the part of the KMS client the check uses.
type KMSAPI interface {
	ListKeys(context.Context, *kms.ListKeysInput, ...func(*kms.Options)) (*kms.ListKeysOutput, error)
	DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
	ListResourceTags(context.Context, *kms.ListResourceTagsInput, ...func(*kms.Options)) (*kms.ListResourceTagsOutput, error)
	GetKeyPolicy(context.Context, *kms.GetKeyPolicyInput, ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error)
}

// CloudTrailAPI, GuardDutyAPI, ConfigAPI and EKSAPI are the reads of those
// services the check uses.
type CloudTrailAPI interface {
	GetTrail(context.Context, *cloudtrail.GetTrailInput, ...func(*cloudtrail.Options)) (*cloudtrail.GetTrailOutput, error)
	GetTrailStatus(context.Context, *cloudtrail.GetTrailStatusInput, ...func(*cloudtrail.Options)) (*cloudtrail.GetTrailStatusOutput, error)
	GetEventSelectors(context.Context, *cloudtrail.GetEventSelectorsInput, ...func(*cloudtrail.Options)) (*cloudtrail.GetEventSelectorsOutput, error)
}

type GuardDutyAPI interface {
	ListDetectors(context.Context, *guardduty.ListDetectorsInput, ...func(*guardduty.Options)) (*guardduty.ListDetectorsOutput, error)
	GetDetector(context.Context, *guardduty.GetDetectorInput, ...func(*guardduty.Options)) (*guardduty.GetDetectorOutput, error)
}

type ConfigAPI interface {
	DescribeConfigurationRecorders(context.Context, *configservice.DescribeConfigurationRecordersInput, ...func(*configservice.Options)) (*configservice.DescribeConfigurationRecordersOutput, error)
	DescribeConfigurationRecorderStatus(context.Context, *configservice.DescribeConfigurationRecorderStatusInput, ...func(*configservice.Options)) (*configservice.DescribeConfigurationRecorderStatusOutput, error)
	DescribeDeliveryChannels(context.Context, *configservice.DescribeDeliveryChannelsInput, ...func(*configservice.Options)) (*configservice.DescribeDeliveryChannelsOutput, error)
}

type EKSAPI interface {
	DescribeCluster(context.Context, *eks.DescribeClusterInput, ...func(*eks.Options)) (*eks.DescribeClusterOutput, error)
}

// Clients are the clients the check needs. Only the ones for services in the
// plan are used (see Needs).
type Clients struct {
	IAM        SensitiveIAM
	KMS        KMSAPI
	CloudTrail CloudTrailAPI
	GuardDuty  GuardDutyAPI
	Config     ConfigAPI
	EKS        EKSAPI
}

// Needs says which clients a check of e uses.
func Needs(e awsmap.Sensitive) (iam, kms, cloudtrail, guardduty, config, eks bool) {
	iam = len(e.Users)+len(e.Groups)+len(e.UserPolicies)+len(e.GroupPolicies)+len(e.OIDC) > 0
	kms = len(e.Keys)+len(e.Aliases) > 0
	for _, a := range e.Audit {
		switch a.Kind {
		case "trail":
			cloudtrail = true
		case "detector":
			guardduty = true
		default:
			config = true
		}
	}
	for _, o := range e.OIDC {
		eks = eks || o.EKSCluster != ""
	}
	return
}

// SensitiveReads are the reads Before and Sensitive make. Run them with a
// session of their own (see cmd/asplanned), not the one the apply holds.
var SensitiveReads = []string{
	"iam:GetUser", "iam:ListAccessKeys", "iam:GetLoginProfile", "iam:ListSSHPublicKeys", "iam:ListSigningCertificates",
	"iam:ListServiceSpecificCredentials", "iam:ListMFADevices", "iam:ListUserPolicies", "iam:ListAttachedUserPolicies",
	"iam:ListGroupsForUser", "iam:GetUserPolicy", "iam:GetGroup", "iam:ListGroupPolicies", "iam:ListAttachedGroupPolicies",
	"iam:GetGroupPolicy", "iam:ListOpenIDConnectProviders", "iam:GetOpenIDConnectProvider",
	"kms:ListKeys", "kms:DescribeKey", "kms:ListResourceTags", "kms:GetKeyPolicy",
	"cloudtrail:GetTrail", "cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors",
	"guardduty:ListDetectors", "guardduty:GetDetector",
	"config:DescribeConfigurationRecorders", "config:DescribeConfigurationRecorderStatus", "config:DescribeDeliveryChannels",
	"eks:DescribeCluster",
}

// Result is the outcome of the check, with what to run to undo each
// unplanned change that can be undone.
type Result struct {
	Report
	Restore []Restore
}

// Restore undoes one unplanned change. Document, if set, is the document to
// put back; Command reads it from the file named {doc}.
type Restore struct {
	What, Command, Document string
}

func (r *Result) restore(what, document, command string, args ...string) {
	for i, a := range args {
		args[i] = shellQuote(a)
	}
	r.Restore = append(r.Restore, Restore{What: what, Document: document, Command: fmt.Sprintf(command, toAny(args)...)})
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func toAny(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

// Snapshot is what AWS held before the apply.
type Snapshot struct {
	users  map[string]*entity // nil entry: didn't exist
	groups map[string]*entity
	oidc   map[string]bool
	keys   map[string]bool              // every key ID
	tags   map[string]map[string]string // tags of readable customer keys
	policy map[string]string            // key policies of the same keys, and of updated keys by ARN
	audit  map[string]map[string]string // audit settings by address, for detectors that exist
}

// entity is the access an IAM user or group had.
type entity struct {
	inline, attached, groups, members []string
	docs                              map[string]string // inline policy documents
}

// Before takes the snapshot the check compares with.
func Before(ctx context.Context, c Clients, e awsmap.Sensitive) (*Snapshot, error) {
	s := &Snapshot{users: map[string]*entity{}, groups: map[string]*entity{}, policy: map[string]string{}, audit: map[string]map[string]string{}}
	var err error
	// A renamed user or group is read under its old name and compared
	// under the new one.
	for _, name := range sortedNames(e.Users) {
		if s.users[name], err = userAccess(ctx, c.IAM, or(e.Users[name].OldName, name)); err != nil {
			return nil, err
		}
	}
	for _, name := range sortedNames(e.Groups) {
		if s.groups[name], err = groupAccess(ctx, c.IAM, or(e.Groups[name].OldName, name)); err != nil {
			return nil, err
		}
	}
	if len(e.OIDC) > 0 {
		if s.oidc, err = oidcARNs(ctx, c.IAM); err != nil {
			return nil, err
		}
	}
	if createsKeys(e) {
		if s.keys, err = keyIDs(ctx, c.KMS); err != nil {
			return nil, err
		}
		if s.tags, s.policy, err = customerKeys(ctx, c.KMS, s.keys); err != nil {
			return nil, err
		}
	}
	for _, k := range e.Keys {
		if k.ARN == "" {
			continue
		}
		out, err := c.KMS.GetKeyPolicy(ctx, &kms.GetKeyPolicyInput{KeyId: aws.String(k.ARN), PolicyName: aws.String("default")})
		if err != nil {
			return nil, fmt.Errorf("reading the policy of %s: %w", k.ARN, err)
		}
		s.policy[k.ARN] = aws.ToString(out.Policy)
	}
	for _, a := range e.Audit {
		if a.Kind == "detector" && a.Name != "" {
			if s.audit[a.Address], err = detectorSettings(ctx, c.GuardDuty, a.Name); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Sensitive compares AWS after the apply with the plan and the snapshot.
func Sensitive(ctx context.Context, c Clients, e awsmap.Sensitive, before *Snapshot) (Result, error) {
	var r Result
	if before == nil {
		return r, errors.New("no snapshot from before the apply")
	}
	// Every step runs even if one fails, so an error in one (which a
	// provider could cause) doesn't hide a mismatch in another.
	steps := []func(context.Context, Clients, awsmap.Sensitive, *Snapshot, *Result) error{
		checkUsers, checkGroups, checkNamedPolicies, checkOIDC, checkKeys, checkAudit,
	}
	var errs []error
	for _, step := range steps {
		if err := step(ctx, c, e, before, &r); err != nil {
			errs = append(errs, err)
		}
	}
	return r, errors.Join(errs...)
}

func sortedNames[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// accessDenied reports whether AWS refused a call.
func accessDenied(err error) bool {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		switch ae.ErrorCode() {
		case "AccessDenied", "AccessDeniedException":
			return true
		}
	}
	return false
}

// apiCode is the error code of an AWS error, or "".
func apiCode(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}

func (r *Report) mismatch(format string, args ...any) {
	r.Mismatches = append(r.Mismatches, fmt.Sprintf(format, args...))
}

func union(a, b []string) []string {
	return append(append([]string(nil), a...), b...)
}
