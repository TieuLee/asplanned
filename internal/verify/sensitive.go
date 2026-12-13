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

// Snapshot is what AWS held before the apply.
type Snapshot struct {
	users  map[string]*entity // nil entry: didn't exist
	groups map[string]*entity
	oidc   map[string]bool
	keys   map[string]bool              // every key ID
	tags   map[string]map[string]string // tags of readable customer keys
	policy map[string]string            // key policies of the same keys
}

// entity is the access an IAM user or group had.
type entity struct {
	inline, attached, groups, members []string
	docs                              map[string]string // inline policy documents
}

// Before takes the snapshot the check compares with.
func Before(ctx context.Context, c Clients, e awsmap.Sensitive) (*Snapshot, error) {
	s := &Snapshot{users: map[string]*entity{}, groups: map[string]*entity{}}
	var err error
	for _, name := range sortedNames(e.Users) {
		if s.users[name], err = userAccess(ctx, c.IAM, name); err != nil {
			return nil, err
		}
	}
	for _, name := range sortedNames(e.Groups) {
		if s.groups[name], err = groupAccess(ctx, c.IAM, name); err != nil {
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
	return s, nil
}

// Sensitive compares AWS after the apply with the plan and the snapshot.
func Sensitive(ctx context.Context, c Clients, e awsmap.Sensitive, before *Snapshot) (Report, error) {
	var r Report
	if before == nil {
		return r, errors.New("no snapshot from before the apply")
	}
	// Every step runs even if one fails, so an error in one (which a
	// provider could cause) doesn't hide a mismatch in another.
	steps := []func(context.Context, Clients, awsmap.Sensitive, *Snapshot, *Report) error{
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
