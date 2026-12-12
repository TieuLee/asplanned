package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
)

// ManagedPath is the IAM path asplanned's temporary policies use. The identity
// running asplanned needs iam:CreatePolicy and iam:DeletePolicy on
// arn:aws:iam::ACCOUNT:policy/asplanned/* for large plans.
const ManagedPath = "/asplanned/"

// TempPolicies are managed policies created for one run.
type TempPolicies struct {
	client *iam.Client
	ARNs   []string
}

// CreateTempPolicies creates one managed policy per document, named after the
// run. Call Delete when the run ends.
func CreateTempPolicies(ctx context.Context, region, runID string, docs []any) (*TempPolicies, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("loading AWS credentials: %w", err)
	}
	tp := &TempPolicies{client: iam.NewFromConfig(cfg)}
	for i, d := range docs {
		b, err := json.Marshal(d)
		if err != nil {
			return tp, err
		}
		out, err := tp.client.CreatePolicy(ctx, &iam.CreatePolicyInput{
			PolicyName:     aws.String(fmt.Sprintf("asplanned-%s-%d", runID, i+1)),
			Path:           aws.String(ManagedPath),
			PolicyDocument: aws.String(string(b)),
			Description:    aws.String("Temporary asplanned session policy for one apply; safe to delete"),
			Tags:           []iamtypes.Tag{{Key: aws.String("asplanned-run"), Value: aws.String(runID)}},
		})
		if err != nil {
			return tp, fmt.Errorf("creating temporary policy %d of %d (the identity running asplanned needs iam:CreatePolicy on policy%s*): %w", i+1, len(docs), ManagedPath, err)
		}
		tp.ARNs = append(tp.ARNs, aws.ToString(out.Policy.Arn))
	}
	return tp, nil
}

// Delete removes the temporary policies. It keeps going after errors and
// returns the first one.
func (tp *TempPolicies) Delete(ctx context.Context) error {
	if tp == nil {
		return nil
	}
	var first error
	for _, a := range tp.ARNs {
		if _, err := tp.client.DeletePolicy(ctx, &iam.DeletePolicyInput{PolicyArn: aws.String(a)}); err != nil && first == nil {
			first = fmt.Errorf("deleting temporary policy %s: %w", a, err)
		}
	}
	return first
}

// AssumeWithManaged assumes roleARN limited to the given managed policies.
// New IAM policies take a few seconds to be usable, so it retries for up to a
// minute while STS says a policy doesn't exist yet.
func AssumeWithManaged(ctx context.Context, roleARN, region, runID string, policyARNs []string, d time.Duration) (*Creds, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("loading AWS credentials: %w", err)
	}
	var pas []ststypes.PolicyDescriptorType
	for _, a := range policyARNs {
		pas = append(pas, ststypes.PolicyDescriptorType{Arn: aws.String(a)})
	}
	client := sts.NewFromConfig(cfg)
	deadline := time.Now().Add(time.Minute)
	for {
		out, err := client.AssumeRole(ctx, &sts.AssumeRoleInput{
			RoleArn:         aws.String(roleARN),
			RoleSessionName: aws.String("asplanned-" + runID),
			PolicyArns:      pas,
			DurationSeconds: aws.Int32(int32(d.Seconds())),
		})
		if err == nil {
			c := out.Credentials
			return &Creds{aws.ToString(c.AccessKeyId), aws.ToString(c.SecretAccessKey), aws.ToString(c.SessionToken)}, nil
		}
		if !strings.Contains(err.Error(), "does not match an existing") || time.Now().After(deadline) {
			return nil, fmt.Errorf("assuming %s with the plan's session policies: %w", roleARN, err)
		}
		select {
		case <-ctx.Done():
			return nil, errors.Join(err, ctx.Err())
		case <-time.After(3 * time.Second):
		}
	}
}

// IAMClient returns an IAM client that uses the scoped credentials. The
// post-apply check uses it, so it runs with the same limited access.
func IAMClient(ctx context.Context, region string, c *Creds) (*iam.Client, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(c.AccessKeyID, c.SecretAccessKey, c.SessionToken)))
	if err != nil {
		return nil, err
	}
	return iam.NewFromConfig(cfg), nil
}
