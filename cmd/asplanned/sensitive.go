package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/configservice"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/geek0ps/asplanned/internal/awsmap"
	"github.com/geek0ps/asplanned/internal/runner"
	"github.com/geek0ps/asplanned/internal/tfplan"
	"github.com/geek0ps/asplanned/internal/verify"
)

// allowAuditOff reads --allow-audit-off ADDRESS[,ADDRESS...]: the resources
// whose plan may stop or delete audit logging.
func allowAuditOff(s string) {
	if s != "" {
		awsmap.AllowAuditOff(strings.Split(s, ",")...)
	}
}

// sensitiveCheck is the post-apply check of sensitive resources (IAM users and
// groups, OIDC providers, KMS keys, audit logging). It takes a snapshot with
// the scoped credentials before the apply.
type sensitiveCheck struct {
	e    awsmap.Sensitive
	c    verify.Clients
	snap *verify.Snapshot
}

// startSensitive takes the snapshot. It returns nil if the plan has nothing
// to check.
func startSensitive(ctx context.Context, region string, creds *runner.Creds, p *tfplan.Plan, t awsmap.Target) (*sensitiveCheck, error) {
	e := awsmap.ExpectSensitive(p, t)
	if e.Empty() {
		return nil, nil
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken)))
	if err != nil {
		return nil, err
	}
	s := &sensitiveCheck{e: e, c: clientsFor(cfg, e)}
	if s.snap, err = verify.Before(ctx, s.c, e); err != nil {
		return nil, fmt.Errorf("reading IAM, KMS and audit settings before the apply: %w", err)
	}
	return s, nil
}

func clientsFor(cfg aws.Config, e awsmap.Sensitive) verify.Clients {
	var c verify.Clients
	needIAM, needKMS, needTrail, needGD, needConfig, needEKS := verify.Needs(e)
	if needIAM {
		c.IAM = iam.NewFromConfig(cfg)
	}
	if needKMS {
		c.KMS = kms.NewFromConfig(cfg)
	}
	if needTrail {
		c.CloudTrail = cloudtrail.NewFromConfig(cfg)
	}
	if needGD {
		c.GuardDuty = guardduty.NewFromConfig(cfg)
	}
	if needConfig {
		c.Config = configservice.NewFromConfig(cfg)
	}
	if needEKS {
		c.EKS = eks.NewFromConfig(cfg)
	}
	return c
}

// finish compares AWS after the apply with the plan.
func (s *sensitiveCheck) finish(ctx context.Context) error {
	if s == nil {
		return nil
	}
	r, err := verify.Sensitive(ctx, s.c, s.e, s.snap)
	for _, u := range r.Unchecked {
		fmt.Fprintf(os.Stderr, "asplanned: warning: couldn't check %s\n", u)
	}
	var errs []error
	if len(r.Mismatches) > 0 {
		errs = append(errs, fmt.Errorf("post-apply check: AWS doesn't match the plan. The provider may have added access or changed logging. Check CloudTrail and fix these now:\n  - %s", strings.Join(r.Mismatches, "\n  - ")))
	}
	if err != nil {
		// Mismatches found before the error are still reported above.
		errs = append(errs, fmt.Errorf("post-apply check of IAM users, KMS keys and audit logging couldn't finish, so treat the apply as unchecked: %w", err))
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	fmt.Fprintf(os.Stderr, "asplanned: post-apply check passed (%d users, groups, keys and audit settings match the plan)\n", r.Checked)
	return nil
}
