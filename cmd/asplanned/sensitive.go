package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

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

// allowUnchecked is --allow-unchecked: settings or documents the plan didn't
// know are warnings instead of a failed check.
var allowUnchecked bool

// sensitiveCheck is the post-apply check of sensitive resources (IAM users and
// groups, OIDC providers, KMS keys, audit logging). It reads AWS with a
// read-only session of its own, assumed from the same role before the apply
// and again after it, so a provider holding the apply's credentials can't
// interfere with it and an expired apply session doesn't stop it.
type sensitiveCheck struct {
	e      awsmap.Sensitive
	as     runner.Assumer
	region string
	snap   *verify.Snapshot
}

// startSensitive takes the snapshot. It returns nil if the plan has nothing
// to check.
func startSensitive(ctx context.Context, region string, as runner.Assumer, p *tfplan.Plan, t awsmap.Target) (*sensitiveCheck, error) {
	e := awsmap.ExpectSensitive(p, t)
	if e.Empty() {
		return nil, nil
	}
	s := &sensitiveCheck{e: e, as: as, region: region}
	c, err := s.clients(ctx)
	if err != nil {
		return nil, err
	}
	if s.snap, err = verify.Before(ctx, c, e); err != nil {
		return nil, fmt.Errorf("reading IAM, KMS and audit settings before the apply: %w", err)
	}
	return s, nil
}

// clients assumes a fresh read-only session for the check.
func (s *sensitiveCheck) clients(ctx context.Context) (verify.Clients, error) {
	doc, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{
		"Effect": "Allow", "Action": verify.SensitiveReads, "Resource": "*",
	}}})
	if err != nil {
		return verify.Clients{}, err
	}
	creds, err := s.as.Scoped(ctx, string(doc), nil, 15*time.Minute)
	if err != nil {
		return verify.Clients{}, fmt.Errorf("assuming a read-only session for the post-apply check: %w", err)
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(s.region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken)))
	if err != nil {
		return verify.Clients{}, err
	}
	return clientsFor(cfg, s.e), nil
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
	c, err := s.clients(ctx)
	if err != nil {
		return fmt.Errorf("post-apply check of IAM users, KMS keys and audit logging couldn't run, so treat the apply as unchecked: %w", err)
	}
	r, err := verify.Sensitive(ctx, c, s.e, s.snap)
	var errs []error
	if len(r.Unchecked) > 0 {
		if allowUnchecked {
			for _, u := range r.Unchecked {
				fmt.Fprintf(os.Stderr, "asplanned: warning: couldn't check %s (not known at plan time)\n", u)
			}
		} else {
			errs = append(errs, fmt.Errorf("post-apply check: these weren't known at plan time, so they couldn't be compared; check them now (or pass --allow-unchecked to accept this):\n  - %s", strings.Join(r.Unchecked, "\n  - ")))
		}
	}
	if len(r.Mismatches) > 0 {
		errs = append(errs, fmt.Errorf("post-apply check: AWS doesn't match the plan. The provider may have added access or changed logging. Check CloudTrail and fix these now:\n  - %s", strings.Join(r.Mismatches, "\n  - ")))
	}
	if len(r.Restore) > 0 {
		if dir, werr := writeRestore(r.Restore); werr != nil {
			errs = append(errs, fmt.Errorf("writing the restore commands: %w", werr))
		} else {
			fmt.Fprintf(os.Stderr, "asplanned: commands to undo the unplanned changes, with the documents from before the apply, are in %s/restore.sh; read them before running them\n", dir)
		}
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

// writeRestore writes restore.sh and the documents it puts back to a new
// directory, readable only by the user.
func writeRestore(steps []verify.Restore) (string, error) {
	dir, err := os.MkdirTemp(".", "asplanned-restore-")
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("#!/bin/sh\n# Undo the changes asplanned's post-apply check found. Read each command before running it.\nset -e\ncd \"$(dirname \"$0\")\"\n")
	for i, st := range steps {
		cmd := st.Command
		if st.Document != "" {
			name := fmt.Sprintf("%02d-before.json", i+1)
			if err := os.WriteFile(filepath.Join(dir, name), []byte(st.Document), 0o600); err != nil {
				return "", err
			}
			cmd = strings.ReplaceAll(cmd, "{doc}", name)
		}
		fmt.Fprintf(&b, "\n# %s\n%s\n", strings.ReplaceAll(st.What, "\n", " "), cmd)
	}
	return dir, os.WriteFile(filepath.Join(dir, "restore.sh"), []byte(b.String()), 0o700)
}
