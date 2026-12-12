package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// ShowJSON runs `<tf> show -json <planFile>` with no credentials at all.
// show loads provider schemas, which starts provider code, so it must not see
// the caller's credentials either.
func ShowJSON(tf, planFile, region string) ([]byte, error) {
	cmd := exec.Command(tf, "show", "-json", planFile)
	cmd.Env = CleanEnv(os.Environ(), region, nil)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s show -json %s: %v: %s", tf, planFile, err, errb.String())
	}
	return out.Bytes(), nil
}

// AssumeScoped assumes roleARN with the session policy, using the caller's
// default credentials, for 15 minutes.
func AssumeScoped(ctx context.Context, roleARN, region, policyJSON string) (*Creds, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("loading AWS credentials: %w", err)
	}
	sum := sha256.Sum256([]byte(policyJSON))
	out, err := sts.NewFromConfig(cfg).AssumeRole(ctx, &sts.AssumeRoleInput{
		RoleArn:         aws.String(roleARN),
		RoleSessionName: aws.String("asplanned-" + hex.EncodeToString(sum[:6])),
		Policy:          aws.String(policyJSON),
		DurationSeconds: aws.Int32(int32((15 * time.Minute).Seconds())),
	})
	if err != nil {
		return nil, fmt.Errorf("assuming %s with the plan's session policy: %w", roleARN, err)
	}
	c := out.Credentials
	return &Creds{aws.ToString(c.AccessKeyId), aws.ToString(c.SecretAccessKey), aws.ToString(c.SessionToken)}, nil
}

// Run starts the command with a clean environment holding only creds.
func Run(args []string, region string, c *Creds) error {
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = CleanEnv(os.Environ(), region, c)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
