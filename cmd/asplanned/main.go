// Command asplanned limits Terraform apply to the changes in the reviewed plan.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"github.com/geek0ps/asplanned/internal/awsmap"
	"github.com/geek0ps/asplanned/internal/azmap"
	"github.com/geek0ps/asplanned/internal/policy"
	"github.com/geek0ps/asplanned/internal/runner"
	"github.com/geek0ps/asplanned/internal/tfplan"
	"github.com/geek0ps/asplanned/internal/verify"
)

var version = "dev"

const usage = `asplanned: Terraform applies exactly as planned.

Usage:
  asplanned policy [--region R] [--account ID] [--boundary ARN] [--tag KEY=VALUE] plan.json
      Print the session policy the plan needs. Use - to read stdin.

  asplanned exec --role ARN --plan plan.tfplan [--region R] [--duration 1h] [--boundary ARN] [--tag KEY=VALUE] [--github-oidc | --web-identity-token-file F] [--dry-run] -- terraform apply plan.tfplan
      Assume ARN with a session policy limited to the plan, then run the command
      with only those credentials.

  asplanned exec --azure-client-id ID --azure-tenant-id T --azure-subscription S --plan plan.tfplan [--github-oidc | --web-identity-token-file F] [--wait 10m] [--dry-run] -- terraform apply plan.tfplan
      Azure (preview): grant the apply identity the plan's permissions for the
      run with temporary roles, then run the command as that identity. Its
      secret comes from ASPLANNED_AZURE_CLIENT_SECRET unless OIDC is used.

  asplanned types [--all]
      List resource types limited to exact ARNs (--all adds the actions-only types).
  asplanned version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "policy":
		err = cmdPolicy(os.Args[2:])
	case "exec":
		err = cmdExec(os.Args[2:])
	case "types":
		fmt.Println(strings.Join(awsmap.Supported(), "\n"))
		fmt.Println(strings.Join(azmap.Supported(), "\n"))
		if len(os.Args) > 2 && os.Args[2] == "--all" {
			fmt.Println(strings.Join(awsmap.SupportedActionsOnly(), "\n"))
		} else {
			fmt.Fprintf(os.Stderr, "(plus %d actions-only types; use --all to list them)\n", len(awsmap.SupportedActionsOnly()))
		}
	case "version":
		fmt.Println(versionString())
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "asplanned:", err)
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.ExitCode())
		}
		os.Exit(1)
	}
}

func cmdPolicy(args []string) error {
	fs := flag.NewFlagSet("policy", flag.ContinueOnError)
	region := fs.String("region", os.Getenv("AWS_REGION"), "AWS region the plan applies to")
	account := fs.String("account", "", "AWS account ID the plan applies to")
	partition := fs.String("partition", "aws", "AWS partition")
	boundary := fs.String("boundary", "", "permissions boundary policy ARN that every role the plan touches must have")
	tagFlag := fs.String("tag", "", "KEY=VALUE tag that resources without exact ARNs must carry; their writes are limited to resources with it")
	auditOff := fs.String("allow-audit-off", "", "comma-separated resource addresses allowed to stop or delete audit logging (CloudTrail, GuardDuty, Config)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	allowAuditOff(*auditOff)
	if fs.NArg() != 1 {
		return errors.New("policy needs one plan JSON file (or -)")
	}
	if *region == "" || *account == "" {
		return errors.New("policy needs --region and --account")
	}
	var r io.Reader = os.Stdin
	if fs.Arg(0) != "-" {
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	p, err := tfplan.Parse(r)
	if err != nil {
		return err
	}
	tag, err := parseTag(*tagFlag)
	if err != nil {
		return err
	}
	target := awsmap.Target{Partition: *partition, Region: *region, Account: *account, Boundary: *boundary, Tag: tag}
	doc, _, err := build(p, target)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(doc)
	fmt.Println(string(b))
	if !awsmap.ExpectSensitive(p, target).Empty() {
		fmt.Fprintln(os.Stderr, "asplanned: warning: this plan has IAM users or groups, OIDC providers, KMS keys or audit logging. IAM can't limit everything these writes contain (policy documents, group members, audit settings), so this policy relies on the check `asplanned exec` runs after the apply. Using it without that check is not safe.")
	}
	if len(b) > policy.MaxInlineChars {
		parts, err := policy.Split(doc)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "asplanned: %d characters, over the %d-character inline limit; exec will use %d temporary managed policies\n", len(b), policy.MaxInlineChars, len(parts))
	}
	return nil
}

func cmdExec(args []string) error {
	if planIsAzure(args) {
		return cmdExecAzure(args)
	}
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	role := fs.String("role", "", "ARN of the apply role")
	planFile := fs.String("plan", "", "saved plan file (from terraform plan -out)")
	region := fs.String("region", os.Getenv("AWS_REGION"), "AWS region")
	dryRun := fs.Bool("dry-run", false, "print the session policy and stop")
	boundary := fs.String("boundary", "", "permissions boundary policy ARN that every role the plan touches must have")
	tagFlag := fs.String("tag", "", "KEY=VALUE tag that resources without exact ARNs must carry; their writes are limited to resources with it")
	tokenFile := fs.String("web-identity-token-file", "", "assume --role directly with the OIDC token in this file, instead of current AWS credentials")
	githubOIDC := fs.Bool("github-oidc", false, "assume --role directly with a GitHub Actions OIDC token (needs permissions: id-token: write)")
	duration := fs.Duration("duration", time.Hour, "how long the scoped credentials last (15m to the role's maximum; 1h at most when assuming from another role)")
	auditOff := fs.String("allow-audit-off", "", "comma-separated resource addresses allowed to stop or delete audit logging (CloudTrail, GuardDuty, Config)")
	fs.BoolVar(&allowUnchecked, "allow-unchecked", false, "after the apply, only warn about IAM documents and audit settings that weren't known at plan time, instead of failing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	allowAuditOff(*auditOff)
	durationSet := false
	fs.Visit(func(f *flag.Flag) { durationSet = durationSet || f.Name == "duration" })
	cmdArgs := fs.Args()
	if *duration < 15*time.Minute || *duration > 12*time.Hour {
		return errors.New("--duration must be between 15m and 12h")
	}
	if *role == "" || *planFile == "" || *region == "" {
		return errors.New("exec needs --role, --plan and --region (or AWS_REGION)")
	}
	if *tokenFile != "" && *githubOIDC {
		return errors.New("use --web-identity-token-file or --github-oidc, not both")
	}
	if len(cmdArgs) == 0 && !*dryRun {
		return errors.New("exec needs a command after --, for example: -- terraform apply plan.tfplan")
	}
	partition, account, err := parseRoleARN(*role)
	if err != nil {
		return err
	}

	tf := tfBinary(cmdArgs)
	js, err := runner.ShowJSON(tf, *planFile, *region)
	if err != nil {
		return err
	}
	p, err := tfplan.Parse(bytes.NewReader(js))
	if err != nil {
		return err
	}
	tag, err := parseTag(*tagFlag)
	if err != nil {
		return err
	}
	target := awsmap.Target{Partition: partition, Region: *region, Account: account, Boundary: *boundary, Tag: tag}
	doc, res, err := build(p, target)
	if err != nil {
		return err
	}
	if !durationSet && !awsmap.ExpectSensitive(p, target).Empty() {
		// Less time for anything done with the credentials and undone
		// before the post-apply check.
		*duration = 15 * time.Minute
	}
	b, _ := json.Marshal(doc)
	if *dryRun {
		fmt.Println(string(b))
		return nil
	}
	if runner.MetadataReachable() {
		fmt.Fprintln(os.Stderr, "asplanned: warning: the EC2 instance metadata service is reachable. A malicious provider could use it to get the instance role's credentials. Block it for this job.")
	}
	ctx := context.Background()
	runID := newRunID(string(b))
	var as runner.Assumer = runner.FromRole{Role: *role, Region: *region, RunID: runID}
	switch {
	case *githubOIDC:
		as = runner.FromWebIdentity{Role: *role, Region: *region, RunID: runID, Token: runner.GitHubToken()}
	case *tokenFile != "":
		as = runner.FromWebIdentity{Role: *role, Region: *region, RunID: runID, Token: runner.FileToken(*tokenFile)}
	}
	var creds *runner.Creds
	if len(b) <= policy.MaxInlineChars {
		creds, err = as.Scoped(ctx, string(b), nil, *duration)
		if err != nil {
			return err
		}
	} else {
		parts, err := policy.Split(doc)
		if err != nil {
			return err
		}
		docs := make([]any, len(parts))
		for i := range parts {
			docs[i] = parts[i]
		}
		fmt.Fprintf(os.Stderr, "asplanned: policy is %d characters; creating %d temporary managed policies under %s\n", len(b), len(parts), runner.ManagedPath)
		tp, err := runner.CreateTempPolicies(ctx, as.Base, runID, docs)
		defer func() {
			if derr := tp.Delete(context.Background()); derr != nil {
				fmt.Fprintln(os.Stderr, "asplanned: warning:", derr)
			} else if tp != nil && len(tp.ARNs) > 0 {
				fmt.Fprintf(os.Stderr, "asplanned: deleted %d temporary policies\n", len(tp.ARNs))
			}
		}()
		if err != nil {
			return err
		}
		creds, err = as.Scoped(ctx, "", tp.ARNs, *duration)
		if err != nil {
			return err
		}
		if err := runner.WaitUsable(ctx, *region, creds); err != nil {
			return err
		}
	}
	// Ctrl-C goes to Terraform too (same process group). asplanned keeps
	// running so it can delete temporary policies after Terraform stops.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	fmt.Fprintf(os.Stderr, "asplanned: running %q with credentials limited to the plan\n", strings.Join(cmdArgs, " "))
	sc, err := startSensitive(ctx, *region, as, p, target)
	if err != nil {
		return err
	}
	runErr := runner.Run(cmdArgs, *region, creds)
	return errors.Join(runErr, checkIAM(ctx, *region, creds, res.IAM), sc.finish(ctx))
}

// checkIAM compares IAM roles and policies with the plan after the apply.
// It runs even if the apply failed part way.
func checkIAM(ctx context.Context, region string, creds *runner.Creds, e awsmap.IAMExpect) error {
	if len(e.Roles)+len(e.Inline)+len(e.Policies)+len(e.AttachedARNs) == 0 {
		return nil
	}
	c, err := runner.IAMClient(ctx, region, creds)
	if err != nil {
		return err
	}
	r, err := verify.IAM(ctx, c, e)
	if err != nil {
		return fmt.Errorf("post-apply IAM check couldn't finish: %w", err)
	}
	for _, u := range r.Unchecked {
		fmt.Fprintf(os.Stderr, "asplanned: warning: couldn't check %s (not known at plan time)\n", u)
	}
	if len(r.Mismatches) > 0 {
		return fmt.Errorf("post-apply IAM check: AWS doesn't match the plan. The provider may have added access. Check CloudTrail and fix these now:\n  - %s", strings.Join(r.Mismatches, "\n  - "))
	}
	fmt.Fprintf(os.Stderr, "asplanned: post-apply IAM check passed (%d roles and policies match the plan)\n", r.Checked)
	return nil
}

// build maps the plan and returns the policy document. Any problem is an
// error: asplanned fails closed. It prints which tier each resource got.
func build(p *tfplan.Plan, t awsmap.Target) (policy.Document, awsmap.Result, error) {
	res := awsmap.Map(p, t)
	if len(res.Problems) > 0 {
		var b strings.Builder
		b.WriteString("can't scope this plan:")
		for _, pr := range res.Problems {
			b.WriteString("\n  - " + pr.String())
		}
		return policy.Document{}, res, errors.New(b.String())
	}
	var exact, tagged, loose []string
	for addr, tier := range res.Tiers {
		switch tier {
		case awsmap.TierExact:
			exact = append(exact, addr)
		case awsmap.TierTagged:
			tagged = append(tagged, addr)
		default:
			loose = append(loose, addr)
		}
	}
	sort.Strings(tagged)
	sort.Strings(loose)
	fmt.Fprintf(os.Stderr, "asplanned: %d resources limited to exact ARNs, %d by tag, %d to actions only\n", len(exact), len(tagged), len(loose))
	for _, a := range tagged {
		fmt.Fprintf(os.Stderr, "  by tag (only resources with the tag, where AWS supports it): %s\n", a)
	}
	for _, a := range loose {
		fmt.Fprintf(os.Stderr, "  actions only (any resource of this kind): %s\n", a)
	}
	for _, n := range res.Notes {
		fmt.Fprintf(os.Stderr, "  note: %s\n", n)
	}
	return policy.Build(res.Grants, res.Reads), res, nil
}

// parseRoleARN returns the partition and account from arn:PARTITION:iam::ACCOUNT:role/NAME.
func parseRoleARN(a string) (string, string, error) {
	parts := strings.SplitN(a, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "iam" || !strings.HasPrefix(parts[5], "role/") {
		return "", "", fmt.Errorf("--role %q is not an IAM role ARN", a)
	}
	return parts[1], parts[4], nil
}

// versionString is the version set at build time, or the module version when
// installed with go install.
func versionString() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}

// parseTag reads --tag KEY=VALUE.
func parseTag(s string) (awsmap.Tag, error) {
	if s == "" {
		return awsmap.Tag{}, nil
	}
	k, v, ok := strings.Cut(s, "=")
	if !ok || k == "" || v == "" {
		return awsmap.Tag{}, fmt.Errorf("--tag must be KEY=VALUE, got %q", s)
	}
	return awsmap.Tag{Key: k, Value: v}, nil
}

// tfBinary is the Terraform or OpenTofu binary the command runs, used to read
// the plan too. It also recognises versioned names, such as terraform1.9.0 in
// Atlantis.
func tfBinary(cmdArgs []string) string {
	if len(cmdArgs) > 0 {
		if b := strings.TrimSuffix(filepath.Base(cmdArgs[0]), ".exe"); strings.HasPrefix(b, "terraform") || strings.HasPrefix(b, "tofu") {
			return cmdArgs[0]
		}
	}
	return "terraform"
}

// newRunID names one run's temporary policies or roles.
func newRunID(seed string) string {
	sum := sha256.Sum256([]byte(seed + time.Now().String()))
	return hex.EncodeToString(sum[:5])
}

// githubAzureToken is a GitHub Actions OIDC token for Microsoft Entra
// workload identity federation.
func githubAzureToken(ctx context.Context) (string, error) {
	return runner.GitHubTokenFor("api://AzureADTokenExchange")(ctx)
}
