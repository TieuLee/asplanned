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
	"sort"
	"strings"
	"time"

	"github.com/geek0ps/asplanned/internal/awsmap"
	"github.com/geek0ps/asplanned/internal/policy"
	"github.com/geek0ps/asplanned/internal/runner"
	"github.com/geek0ps/asplanned/internal/tfplan"
)

var version = "dev"

const usage = `asplanned: Terraform applies exactly as planned.

Usage:
  asplanned policy [--region R] [--account ID] plan.json
      Print the session policy the plan needs. Use - to read stdin.

  asplanned exec --role ARN --plan plan.tfplan [--region R] [--dry-run] -- terraform apply plan.tfplan
      Assume ARN with a session policy limited to the plan, then run the command
      with only those credentials.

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
		if len(os.Args) > 2 && os.Args[2] == "--all" {
			fmt.Println(strings.Join(awsmap.SupportedActionsOnly(), "\n"))
		} else {
			fmt.Fprintf(os.Stderr, "(plus %d actions-only types; use --all to list them)\n", len(awsmap.SupportedActionsOnly()))
		}
	case "version":
		fmt.Println(version)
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
	if err := fs.Parse(args); err != nil {
		return err
	}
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
	doc, err := build(p, awsmap.Target{Partition: *partition, Region: *region, Account: *account})
	if err != nil {
		return err
	}
	b, _ := json.Marshal(doc)
	fmt.Println(string(b))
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
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	role := fs.String("role", "", "ARN of the apply role")
	planFile := fs.String("plan", "", "saved plan file (from terraform plan -out)")
	region := fs.String("region", os.Getenv("AWS_REGION"), "AWS region")
	dryRun := fs.Bool("dry-run", false, "print the session policy and stop")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmdArgs := fs.Args()
	if *role == "" || *planFile == "" || *region == "" {
		return errors.New("exec needs --role, --plan and --region (or AWS_REGION)")
	}
	if len(cmdArgs) == 0 && !*dryRun {
		return errors.New("exec needs a command after --, for example: -- terraform apply plan.tfplan")
	}
	partition, account, err := parseRoleARN(*role)
	if err != nil {
		return err
	}

	tf := "terraform"
	if len(cmdArgs) > 0 {
		if b := filepath.Base(cmdArgs[0]); b == "terraform" || b == "tofu" {
			tf = cmdArgs[0]
		}
	}
	js, err := runner.ShowJSON(tf, *planFile, *region)
	if err != nil {
		return err
	}
	p, err := tfplan.Parse(bytes.NewReader(js))
	if err != nil {
		return err
	}
	doc, err := build(p, awsmap.Target{Partition: partition, Region: *region, Account: account})
	if err != nil {
		return err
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
	var creds *runner.Creds
	if len(b) <= policy.MaxInlineChars {
		creds, err = runner.AssumeScoped(ctx, *role, *region, string(b))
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
		sum := sha256.Sum256(append(b, []byte(time.Now().String())...))
		runID := hex.EncodeToString(sum[:5])
		fmt.Fprintf(os.Stderr, "asplanned: policy is %d characters; creating %d temporary managed policies under %s\n", len(b), len(parts), runner.ManagedPath)
		tp, err := runner.CreateTempPolicies(ctx, *region, runID, docs)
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
		creds, err = runner.AssumeWithManaged(ctx, *role, *region, runID, tp.ARNs)
		if err != nil {
			return err
		}
	}
	// Ctrl-C goes to Terraform too (same process group). asplanned keeps
	// running so it can delete temporary policies after Terraform stops.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	fmt.Fprintf(os.Stderr, "asplanned: running %q with credentials limited to the plan\n", strings.Join(cmdArgs, " "))
	return runner.Run(cmdArgs, *region, creds)
}

// build maps the plan and returns the policy document. Any problem is an
// error: asplanned fails closed. It prints which tier each resource got.
func build(p *tfplan.Plan, t awsmap.Target) (policy.Document, error) {
	res := awsmap.Map(p, t)
	if len(res.Problems) > 0 {
		var b strings.Builder
		b.WriteString("can't scope this plan:")
		for _, pr := range res.Problems {
			b.WriteString("\n  - " + pr.String())
		}
		return policy.Document{}, errors.New(b.String())
	}
	var exact, loose []string
	for addr, tier := range res.Tiers {
		if tier == awsmap.TierExact {
			exact = append(exact, addr)
		} else {
			loose = append(loose, addr)
		}
	}
	sort.Strings(loose)
	fmt.Fprintf(os.Stderr, "asplanned: %d resources limited to exact ARNs, %d limited to actions only\n", len(exact), len(loose))
	for _, a := range loose {
		fmt.Fprintf(os.Stderr, "  actions only (any resource of this kind): %s\n", a)
	}
	for _, n := range res.Notes {
		fmt.Fprintf(os.Stderr, "  note: %s\n", n)
	}
	return policy.Build(res.Grants, res.Reads), nil
}

// parseRoleARN returns the partition and account from arn:PARTITION:iam::ACCOUNT:role/NAME.
func parseRoleARN(a string) (string, string, error) {
	parts := strings.SplitN(a, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "iam" || !strings.HasPrefix(parts[5], "role/") {
		return "", "", fmt.Errorf("--role %q is not an IAM role ARN", a)
	}
	return parts[1], parts[4], nil
}
