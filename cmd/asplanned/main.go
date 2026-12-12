// Command asplanned limits Terraform apply to the changes in the reviewed plan.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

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

  asplanned types      List supported resource types.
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
	pol, err := build(p, awsmap.Target{Partition: *partition, Region: *region, Account: *account})
	if pol != "" {
		fmt.Println(pol)
	}
	return err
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
	pol, err := build(p, awsmap.Target{Partition: partition, Region: *region, Account: account})
	if *dryRun || err != nil {
		if pol != "" {
			fmt.Println(pol)
		}
		return err
	}
	if runner.MetadataReachable() {
		fmt.Fprintln(os.Stderr, "asplanned: warning: the EC2 instance metadata service is reachable. A malicious provider could use it to get the instance role's credentials. Block it for this job.")
	}
	creds, err := runner.AssumeScoped(context.Background(), *role, *region, pol)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "asplanned: running %q with credentials limited to the plan\n", strings.Join(cmdArgs, " "))
	return runner.Run(cmdArgs, *region, creds)
}

// build maps the plan and returns the compact policy. Any problem is an error:
// asplanned fails closed.
func build(p *tfplan.Plan, t awsmap.Target) (string, error) {
	grants, problems := awsmap.Map(p, t)
	if len(problems) > 0 {
		var b strings.Builder
		b.WriteString("can't scope this plan:")
		for _, pr := range problems {
			b.WriteString("\n  - " + pr.String())
		}
		return "", errors.New(b.String())
	}
	return policy.Compact(policy.Build(grants))
}

// parseRoleARN returns the partition and account from arn:PARTITION:iam::ACCOUNT:role/NAME.
func parseRoleARN(a string) (string, string, error) {
	parts := strings.SplitN(a, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "iam" || !strings.HasPrefix(parts[5], "role/") {
		return "", "", fmt.Errorf("--role %q is not an IAM role ARN", a)
	}
	return parts[1], parts[4], nil
}
