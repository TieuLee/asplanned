package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"github.com/geek0ps/asplanned/internal/azmap"
	"github.com/geek0ps/asplanned/internal/azrun"
	"github.com/geek0ps/asplanned/internal/runner"
	"github.com/geek0ps/asplanned/internal/tfplan"
)

// cmdExecAzure runs an apply for an azurerm plan. asplanned signs in as the
// granter (the caller's Azure credentials), grants the apply identity custom
// roles for exactly the plan's changes, waits until they work, runs
// Terraform as the apply identity only, then removes the roles.
func cmdExecAzure(args []string) error {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	clientID := fs.String("azure-client-id", "", "client ID of the apply identity (an app registration with no role assignments of its own)")
	tenant := fs.String("azure-tenant-id", os.Getenv("ARM_TENANT_ID"), "tenant ID")
	sub := fs.String("azure-subscription", os.Getenv("ARM_SUBSCRIPTION_ID"), "subscription ID")
	planFile := fs.String("plan", "", "saved plan file (from terraform plan -out)")
	tokenFile := fs.String("web-identity-token-file", "", "sign in as the apply identity with the federated token in this file")
	githubOIDC := fs.Bool("github-oidc", false, "sign in as the apply identity with a GitHub Actions OIDC token")
	dryRun := fs.Bool("dry-run", false, "print the role assignments and stop")
	wait := fs.Duration("wait", 10*time.Minute, "how long to wait for role assignments to take effect")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmdArgs := fs.Args()
	if *clientID == "" || *tenant == "" || *sub == "" || *planFile == "" {
		return errors.New("exec for Azure needs --azure-client-id, --azure-tenant-id, --azure-subscription and --plan")
	}
	if len(cmdArgs) == 0 && !*dryRun {
		return errors.New("exec needs a command after --, for example: -- terraform apply plan.tfplan")
	}
	secret := os.Getenv("ASPLANNED_AZURE_CLIENT_SECRET")
	n := 0
	for _, set := range []bool{secret != "", *tokenFile != "", *githubOIDC} {
		if set {
			n++
		}
	}
	if n != 1 && !*dryRun {
		return errors.New("sign in the apply identity with exactly one of: ASPLANNED_AZURE_CLIENT_SECRET, --web-identity-token-file, --github-oidc")
	}

	tf := tfBinary(cmdArgs)
	js, err := runner.ShowJSON(tf, *planFile, "")
	if err != nil {
		return err
	}
	p, err := tfplan.Parse(strings.NewReader(string(js)))
	if err != nil {
		return err
	}
	res := azmap.Map(p, azmap.Target{Subscription: *sub})
	if len(res.Problems) > 0 {
		var b strings.Builder
		b.WriteString("can't scope this plan:")
		for _, pr := range res.Problems {
			b.WriteString("\n  - " + pr.String())
		}
		return errors.New(b.String())
	}
	printAzureTiers(res)
	scopes := azrun.Merge(res.Grants, res.Groups, *sub)
	keys := make([]string, 0, len(scopes))
	for k := range scopes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(os.Stderr, "  %s\n      %s\n", k, strings.Join(scopes[k], "\n      "))
	}
	if *dryRun {
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	granterCred, err := azidentity.NewDefaultAzureCredential(&azidentity.DefaultAzureCredentialOptions{TenantID: *tenant})
	if err != nil {
		return err
	}
	granter := azrun.New(granterCred)

	// The apply identity. Its credential is what Terraform gets.
	var applyCred azcore.TokenCredential
	var childEnv []string
	switch {
	case secret != "":
		applyCred, err = azidentity.NewClientSecretCredential(*tenant, *clientID, secret, nil)
		childEnv = []string{"ARM_CLIENT_SECRET=" + secret}
	default:
		var src func(context.Context) (string, error)
		if *githubOIDC {
			src = githubAzureToken
		} else {
			src = func(context.Context) (string, error) {
				b, err := os.ReadFile(*tokenFile)
				return strings.TrimSpace(string(b)), err
			}
		}
		applyCred, err = azidentity.NewClientAssertionCredential(*tenant, *clientID, src, nil)
		tok, terr := src(ctx)
		if terr != nil {
			return terr
		}
		childEnv = []string{"ARM_USE_OIDC=true", "ARM_OIDC_TOKEN=" + tok}
	}
	if err != nil {
		return err
	}
	principal, err := azrun.PrincipalID(ctx, applyCred)
	if err != nil {
		return fmt.Errorf("signing in as the apply identity: %w", err)
	}

	if n, err := granter.CleanExpired(ctx, *sub, time.Now()); err != nil {
		return fmt.Errorf("removing expired asplanned roles: %w", err)
	} else if n > 0 {
		fmt.Fprintf(os.Stderr, "asplanned: removed %d expired roles from earlier runs\n", n)
	}
	standing, err := granter.Standing(ctx, *sub, principal)
	if err != nil {
		return err
	}
	if len(standing) > 0 {
		return fmt.Errorf("the apply identity already has %d role assignments in the subscription; asplanned needs one with none (another run may be in progress):\n  %s", len(standing), strings.Join(standing, "\n  "))
	}

	runID := newRunID(fmt.Sprint(scopes))
	fmt.Fprintf(os.Stderr, "asplanned: granting %d scopes to the apply identity\n", len(scopes))
	grants, err := granter.Grant(ctx, runID, principal, scopes, time.Now().Add(*wait+12*time.Hour))
	defer func() {
		// Fresh context: clean up even after Ctrl-C.
		if rerr := granter.Revoke(context.Background(), grants); rerr != nil {
			fmt.Fprintf(os.Stderr, "asplanned: removing role assignments: %v\n", rerr)
		} else {
			fmt.Fprintf(os.Stderr, "asplanned: removed %d role assignments and %d roles\n", len(grants.Assignments), len(grants.Roles))
		}
	}()
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "asplanned: waiting for the role assignments to take effect")
	start := time.Now()
	if err := azrun.WaitEffective(ctx, azrun.New(applyCred), scopes, *wait); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "asplanned: in effect after %s; running %q as the apply identity\n", time.Since(start).Round(time.Second), strings.Join(cmdArgs, " "))
	childEnv = append(childEnv,
		"ARM_CLIENT_ID="+*clientID,
		"ARM_TENANT_ID="+*tenant,
		"ARM_SUBSCRIPTION_ID="+*sub,
		"ARM_RESOURCE_PROVIDER_REGISTRATIONS=none",
	)
	return runner.Run(cmdArgs, "", nil, childEnv...)
}

func printAzureTiers(res azmap.Result) {
	var addrs []string
	for a := range res.Tiers {
		addrs = append(addrs, a)
	}
	sort.Strings(addrs)
	for _, a := range addrs {
		fmt.Fprintf(os.Stderr, "  %-15s %s\n", res.Tiers[a], a)
	}
}

// planIsAzure reports whether the plan file's provider is azurerm, from the
// flags: Azure runs are selected with --azure-client-id.
func planIsAzure(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if strings.HasPrefix(strings.TrimLeft(a, "-"), "azure-client-id") {
			return true
		}
	}
	return false
}
