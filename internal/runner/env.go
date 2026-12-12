// Package runner starts Terraform with an environment that holds no
// credentials except the ones asplanned chose.
package runner

import (
	"net"
	"strings"
	"time"
)

// Creds are short-lived AWS credentials.
type Creds struct {
	AccessKeyID, SecretAccessKey, SessionToken string
}

// dropPrefixes are removed from the child's environment, so a provider can't
// find broader credentials: AWS keys, profiles, credential and config files,
// web identity token files, and the variables GitHub Actions uses to hand out
// OIDC tokens.
var dropPrefixes = []string{
	"AWS_",
	"ACTIONS_ID_TOKEN_REQUEST_",
}

// CleanEnv returns base without any credential variables, with region set,
// shared config and credential files disabled, and the given credentials (if
// any) added.
func CleanEnv(base []string, region string, c *Creds) []string {
	var out []string
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		drop := false
		for _, p := range dropPrefixes {
			if strings.HasPrefix(k, p) {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, kv)
		}
	}
	out = append(out,
		"AWS_CONFIG_FILE=/dev/null",
		"AWS_SHARED_CREDENTIALS_FILE=/dev/null",
		"AWS_EC2_METADATA_DISABLED=true",
	)
	if region != "" {
		out = append(out, "AWS_REGION="+region, "AWS_DEFAULT_REGION="+region)
	}
	if c != nil {
		out = append(out,
			"AWS_ACCESS_KEY_ID="+c.AccessKeyID,
			"AWS_SECRET_ACCESS_KEY="+c.SecretAccessKey,
			"AWS_SESSION_TOKEN="+c.SessionToken,
		)
	}
	return out
}

// MetadataReachable reports whether the EC2 instance metadata service answers.
// AWS_EC2_METADATA_DISABLED only stops SDKs that honour it; a malicious
// provider can ignore it, so metadata must be blocked at the network or host.
func MetadataReachable() bool {
	c, err := net.DialTimeout("tcp", "169.254.169.254:80", 300*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}
