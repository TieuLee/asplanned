package runner

import (
	"slices"
	"strings"
	"testing"
)

func TestCleanEnvDropsCredentials(t *testing.T) {
	base := []string{
		"PATH=/usr/bin", "HOME=/home/u",
		"AWS_PROFILE=admin", "AWS_ACCESS_KEY_ID=AKIAOLD", "AWS_WEB_IDENTITY_TOKEN_FILE=/tok", "AWS_ROLE_ARN=arn:x",
		"ACTIONS_ID_TOKEN_REQUEST_URL=https://x", "ACTIONS_ID_TOKEN_REQUEST_TOKEN=secret",
	}
	env := CleanEnv(base, "eu-west-1", &Creds{"AKIANEW", "s", "t"})
	for _, bad := range []string{"AWS_PROFILE=", "AKIAOLD", "AWS_WEB_IDENTITY_TOKEN_FILE=", "AWS_ROLE_ARN=", "ACTIONS_ID_TOKEN_REQUEST_"} {
		for _, kv := range env {
			if strings.Contains(kv, bad) {
				t.Errorf("%q leaked: %s", bad, kv)
			}
		}
	}
	for _, want := range []string{"PATH=/usr/bin", "AWS_ACCESS_KEY_ID=AKIANEW", "AWS_SESSION_TOKEN=t", "AWS_REGION=eu-west-1", "AWS_SHARED_CREDENTIALS_FILE=/dev/null", "AWS_CONFIG_FILE=/dev/null"} {
		if !slices.Contains(env, want) {
			t.Errorf("missing %s", want)
		}
	}
}

func TestCleanEnvWithoutCreds(t *testing.T) {
	for _, kv := range CleanEnv([]string{"AWS_SECRET_ACCESS_KEY=x"}, "", nil) {
		if strings.HasPrefix(kv, "AWS_ACCESS_KEY_ID") || strings.HasPrefix(kv, "AWS_SECRET_ACCESS_KEY") {
			t.Errorf("unexpected %s", kv)
		}
	}
}
