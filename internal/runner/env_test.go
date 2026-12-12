package runner

import (
	"net/http"
	"net/http/httptest"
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

func TestMetadataReachableOnlyForAWS(t *testing.T) {
	aws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == "/latest/api/token" {
			w.Write([]byte("token"))
			return
		}
		http.NotFound(w, r)
	}))
	defer aws.Close()
	if !metadataReachable(aws.URL) {
		t.Error("AWS IMDSv2 should be detected")
	}
	v1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest/meta-data/iam/security-credentials/" {
			w.Write([]byte("role"))
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer v1.Close()
	if !metadataReachable(v1.URL) {
		t.Error("AWS IMDSv1 should be detected")
	}
	// Azure's metadata service answers 400 without its own header.
	azure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer azure.Close()
	if metadataReachable(azure.URL) {
		t.Error("a non-AWS metadata service shouldn't trigger the warning")
	}
}
