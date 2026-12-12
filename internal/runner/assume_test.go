package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGitHubToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer req-token" {
			t.Errorf("auth header: %q", r.Header.Get("Authorization"))
		}
		if r.URL.Query().Get("audience") != "sts.amazonaws.com" || r.URL.Query().Get("api-version") != "2.0" {
			t.Errorf("query: %s", r.URL.RawQuery)
		}
		w.Write([]byte(`{"value":"jwt-abc"}`))
	}))
	defer srv.Close()
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", srv.URL+"/token?api-version=2.0")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "req-token")
	tok, err := GitHubToken()(context.Background())
	if err != nil || tok != "jwt-abc" {
		t.Fatalf("got %q, %v", tok, err)
	}
}

func TestGitHubTokenMissing(t *testing.T) {
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
	if _, err := GitHubToken()(context.Background()); err == nil || !strings.Contains(err.Error(), "id-token: write") {
		t.Errorf("want a helpful error, got %v", err)
	}
}

func TestFileTokenRereads(t *testing.T) {
	f := filepath.Join(t.TempDir(), "token")
	os.WriteFile(f, []byte("one\n"), 0o600)
	src := FileToken(f)
	if v, _ := src(context.Background()); v != "one" {
		t.Errorf("got %q", v)
	}
	os.WriteFile(f, []byte("two"), 0o600)
	if v, _ := src(context.Background()); v != "two" {
		t.Errorf("token file not reread: %q", v)
	}
}

const stsReply = `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
<AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIATEST</AccessKeyId><SecretAccessKey>secret</SecretAccessKey>
<SessionToken>session</SessionToken><Expiration>2030-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult>
</AssumeRoleWithWebIdentityResponse>`

func TestFromWebIdentitySendsPolicyUnsigned(t *testing.T) {
	var got url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("request should be unsigned, got Authorization %q", r.Header.Get("Authorization"))
		}
		r.ParseForm()
		got = r.Form
		w.Header().Set("Content-Type", "text/xml")
		w.Write([]byte(stsReply))
	}))
	defer srv.Close()
	a := FromWebIdentity{Role: "arn:aws:iam::111122223333:role/apply", Region: "eu-west-1", RunID: "abc",
		Token: func(context.Context) (string, error) { return "jwt-abc", nil }, Endpoint: srv.URL}
	c, err := a.Scoped(context.Background(), `{"Version":"2012-10-17"}`, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if c.AccessKeyID != "ASIATEST" || c.SessionToken != "session" {
		t.Errorf("creds: %+v", c)
	}
	for k, want := range map[string]string{
		"Action":           "AssumeRoleWithWebIdentity",
		"RoleArn":          "arn:aws:iam::111122223333:role/apply",
		"RoleSessionName":  "asplanned-abc",
		"WebIdentityToken": "jwt-abc",
		"Policy":           `{"Version":"2012-10-17"}`,
		"DurationSeconds":  "3600",
	} {
		if got.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, got.Get(k), want)
		}
	}

	// Managed policies go as PolicyArns, with no inline policy.
	if _, err := a.Scoped(context.Background(), "", []string{"arn:aws:iam::111122223333:policy/asplanned/asplanned-abc-1"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if got.Get("Policy") != "" || got.Get("PolicyArns.member.1.arn") != "arn:aws:iam::111122223333:policy/asplanned/asplanned-abc-1" {
		t.Errorf("managed form: %v", got)
	}

	// Base is unscoped and short.
	if _, err := a.Base(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got.Get("Policy") != "" || got.Get("PolicyArns.member.1.arn") != "" || got.Get("DurationSeconds") != "900" {
		t.Errorf("base form: %v", got)
	}
}
