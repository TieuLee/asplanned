package azrun

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"

	"github.com/geek0ps/asplanned/internal/azmap"
)

func TestWildcard(t *testing.T) {
	cases := []struct {
		patterns []string
		action   string
		want     bool
	}{
		{[]string{"*/read"}, "Microsoft.Network/virtualNetworks/read", true},
		{[]string{"*/read"}, "Microsoft.Network/virtualNetworks/write", false},
		{[]string{"Microsoft.Network/*"}, "microsoft.network/virtualNetworks/write", true},
		{[]string{"Microsoft.Network/virtualNetworks/write"}, "Microsoft.Network/virtualNetworks/subnets/write", false},
		{[]string{"*"}, "anything", true},
	}
	for _, c := range cases {
		if got := matchesAny(c.patterns, c.action); got != c.want {
			t.Errorf("%v %s: got %v", c.patterns, c.action, got)
		}
	}
}

func TestMergeAddsReadsPerGroup(t *testing.T) {
	rg := "/subscriptions/s/resourceGroups/app"
	m := Merge([]azmap.Grant{
		{Scope: rg, Actions: []string{"Microsoft.Network/virtualNetworks/write"}},
		{Scope: rg, Actions: []string{"Microsoft.Network/networkSecurityGroups/write"}},
	}, []string{rg}, "s")
	if got := strings.Join(m[rg], ","); got != "*/read,Microsoft.Network/networkSecurityGroups/write,Microsoft.Network/virtualNetworks/write" {
		t.Errorf("group scope: %s", got)
	}
	for _, a := range m["/subscriptions/s"] {
		if !strings.HasSuffix(a, "/read") {
			t.Errorf("subscription scope must only read: %s", a)
		}
	}
}

type fakeCred struct{}

func (fakeCred) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "t", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

// A role assignment whose PUT fails may still exist: Revoke must delete it.
func TestRevokeRemovesWhatFailedToConfirm(t *testing.T) {
	var mu sync.Mutex
	var deletes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/roleAssignments/"):
			w.WriteHeader(http.StatusBadRequest)
		case r.Method == http.MethodDelete:
			deletes = append(deletes, r.URL.Path)
		}
	}))
	defer srv.Close()
	old := Endpoint
	Endpoint = srv.URL
	defer func() { Endpoint = old }()
	c := New(fakeCred{})
	g, err := c.Grant(context.Background(), "run", "p", map[string][]string{"/subscriptions/s/resourceGroups/g": {"*/read"}}, nil, time.Now())
	if err == nil {
		t.Fatal("want an error")
	}
	if err := c.Revoke(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	if len(deletes) != 2 || !strings.Contains(deletes[0], "/roleAssignments/") || !strings.Contains(deletes[1], "/roleDefinitions/") {
		t.Errorf("deletes %v", deletes)
	}
}

func fakeARM(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	old := Endpoint
	Endpoint = srv.URL
	t.Cleanup(func() { Endpoint = old })
	return New(fakeCred{})
}

func TestCheckRefusesUnplannedSiblings(t *testing.T) {
	rg := "/subscriptions/s/resourceGroups/g"
	nsg := rg + "/providers/Microsoft.Network/networkSecurityGroups/n"
	var srvURL string
	c := fakeARM(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == rg+"/providers/Microsoft.Network/networkSecurityGroups" && r.URL.Query().Get("api-version") == "v1":
			fmt.Fprintf(w, `{"value":[{"id":%q}],"nextLink":%q}`, nsg, srvURL+rg+"/page2?api-version=v1")
		case r.URL.Path == rg+"/page2":
			fmt.Fprint(w, `{"value":[]}`)
		case r.URL.Path == nsg+"/securityRules":
			fmt.Fprintf(w, `{"value":[{"id":%q},{"id":%q}]}`, nsg+"/securityRules/planned", nsg+"/securityRules/prod")
		default:
			http.NotFound(w, r)
		}
	})
	srvURL = Endpoint
	ch := azmap.Check{Address: "a", Scope: rg, Type: "Microsoft.Network/networkSecurityGroups/securityRules",
		Steps:   []azmap.Step{{Suffix: "/providers/Microsoft.Network/networkSecurityGroups", APIVersion: "v1"}, {Suffix: "/securityRules", APIVersion: "v1"}},
		Allowed: map[string]bool{strings.ToLower(nsg + "/securityRules/planned"): true}, Reason: "r"}
	err := c.Check(context.Background(), []azmap.Check{ch})
	if err == nil || !strings.Contains(err.Error(), "securityRules/prod") || strings.Contains(err.Error(), "planned\n") {
		t.Errorf("got %v", err)
	}
	ch.Allowed[strings.ToLower(nsg+"/securityRules/prod")] = true
	if err := c.Check(context.Background(), []azmap.Check{ch}); err != nil {
		t.Errorf("all planned: %v", err)
	}
	// A path that doesn't exist is not an empty list.
	ch.Steps[0].Suffix = "/providers/Microsoft.Network/nope"
	if err := c.Check(context.Background(), []azmap.Check{ch}); err == nil {
		t.Error("404: want an error")
	}
}

func TestCheckStaysOnEndpoint(t *testing.T) {
	c := fakeARM(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"value":[],"nextLink":"https://attacker.example/steal"}`)
	})
	ch := azmap.Check{Scope: "/subscriptions/s/resourceGroups/g", Steps: []azmap.Step{{Suffix: "/resources", APIVersion: "v"}}}
	if err := c.Check(context.Background(), []azmap.Check{ch}); err == nil || !strings.Contains(err.Error(), "nextLink") {
		t.Errorf("got %v", err)
	}
}

// Review LOW-11: an assignment that exists at our new ID is ours.
func TestAssignmentExistsIsSuccess(t *testing.T) {
	c := fakeARM(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/roleAssignments/") {
			w.WriteHeader(http.StatusConflict)
			fmt.Fprint(w, `{"error":{"code":"RoleAssignmentExists"}}`)
		}
	})
	g, err := c.Grant(context.Background(), "run", "p", map[string][]string{"/subscriptions/s/resourceGroups/g": {"*/read"}}, nil, time.Now())
	if err != nil || len(g.Assignments) != 1 {
		t.Errorf("got %v, %v", g, err)
	}
}
