package azrun

import (
	"context"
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
