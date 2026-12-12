package azrun

import (
	"strings"
	"testing"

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
