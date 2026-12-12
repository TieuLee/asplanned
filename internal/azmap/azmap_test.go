package azmap

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

const sub = "00000000-0000-0000-0000-000000000001"
const rg = "/subscriptions/" + sub + "/resourceGroups/app"

func plan(t *testing.T, changes ...tfplan.ResourceChange) *tfplan.Plan {
	t.Helper()
	for i := range changes {
		changes[i].Mode = "managed"
		changes[i].ProviderName = "registry.terraform.io/hashicorp/azurerm"
		if changes[i].Change.AfterUnknown == nil {
			changes[i].Change.AfterUnknown = map[string]any{}
		}
	}
	return &tfplan.Plan{FormatVersion: "1.2", ResourceChanges: changes}
}

func rc(typ, addr string, actions []string, before, after map[string]any) tfplan.ResourceChange {
	return tfplan.ResourceChange{Type: typ, Address: addr, Name: addr[strings.LastIndex(addr, ".")+1:],
		Change: tfplan.Change{Actions: actions, Before: before, After: after}}
}

func grants(r Result) string {
	b, _ := json.Marshal(r.Grants)
	return string(b)
}

func TestCreateIsScopedToGroupAndType(t *testing.T) {
	p := plan(t, rc("azurerm_virtual_network", "azurerm_virtual_network.v", []string{"create"}, nil,
		map[string]any{"name": "v", "resource_group_name": "app"}))
	r := Map(p, Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	want := `[{"Scope":"` + rg + `","Actions":["Microsoft.Network/virtualNetworks/write"]}]`
	if g := grants(r); g != want {
		t.Errorf("got %s\nwant %s", g, want)
	}
	if r.Tiers["azurerm_virtual_network.v"] != TierGroup {
		t.Errorf("tier %s", r.Tiers["azurerm_virtual_network.v"])
	}
}

func TestUpdateAndDeleteAreExact(t *testing.T) {
	id := rg + "/providers/Microsoft.Network/networkSecurityGroups/n"
	p := plan(t,
		rc("azurerm_network_security_group", "azurerm_network_security_group.n", []string{"update"},
			map[string]any{"id": id, "name": "n", "resource_group_name": "app"}, map[string]any{"id": id, "name": "n", "resource_group_name": "app"}),
		rc("azurerm_route_table", "azurerm_route_table.r", []string{"delete"},
			map[string]any{"id": rg + "/providers/Microsoft.Network/routeTables/r"}, nil))
	r := Map(p, Target{sub})
	g := grants(r)
	for _, want := range []string{
		`{"Scope":"` + id + `","Actions":["Microsoft.Network/networkSecurityGroups/write"]}`,
		`{"Scope":"` + rg + `/providers/Microsoft.Network/routeTables/r","Actions":["Microsoft.Network/routeTables/delete"]}`,
	} {
		if !strings.Contains(g, want) {
			t.Errorf("missing %s in %s", want, g)
		}
	}
}

func TestAssociationJoinsExistingResourceExactly(t *testing.T) {
	subnet := rg + "/providers/Microsoft.Network/virtualNetworks/v/subnets/s"
	nsg := rg + "/providers/Microsoft.Network/networkSecurityGroups/n"
	p := plan(t, rc("azurerm_subnet_network_security_group_association", "azurerm_subnet_network_security_group_association.a",
		[]string{"create"}, nil, map[string]any{"subnet_id": subnet, "network_security_group_id": nsg}))
	r := Map(p, Target{sub})
	g := grants(r)
	for _, want := range []string{
		`{"Scope":"` + subnet + `","Actions":["Microsoft.Network/virtualNetworks/subnets/write"]}`,
		`{"Scope":"` + nsg + `","Actions":["Microsoft.Network/networkSecurityGroups/join/action"]}`,
	} {
		if !strings.Contains(g, want) {
			t.Errorf("missing %s in %s", want, g)
		}
	}
	if r.Tiers["azurerm_subnet_network_security_group_association.a"] != TierExact {
		t.Errorf("tier %s", r.Tiers["azurerm_subnet_network_security_group_association.a"])
	}
}

func TestNewResourceGroupWithResourcesIsRefused(t *testing.T) {
	p := plan(t,
		rc("azurerm_resource_group", "azurerm_resource_group.g", []string{"create"}, nil, map[string]any{"name": "app"}),
		rc("azurerm_virtual_network", "azurerm_virtual_network.v", []string{"create"}, nil, map[string]any{"name": "v", "resource_group_name": "app"}))
	r := Map(p, Target{sub})
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Reason, "apply the resource group first") {
		t.Errorf("got %v", r.Problems)
	}
}

func TestUnsupportedTypesStop(t *testing.T) {
	for _, typ := range []string{"azurerm_role_assignment", "azurerm_key_vault"} {
		p := plan(t, rc(typ, typ+".x", []string{"create"}, nil, map[string]any{"name": "x"}))
		if r := Map(p, Target{sub}); len(r.Problems) != 1 || len(r.Grants) != 0 {
			t.Errorf("%s: want a problem and no grants, got %v / %v", typ, r.Problems, r.Grants)
		}
	}
}

func TestNoTypeGrantsAuthorizationActions(t *testing.T) {
	for typ, ty := range types {
		for _, j := range ty.joins {
			if guarded(j.action) {
				t.Errorf("%s grants %s", typ, j.action)
			}
		}
		if guarded(ty.rtype + "/write") {
			t.Errorf("%s writes %s", typ, ty.rtype)
		}
	}
}

// Removing one association rewrites the subnet with its other links, so the
// remaining link needs join/action too, and so does updating the network.
func TestSubnetWritesCarryOtherLinks(t *testing.T) {
	subnet := rg + "/providers/Microsoft.Network/virtualNetworks/v/subnets/s"
	nsg := rg + "/providers/Microsoft.Network/networkSecurityGroups/n"
	rt := rg + "/providers/Microsoft.Network/routeTables/r"
	vnet := rg + "/providers/Microsoft.Network/virtualNetworks/v"
	p := plan(t,
		rc("azurerm_subnet_network_security_group_association", "azurerm_subnet_network_security_group_association.a", []string{"delete"},
			map[string]any{"subnet_id": subnet, "network_security_group_id": nsg}, nil),
		rc("azurerm_subnet_route_table_association", "azurerm_subnet_route_table_association.a", []string{"no-op"},
			map[string]any{"subnet_id": subnet, "route_table_id": rt}, map[string]any{"subnet_id": subnet, "route_table_id": rt}),
		rc("azurerm_virtual_network", "azurerm_virtual_network.v", []string{"update"},
			map[string]any{"id": vnet}, map[string]any{"id": vnet, "name": "v", "resource_group_name": "app"}))
	g := grants(Map(p, Target{sub}))
	for _, want := range []string{
		`{"Scope":"` + rt + `","Actions":["Microsoft.Network/routeTables/join/action"]}`,
		`{"Scope":"` + nsg + `","Actions":["Microsoft.Network/networkSecurityGroups/join/action"]}`,
		`{"Scope":"` + vnet + `","Actions":["Microsoft.Network/virtualNetworks/write"]}`,
	} {
		if !strings.Contains(g, want) {
			t.Errorf("missing %s in %s", want, g)
		}
	}
}
