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

func TestTableNeverGrantsAccessControl(t *testing.T) {
	if n := len(Supported()); n < 500 {
		t.Fatalf("only %d supported types; is azdata.json.gz complete?", n)
	}
	for typ, ty := range table.Types {
		if ty.No != "" {
			continue
		}
		for _, a := range []string{ty.ARM + "/write", ty.ARM + "/delete"} {
			if guarded(a) {
				t.Errorf("%s grants %s", typ, a)
			}
		}
		if accessy(ty.ARM) {
			t.Errorf("%s (%s) changes access control but is supported", typ, ty.ARM)
		}
	}
	for typ, js := range table.Joins {
		for _, j := range js {
			if guarded(j) || !strings.HasPrefix(strings.ToLower(j), typ+"/join") {
				t.Errorf("join action %s for %s", j, typ)
			}
		}
	}
}

func accessy(arm string) bool {
	l := strings.ToLower(arm)
	for _, s := range []string{"microsoft.authorization/", "roleassignment", "roledefinition", "accesspolic", "federatedidentitycredential", "microsoft.keyvault/"} {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

// The generated table agrees with the types first mapped and tested by hand.
func TestHandMappedTypes(t *testing.T) {
	want := map[string]azType{
		"azurerm_resource_group":                            {ARM: "Microsoft.Resources/subscriptions/resourceGroups", ID: "/subscriptions/{subscription}/resourceGroups/{name}"},
		"azurerm_virtual_network":                           {ARM: "Microsoft.Network/virtualNetworks", ID: "/subscriptions/{subscription}/resourceGroups/{resource_group_name}/providers/Microsoft.Network/virtualNetworks/{name}"},
		"azurerm_network_security_group":                    {ARM: "Microsoft.Network/networkSecurityGroups", ID: "/subscriptions/{subscription}/resourceGroups/{resource_group_name}/providers/Microsoft.Network/networkSecurityGroups/{name}"},
		"azurerm_route_table":                               {ARM: "Microsoft.Network/routeTables", ID: "/subscriptions/{subscription}/resourceGroups/{resource_group_name}/providers/Microsoft.Network/routeTables/{name}"},
		"azurerm_application_security_group":                {ARM: "Microsoft.Network/applicationSecurityGroups", ID: "/subscriptions/{subscription}/resourceGroups/{resource_group_name}/providers/Microsoft.Network/applicationSecurityGroups/{name}"},
		"azurerm_user_assigned_identity":                    {ARM: "Microsoft.ManagedIdentity/userAssignedIdentities", ID: "/subscriptions/{subscription}/resourceGroups/{resource_group_name}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}"},
		"azurerm_subnet":                                    {ARM: "Microsoft.Network/virtualNetworks/subnets", ID: "/subscriptions/{subscription}/resourceGroups/{resource_group_name}/providers/Microsoft.Network/virtualNetworks/{virtual_network_name}/subnets/{name}"},
		"azurerm_network_security_rule":                     {ARM: "Microsoft.Network/networkSecurityGroups/securityRules", ID: "/subscriptions/{subscription}/resourceGroups/{resource_group_name}/providers/Microsoft.Network/networkSecurityGroups/{network_security_group_name}/securityRules/{name}"},
		"azurerm_route":                                     {ARM: "Microsoft.Network/routeTables/routes", ID: "/subscriptions/{subscription}/resourceGroups/{resource_group_name}/providers/Microsoft.Network/routeTables/{route_table_name}/routes/{name}"},
		"azurerm_subnet_network_security_group_association": {ARM: "Microsoft.Network/virtualNetworks/subnets", ID: "{subnet_id}", Writes: true},
		"azurerm_subnet_route_table_association":            {ARM: "Microsoft.Network/virtualNetworks/subnets", ID: "{subnet_id}", Writes: true},
	}
	for typ, w := range want {
		got := table.Types[typ]
		if got.No != "" || !strings.EqualFold(got.ARM, w.ARM) || got.ID != w.ID || got.Writes != w.Writes {
			t.Errorf("%s: got %+v, want %+v", typ, got, w)
		}
	}
}

func TestSensitiveTypesFailClosed(t *testing.T) {
	for _, typ := range []string{
		// Sensitive types mapped by hand (sensitive.go) still refuse a plan
		// that lacks what they need.
		"azurerm_role_assignment", "azurerm_role_definition", "azurerm_key_vault_access_policy",
		"azurerm_key_vault_secret", "azurerm_federated_identity_credential", "azurerm_storage_account", "azurerm_key_vault", "azurerm_key_vault_key",
		"azurerm_storage_container", "azurerm_management_lock", "azurerm_resource_group_policy_assignment",
		"azurerm_cosmosdb_sql_role_assignment", "azurerm_resource_group_template_deployment",
		// Found in review: a resource group's ID, settings stored on another
		// type's resource, access grants, and running code on a VM.
		"azurerm_eventgrid_partner_configuration", "azurerm_api_management_api_policy",
		"azurerm_api_management_product_policy", "azurerm_api_management_api_operation_policy",
		"azurerm_kusto_cluster_principal_assignment", "azurerm_postgresql_flexible_server_active_directory_administrator",
		"azurerm_synapse_workspace_aad_admin", "azurerm_mongo_cluster_user", "azurerm_api_management_user",
		"azurerm_virtual_machine_extension", "azurerm_virtual_machine_run_command",
		"azurerm_virtual_machine_scale_set_extension", "azurerm_arc_machine_extension",
	} {
		ty, ok := table.Types[typ]
		if !ok {
			t.Errorf("%s missing from the table", typ)
			continue
		}
		if ty.No == "" {
			t.Errorf("%s is supported; it must fail closed", typ)
		}
		p := plan(t, rc(typ, typ+".x", []string{"create"}, nil, map[string]any{"name": "x", "resource_group_name": "app"}))
		if r := Map(p, Target{sub}); len(r.Problems) != 1 || len(r.Grants) != 0 {
			t.Errorf("%s: want a problem and no grants, got %v / %v", typ, r.Problems, r.Grants)
		}
	}
}

func TestChildCreateIsScopedToExistingParent(t *testing.T) {
	vnet := rg + "/providers/Microsoft.Network/virtualNetworks/v"
	p := plan(t, rc("azurerm_subnet", "azurerm_subnet.s", []string{"create"}, nil,
		map[string]any{"name": "s", "resource_group_name": "app", "virtual_network_name": "v"}))
	r := Map(p, Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	want := `[{"Scope":"` + vnet + `","Actions":["Microsoft.Network/virtualNetworks/subnets/write"]}]`
	if g := grants(r); g != want {
		t.Errorf("got %s\nwant %s", g, want)
	}
	if r.Tiers["azurerm_subnet.s"] != TierParent {
		t.Errorf("tier %s", r.Tiers["azurerm_subnet.s"])
	}
	if len(r.Groups) != 1 || r.Groups[0] != rg {
		t.Errorf("groups %v", r.Groups)
	}
}

func TestChildOfNewParentIsScopedToGroup(t *testing.T) {
	p := plan(t,
		rc("azurerm_virtual_network", "azurerm_virtual_network.v", []string{"create"}, nil, map[string]any{"name": "v", "resource_group_name": "app"}),
		rc("azurerm_subnet", "azurerm_subnet.s", []string{"create"}, nil,
			map[string]any{"name": "s", "resource_group_name": "app", "virtual_network_name": "v"}))
	r := Map(p, Target{sub})
	g := grants(r)
	if !strings.Contains(g, `{"Scope":"`+rg+`","Actions":["Microsoft.Network/virtualNetworks/subnets/write"]}`) {
		t.Errorf("got %s", g)
	}
	if r.Tiers["azurerm_subnet.s"] != TierGroup {
		t.Errorf("tier %s", r.Tiers["azurerm_subnet.s"])
	}
}

// A parent given by ID: the new resource is scoped to it.
func TestParentIDTemplate(t *testing.T) {
	server := rg + "/providers/Microsoft.Sql/servers/db1"
	p := plan(t, rc("azurerm_postgresql_flexible_server_firewall_rule", "azurerm_postgresql_flexible_server_firewall_rule.f", []string{"create"}, nil,
		map[string]any{"name": "office", "server_id": rg + "/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg"}))
	r := Map(p, Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	want := `[{"Scope":"` + rg + `/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg","Actions":["Microsoft.DBforPostgreSQL/flexibleServers/firewallRules/write"]}]`
	if g := grants(r); g != want {
		t.Errorf("got %s\nwant %s", g, want)
	}
	// The parent attribute must name the right kind of resource.
	p = plan(t, rc("azurerm_postgresql_flexible_server_firewall_rule", "azurerm_postgresql_flexible_server_firewall_rule.f", []string{"create"}, nil,
		map[string]any{"name": "office", "server_id": server}))
	if r := Map(p, Target{sub}); len(r.Problems) != 1 || len(r.Grants) != 0 {
		t.Errorf("wrong parent type: want a problem, got %v / %v", r.Problems, r.Grants)
	}
}

func TestUpdateChecksTheIDsType(t *testing.T) {
	other := rg + "/providers/Microsoft.Network/virtualNetworks/v"
	p := plan(t, rc("azurerm_network_security_group", "azurerm_network_security_group.n", []string{"update"},
		map[string]any{"id": other}, map[string]any{"id": other}))
	if r := Map(p, Target{sub}); len(r.Problems) != 1 || len(r.Grants) != 0 {
		t.Errorf("want a problem, got %v / %v", r.Problems, r.Grants)
	}
}

func TestOtherSubscriptionIsRefused(t *testing.T) {
	id := "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/app/providers/Microsoft.Network/networkSecurityGroups/n"
	p := plan(t, rc("azurerm_network_security_group", "azurerm_network_security_group.n", []string{"delete"}, map[string]any{"id": id}, nil))
	if r := Map(p, Target{sub}); len(r.Problems) != 1 || len(r.Grants) != 0 {
		t.Errorf("want a problem, got %v / %v", r.Problems, r.Grants)
	}
}

func TestNamesCantChangeThePath(t *testing.T) {
	for _, name := range []string{"a/b", "x?api-version=1", "..", "a#b", "a b"} {
		p := plan(t, rc("azurerm_subnet", "azurerm_subnet.s", []string{"create"}, nil,
			map[string]any{"name": "s", "resource_group_name": "app", "virtual_network_name": name}))
		if r := Map(p, Target{sub}); len(r.Problems) == 0 || len(r.Grants) != 0 {
			t.Errorf("%q: want a problem, got %v / %v", name, r.Problems, r.Grants)
		}
	}
}

func TestManagedIdentityUseIsExact(t *testing.T) {
	uai := rg + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/i"
	p := features(plan(t, rc("azurerm_storage_account", "azurerm_storage_account.r", []string{"create"}, nil,
		map[string]any{"name": "r", "resource_group_name": "app",
			"identity": []any{map[string]any{"type": "UserAssigned", "identity_ids": []any{uai}}}})), noDataPlane)
	r := Map(p, Target{sub})
	if len(r.Problems) != 0 {
		t.Fatal(r.Problems)
	}
	want := `{"Scope":"` + uai + `","Actions":["Microsoft.ManagedIdentity/userAssignedIdentities/assign/action"]}`
	if g := grants(r); !strings.Contains(g, want) {
		t.Errorf("missing %s in %s", want, g)
	}
}

// A network interface in an existing subnet needs subnets/join/action on
// exactly that subnet, found anywhere in its planned values.
func TestNestedLinkIsJoinedExactly(t *testing.T) {
	subnet := rg + "/providers/Microsoft.Network/virtualNetworks/v/subnets/s"
	p := plan(t, rc("azurerm_network_interface", "azurerm_network_interface.n", []string{"create"}, nil,
		map[string]any{"name": "n", "resource_group_name": "app",
			"ip_configuration": []any{map[string]any{"name": "ip", "subnet_id": subnet}}}))
	r := Map(p, Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	if g := grants(r); !strings.Contains(g, `{"Scope":"`+subnet+`","Actions":["Microsoft.Network/virtualNetworks/subnets/join/action"]}`) {
		t.Errorf("got %s", g)
	}
}

// A link to a resource created in the same plan, found through the
// configuration, is granted on the nearest existing scope.
func TestLinkToNewResourceViaConfig(t *testing.T) {
	p := plan(t,
		rc("azurerm_network_security_group", "azurerm_network_security_group.n", []string{"create"}, nil,
			map[string]any{"name": "n", "resource_group_name": "app"}),
		rc("azurerm_subnet_network_security_group_association", "azurerm_subnet_network_security_group_association.a", []string{"create"}, nil,
			map[string]any{"subnet_id": rg + "/providers/Microsoft.Network/virtualNetworks/v/subnets/s"}))
	p.ResourceChanges[1].Change.AfterUnknown = map[string]any{"network_security_group_id": true}
	p.Configuration = &tfplan.Config{RootModule: tfplan.Module{Resources: []tfplan.ConfigResource{{
		Address: "azurerm_subnet_network_security_group_association.a",
		Expressions: map[string]json.RawMessage{"network_security_group_id": json.RawMessage(
			`{"references":["azurerm_network_security_group.n.id","azurerm_network_security_group.n"]}`)},
	}}}}
	r := Map(p, Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	if g := grants(r); !strings.Contains(g, `{"Scope":"`+rg+`","Actions":["Microsoft.Network/networkSecurityGroups/join/action"]}`) {
		t.Errorf("got %s", g)
	}
}

func TestAssociationDeleteNeverDeletesTheSubnet(t *testing.T) {
	subnet := rg + "/providers/Microsoft.Network/virtualNetworks/v/subnets/s"
	p := plan(t, rc("azurerm_subnet_nat_gateway_association", "azurerm_subnet_nat_gateway_association.a", []string{"delete"},
		map[string]any{"id": subnet, "subnet_id": subnet, "nat_gateway_id": rg + "/providers/Microsoft.Network/natGateways/g"}, nil))
	g := grants(Map(p, Target{sub}))
	if strings.Contains(g, "/delete") || !strings.Contains(g, `{"Scope":"`+subnet+`","Actions":["Microsoft.Network/virtualNetworks/subnets/write"]}`) {
		t.Errorf("got %s", g)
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

// An ID in a tag isn't a link: granting join on it would let a provider
// attach the resource although the plan only changes a tag.
func TestIDsInTagsAreNotLinks(t *testing.T) {
	nic := rg + "/providers/Microsoft.Network/networkInterfaces/n"
	pip := rg + "/providers/Microsoft.Network/publicIPAddresses/prod"
	p := plan(t, rc("azurerm_network_interface", "azurerm_network_interface.n", []string{"update"},
		map[string]any{"id": nic}, map[string]any{"id": nic, "name": "n", "resource_group_name": "app",
			"tags": map[string]any{"x": pip}, "description": pip}))
	if g := grants(Map(p, Target{sub})); strings.Contains(g, "publicIPAddresses") {
		t.Errorf("got %s", g)
	}
}

// Review CRITICAL-1: a new code-running resource is granted on the group, so
// the granter must first confirm there are no others of its type there.
func TestCodeRunningCreateNeedsCheck(t *testing.T) {
	p := plan(t, rc("azurerm_logic_app_workflow", "azurerm_logic_app_workflow.w", []string{"create"}, nil,
		map[string]any{"name": "w", "resource_group_name": "app"}))
	r := Map(p, Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	if len(r.Checks) != 1 || r.Checks[0].Scope != rg || !strings.EqualFold(r.Checks[0].Type, "Microsoft.Logic/workflows") ||
		len(r.Checks[0].Steps) != 1 || !strings.EqualFold(r.Checks[0].Steps[0].Suffix, "/providers/Microsoft.Logic/workflows") ||
		r.Checks[0].Steps[0].APIVersion == "" {
		t.Errorf("checks %+v", r.Checks)
	}
}

// Review MEDIUM-4: a new rule in an existing security group is granted on the
// group, so its other rules must not exist (or be in the plan).
func TestRuleCreateNeedsCheck(t *testing.T) {
	nsg := rg + "/providers/Microsoft.Network/networkSecurityGroups/n"
	other := nsg + "/securityRules/other"
	p := plan(t,
		rc("azurerm_network_security_rule", "azurerm_network_security_rule.r", []string{"create"}, nil,
			map[string]any{"name": "r", "resource_group_name": "app", "network_security_group_name": "n"}),
		rc("azurerm_network_security_rule", "azurerm_network_security_rule.o", []string{"update"},
			map[string]any{"id": other}, map[string]any{"id": other}))
	r := Map(p, Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	var c *Check
	for i := range r.Checks {
		if r.Checks[i].Scope == nsg {
			c = &r.Checks[i]
		}
	}
	if c == nil || len(c.Steps) != 1 || c.Steps[0].Suffix != "/securityRules" {
		t.Fatalf("checks %+v", r.Checks)
	}
	if !c.Allowed[strings.ToLower(other)] || !c.Allowed[strings.ToLower(nsg+"/securityRules/r")] || len(c.Allowed) != 2 {
		t.Errorf("allowed %v", c.Allowed)
	}
}

// A child whose parent is new is granted on the group: every such child in
// the group is listed, through each parent.
func TestNestedCheckListsThroughParents(t *testing.T) {
	p := plan(t,
		rc("azurerm_virtual_network", "azurerm_virtual_network.v", []string{"create"}, nil, map[string]any{"name": "v", "resource_group_name": "app"}),
		rc("azurerm_subnet", "azurerm_subnet.s", []string{"create"}, nil,
			map[string]any{"name": "s", "resource_group_name": "app", "virtual_network_name": "v"}))
	r := Map(p, Target{sub})
	for _, c := range r.Checks {
		if strings.EqualFold(c.Type, "Microsoft.Network/virtualNetworks/subnets") {
			if c.Scope != rg || len(c.Steps) != 2 || c.Steps[0].Suffix != "/providers/Microsoft.Network/virtualNetworks" || c.Steps[1].Suffix != "/subnets" {
				t.Errorf("check %+v", c)
			}
			return
		}
	}
	t.Errorf("no subnet check in %+v", r.Checks)
}

// Review MEDIUM-5: deleting a resource group needs it to hold only what the
// plan deletes.
func TestGroupDeleteNeedsCheck(t *testing.T) {
	p := plan(t, rc("azurerm_resource_group", "azurerm_resource_group.g", []string{"delete"}, map[string]any{"id": rg}, nil))
	r := Map(p, Target{sub})
	if len(r.Checks) != 1 || r.Checks[0].Type != "resources" || r.Checks[0].Steps[0].Suffix != "/resources" || !r.Checks[0].Allowed[strings.ToLower(rg)] {
		t.Errorf("checks %+v", r.Checks)
	}
}

// Review MEDIUM-6: code the plan hides (custom_data, extensions) fails closed.
func TestHiddenCodeFailsClosed(t *testing.T) {
	ss := rg + "/providers/Microsoft.Compute/virtualMachineScaleSets/s"
	cases := []tfplan.ResourceChange{
		rc("azurerm_linux_virtual_machine_scale_set", "azurerm_linux_virtual_machine_scale_set.s", []string{"create"}, nil,
			map[string]any{"name": "s", "resource_group_name": "app", "custom_data": "IyEvYmluL3No"}),
		rc("azurerm_linux_virtual_machine_scale_set", "azurerm_linux_virtual_machine_scale_set.s", []string{"update"},
			map[string]any{"id": ss, "extension": []any{}},
			map[string]any{"id": ss, "extension": []any{map[string]any{"name": "x", "protected_settings": "secret"}}}),
	}
	for _, c := range cases {
		if r := Map(plan(t, c), Target{sub}); len(r.Problems) != 1 || len(r.Grants) != 0 {
			t.Errorf("%v: want a problem, got %v / %v", c.Change.Actions, r.Problems, r.Grants)
		}
	}
	// A tag change on the same scale set is fine.
	ok := rc("azurerm_linux_virtual_machine_scale_set", "azurerm_linux_virtual_machine_scale_set.s", []string{"update"},
		map[string]any{"id": ss, "custom_data": "x", "tags": map[string]any{}}, map[string]any{"id": ss, "custom_data": "x", "tags": map[string]any{"a": "b"}})
	if r := Map(plan(t, ok), Target{sub}); len(r.Problems) != 0 {
		t.Errorf("tag change: %v", r.Problems)
	}
}

// Review HIGH-2: only associations checked by hand write another resource.
func TestOnlyReviewedAssociations(t *testing.T) {
	want := map[string]bool{
		"azurerm_subnet_network_security_group_association": true,
		"azurerm_subnet_route_table_association":            true,
		"azurerm_subnet_nat_gateway_association":            true,
	}
	for n, ty := range table.Types {
		if ty.No == "" && ty.Writes != want[n] {
			t.Errorf("%s: writes=%v", n, ty.Writes)
		}
	}
	inv := table.Types["azurerm_storage_blob_inventory_policy"]
	if inv.No != "" || inv.ARM != "Microsoft.Storage/storageAccounts/inventoryPolicies" || inv.Writes {
		t.Errorf("inventory policy: %+v", inv)
	}
	for _, n := range []string{"azurerm_storage_account_network_rules", "azurerm_storage_account_customer_managed_key", "azurerm_api_management_gateway_api"} {
		if table.Types[n].No == "" {
			t.Errorf("%s is supported", n)
		}
	}
}

// Review LOW-8: every supported template, filled in with made-up values,
// names a resource of its own ARM type.
func TestEveryTemplateBuildsItsType(t *testing.T) {
	for n, ty := range table.Types {
		if ty.No != "" || ty.ARM == groupType {
			continue
		}
		id := ty.ID
		if strings.HasPrefix(id, "{") {
			attr := id[1:strings.IndexByte(id, '}')]
			rest := id[len(attr)+2:]
			// The parent: the ARM type without the segments the template adds.
			keys := strings.Split(ty.ARM, "/")
			n := strings.Count(rest, "/") / 2
			if ty.Writes {
				n = 0
			}
			parent := "/subscriptions/" + sub + "/resourceGroups/app/providers/" + keys[0]
			for _, k := range keys[1 : len(keys)-n] {
				parent += "/" + k + "/p"
			}
			id = parent + rest
		}
		id = strings.ReplaceAll(id, "{subscription}", sub)
		for strings.Contains(id, "{") {
			i := strings.IndexByte(id, '{')
			j := strings.IndexByte(id, '}')
			id = id[:i] + "x" + id[j+1:]
		}
		a, ok := parseID(id)
		if !ok || !strings.EqualFold(a.Type(), ty.ARM) {
			t.Errorf("%s: %s builds %s (type %s), want %s", n, ty.ID, id, a.Type(), ty.ARM)
		}
	}
}

// Every type a check may list has an API version.
func TestSensitiveTypesCanBeListed(t *testing.T) {
	for n, ty := range table.Types {
		if ty.No != "" || ty.Sens == "" {
			continue
		}
		a, _ := parseID("/subscriptions/" + sub + "/resourceGroups/app")
		if _, err := listSteps(a, ty.ARM); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
}
