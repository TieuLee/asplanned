package azmap

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

const (
	principal = "11111111-2222-3333-4444-555555555555"
	tenant    = "99999999-8888-7777-6666-555555555555"
	reader    = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
)

// features sets the azurerm provider's features block in a plan.
func features(p *tfplan.Plan, feats string) *tfplan.Plan {
	if p.Configuration == nil {
		p.Configuration = &tfplan.Config{}
	}
	p.Configuration.ProviderConfig = map[string]tfplan.ProviderConfig{
		"azurerm": {Name: "azurerm", FullName: "registry.terraform.io/hashicorp/azurerm",
			Expressions: map[string]json.RawMessage{"features": json.RawMessage(feats)}},
	}
	return p
}

const noDataPlane = `[{"storage":[{"data_plane_available":{"constant_value":false}}]}]`

// Nothing sensitive is ever granted through the plain grants: role
// assignment writes go only through conditional grants (azsens).
func noAuthz(t *testing.T, r Result) {
	t.Helper()
	for _, g := range r.Grants {
		for _, a := range g.Actions {
			if strings.HasPrefix(strings.ToLower(a), "microsoft.authorization/") || strings.Contains(a, "*") {
				t.Errorf("grants %s at %s", a, g.Scope)
			}
		}
	}
}

func roleAssignment(scope string, extra map[string]any) tfplan.ResourceChange {
	after := map[string]any{"scope": scope, "principal_id": principal,
		"role_definition_id": "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleDefinitions/" + reader}
	for k, v := range extra {
		after[k] = v
	}
	c := rc("azurerm_role_assignment", "azurerm_role_assignment.a", []string{"create"}, nil, after)
	c.Change.AfterUnknown = map[string]any{"name": true, "principal_type": true, "role_definition_name": true, "id": true}
	return c
}

func TestRoleAssignmentCreateIsConditional(t *testing.T) {
	p := plan(t, roleAssignment(rg, nil))
	p.ResourceChanges[0].Change.AfterUnknown = map[string]any{"name": true, "principal_type": true, "role_definition_name": true}
	r := Map(p, Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	noAuthz(t, r)
	if len(r.RoleAssignments) != 1 {
		t.Fatalf("got %+v", r.RoleAssignments)
	}
	ra := r.RoleAssignments[0]
	if ra.Scope != rg || ra.RoleDefinition != reader || ra.Principal != principal || ra.Op != tfplan.OpCreate || ra.ID != "" {
		t.Errorf("got %+v", ra)
	}
	if len(r.Groups) != 1 || r.Groups[0] != rg {
		t.Errorf("groups %v", r.Groups)
	}
}

func TestRoleAssignmentByNameAndName(t *testing.T) {
	name := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	c := roleAssignment(rg, map[string]any{"role_definition_id": "", "role_definition_name": "Reader", "name": name})
	c.Change.AfterUnknown = map[string]any{"role_definition_id": true}
	r := Map(plan(t, c), Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	ra := r.RoleAssignments[0]
	if ra.RoleName != "Reader" || ra.RoleDefinition != "" || ra.ID != rg+"/providers/Microsoft.Authorization/roleAssignments/"+name {
		t.Errorf("got %+v", ra)
	}
}

func TestRoleAssignmentRefusals(t *testing.T) {
	newGroup := rc("azurerm_storage_account", "azurerm_storage_account.s", []string{"create"}, nil, map[string]any{"name": "s", "resource_group_name": "app"})
	for name, c := range map[string]tfplan.ResourceChange{
		"management group":   roleAssignment("/providers/Microsoft.Management/managementGroups/mg", nil),
		"other subscription": roleAssignment("/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/x", nil),
		"tenant root":        roleAssignment("/", nil),
		"path tricks":        roleAssignment(rg+"/../other", nil),
		"principal not guid": roleAssignment(rg, map[string]any{"principal_id": "x"}),
		"other sub role":     roleAssignment(rg, map[string]any{"role_definition_id": "/subscriptions/00000000-0000-0000-0000-000000000002/providers/Microsoft.Authorization/roleDefinitions/" + reader}),
		"role name quote":    roleAssignment(rg, map[string]any{"role_definition_id": "", "role_definition_name": "x' or roleName eq 'Owner"}),
		"delegated":          roleAssignment(rg, map[string]any{"delegated_managed_identity_resource_id": rg + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/i"}),
		"scope created":      roleAssignment(rg+"/providers/Microsoft.Storage/storageAccounts/s", nil),
	} {
		cs := []tfplan.ResourceChange{c}
		if name == "scope created" {
			cs = append(cs, newGroup)
		}
		p := features(plan(t, cs...), noDataPlane)
		r := Map(p, Target{sub})
		if len(r.Problems) == 0 {
			t.Errorf("%s: no problem", name)
		}
		for _, ra := range r.RoleAssignments {
			t.Errorf("%s: mapped %+v", name, ra)
		}
		noAuthz(t, r)
	}
	unknown := roleAssignment(rg, nil)
	unknown.Change.AfterUnknown = map[string]any{"principal_id": true}
	unknownCond := roleAssignment(rg, nil)
	unknownCond.Change.AfterUnknown = map[string]any{"condition": true}
	update := roleAssignment(rg, nil)
	update.Change.Actions = []string{"update"}
	for name, c := range map[string]tfplan.ResourceChange{"unknown principal": unknown, "unknown condition": unknownCond, "update": update} {
		if r := Map(plan(t, c), Target{sub}); len(r.Problems) == 0 || len(r.RoleAssignments) != 0 {
			t.Errorf("%s: got %v / %v", name, r.Problems, r.RoleAssignments)
		}
	}
}

func TestRoleAssignmentDeleteNeedsItsOwnID(t *testing.T) {
	id := rg + "/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	before := map[string]any{"id": id, "scope": rg, "principal_id": principal,
		"role_definition_id": "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleDefinitions/" + reader}
	r := Map(plan(t, rc("azurerm_role_assignment", "azurerm_role_assignment.a", []string{"delete"}, before, nil)), Target{sub})
	if len(r.Problems) > 0 || len(r.RoleAssignments) != 1 || r.RoleAssignments[0].ID != id || r.RoleAssignments[0].Op != tfplan.OpDelete {
		t.Fatalf("got %v / %+v", r.Problems, r.RoleAssignments)
	}
	before["id"] = rg + "/providers/Microsoft.Network/virtualNetworks/v/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	r = Map(plan(t, rc("azurerm_role_assignment", "azurerm_role_assignment.a", []string{"delete"}, before, nil)), Target{sub})
	if len(r.Problems) == 0 {
		t.Errorf("an ID at another scope was accepted")
	}
}

func TestRoleDefinitionFailsClosed(t *testing.T) {
	r := Map(plan(t, rc("azurerm_role_definition", "azurerm_role_definition.d", []string{"create"}, nil, map[string]any{"name": "d", "scope": rg})), Target{sub})
	if len(r.Problems) != 1 || len(r.Grants) != 0 {
		t.Errorf("got %v / %v", r.Problems, r.Grants)
	}
	for _, s := range Supported() {
		if s == "azurerm_role_definition" {
			t.Error("azurerm_role_definition is listed as supported")
		}
	}
}

func policy(obj string) map[string]any {
	return map[string]any{"tenant_id": tenant, "object_id": obj, "application_id": "",
		"key_permissions": []any{}, "secret_permissions": []any{"Get", "List"}, "certificate_permissions": []any{}, "storage_permissions": []any{}}
}

func TestKeyVaultCreate(t *testing.T) {
	p := plan(t, rc("azurerm_key_vault", "azurerm_key_vault.v", []string{"create"}, nil,
		map[string]any{"name": "v", "resource_group_name": "app", "location": "uksouth", "tenant_id": tenant,
			"access_policy": []any{policy(principal)}}))
	r := Map(p, Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	noAuthz(t, r)
	if g := grants(r); g != `[{"Scope":"`+rg+`","Actions":["Microsoft.KeyVault/vaults/write"]}]` {
		t.Errorf("grants %s", g)
	}
	if len(r.Checks) != 1 || r.Checks[0].Scope != rg || r.Checks[0].Type != "Microsoft.KeyVault/vaults" {
		t.Errorf("checks %+v", r.Checks)
	}
	if len(r.Vaults) != 1 || !r.Vaults[0].Created || len(r.Vaults[0].Allowed) != 1 {
		t.Errorf("vaults %+v", r.Vaults)
	}
}

func TestKeyVaultRefusals(t *testing.T) {
	id := rg + "/providers/Microsoft.KeyVault/vaults/v"
	base := func() map[string]any {
		return map[string]any{"id": id, "name": "v", "resource_group_name": "app", "location": "uksouth", "tenant_id": tenant}
	}
	toPolicies := rc("azurerm_key_vault", "azurerm_key_vault.v", []string{"update"}, base(), base())
	toPolicies.Change.Before["rbac_authorization_enabled"] = true
	toPolicies.Change.After["rbac_authorization_enabled"] = false
	unknown := rc("azurerm_key_vault", "azurerm_key_vault.v", []string{"create"}, nil, base())
	unknown.Change.AfterUnknown = map[string]any{"access_policy": []any{map[string]any{"object_id": true}}}
	contact := rc("azurerm_key_vault", "azurerm_key_vault.v", []string{"update"}, base(), base())
	contact.Change.After["contact"] = []any{map[string]any{"email": "x@example.com"}}
	for name, c := range map[string]tfplan.ResourceChange{"rbac to policies": toPolicies, "unknown policies": unknown, "contact": contact} {
		if r := Map(plan(t, c), Target{sub}); len(r.Problems) == 0 {
			t.Errorf("%s: no problem", name)
		}
	}
}

func TestKeyVaultDeletePurgesOnlyThatVault(t *testing.T) {
	id := rg + "/providers/Microsoft.KeyVault/vaults/v"
	before := map[string]any{"id": id, "name": "v", "resource_group_name": "app", "location": "UK South"}
	r := Map(plan(t, rc("azurerm_key_vault", "azurerm_key_vault.v", []string{"delete"}, before, nil)), Target{sub})
	g := grants(r)
	for _, want := range []string{
		`{"Scope":"` + id + `","Actions":["Microsoft.KeyVault/vaults/delete"]}`,
		`{"Scope":"/subscriptions/` + sub + `/providers/Microsoft.KeyVault/locations/uksouth/deletedVaults/v","Actions":["Microsoft.KeyVault/locations/deletedVaults/purge/action"]}`,
	} {
		if !strings.Contains(g, want) {
			t.Errorf("missing %s in %s", want, g)
		}
	}
	p := features(plan(t, rc("azurerm_key_vault", "azurerm_key_vault.v", []string{"delete"}, before, nil)),
		`[{"key_vault":[{"purge_soft_delete_on_destroy":{"constant_value":false}}]}]`)
	if g := grants(Map(p, Target{sub})); strings.Contains(g, "purge") {
		t.Errorf("purge granted though the provider won't purge: %s", g)
	}
	before["purge_protection_enabled"] = true
	if g := grants(Map(plan(t, rc("azurerm_key_vault", "azurerm_key_vault.v", []string{"delete"}, before, nil)), Target{sub})); strings.Contains(g, "purge") {
		t.Errorf("purge granted on a purge-protected vault: %s", g)
	}
}

func TestKeyVaultUpdateTracksPolicyChanges(t *testing.T) {
	id := rg + "/providers/Microsoft.KeyVault/vaults/v"
	other := "22222222-2222-3333-4444-555555555555"
	vals := func(objs ...string) map[string]any {
		var l []any
		for _, o := range objs {
			l = append(l, policy(o))
		}
		return map[string]any{"id": id, "name": "v", "resource_group_name": "app", "location": "uksouth", "tenant_id": tenant, "access_policy": l}
	}
	r := Map(plan(t, rc("azurerm_key_vault", "azurerm_key_vault.v", []string{"update"}, vals(other), vals(principal))), Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	v := r.Vaults[0]
	if _, ok := v.Allowed[strings.ToLower(tenant+"/"+principal+"/")]; !ok || !v.Removable[strings.ToLower(tenant+"/"+other+"/")] || len(v.Allowed) != 1 {
		t.Errorf("got %+v", v)
	}
	if g := grants(r); !strings.Contains(g, `{"Scope":"`+id+`","Actions":["Microsoft.KeyVault/vaults/write"]}`) {
		t.Errorf("grants %s", g)
	}
}

func TestAccessPolicyResource(t *testing.T) {
	id := rg + "/providers/Microsoft.KeyVault/vaults/v"
	after := policy(principal)
	after["key_vault_id"] = id
	r := Map(plan(t, rc("azurerm_key_vault_access_policy", "azurerm_key_vault_access_policy.p", []string{"create"}, nil, after)), Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	if g := grants(r); g != `[{"Scope":"`+id+`","Actions":["Microsoft.KeyVault/vaults/accessPolicies/write"]}]` {
		t.Errorf("grants %s", g)
	}
	if len(r.Vaults) != 1 || len(r.Vaults[0].Allowed) != 1 || len(r.Checks) != 0 {
		t.Errorf("got %+v / %+v", r.Vaults, r.Checks)
	}

	// On a vault created in the same plan: the resource group, which must
	// have no other vault.
	newVault := rc("azurerm_key_vault", "azurerm_key_vault.v", []string{"create"}, nil,
		map[string]any{"name": "v", "resource_group_name": "app", "location": "uksouth", "tenant_id": tenant})
	r = Map(plan(t, newVault, rc("azurerm_key_vault_access_policy", "azurerm_key_vault_access_policy.p", []string{"create"}, nil, after)), Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	if g := grants(r); strings.Contains(g, `"Scope":"`+id+`"`) {
		t.Errorf("granted on a vault that doesn't exist yet: %s", g)
	}
	if len(r.Checks) != 1 || r.Checks[0].Type != "Microsoft.KeyVault/vaults" || r.Checks[0].Allowed[strings.ToLower(id)] != true {
		t.Errorf("checks %+v", r.Checks)
	}

	unk := rc("azurerm_key_vault_access_policy", "azurerm_key_vault_access_policy.p", []string{"create"}, nil, after)
	unk.Change.AfterUnknown = map[string]any{"object_id": true}
	if r := Map(plan(t, unk), Target{sub}); len(r.Problems) == 0 {
		t.Error("unknown object_id accepted")
	}
	bad := policy("not-a-guid")
	bad["key_vault_id"] = id
	if r := Map(plan(t, rc("azurerm_key_vault_access_policy", "azurerm_key_vault_access_policy.p", []string{"create"}, nil, bad)), Target{sub}); len(r.Problems) == 0 {
		t.Error("bad object_id accepted")
	}
}

func storage(actions []string, before map[string]any) tfplan.ResourceChange {
	after := map[string]any{"name": "s", "resource_group_name": "app", "location": "uksouth"}
	if before != nil {
		after["id"] = before["id"]
	}
	return rc("azurerm_storage_account", "azurerm_storage_account.s", actions, before, after)
}

func TestStorageAccountNeedsDataPlaneOff(t *testing.T) {
	r := Map(plan(t, storage([]string{"create"}, nil)), Target{sub})
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Reason, "data_plane_available") || len(r.Grants) != 0 {
		t.Errorf("got %v / %v", r.Problems, r.Grants)
	}
	r = Map(features(plan(t, storage([]string{"create"}, nil)), noDataPlane), Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	if g := grants(r); g != `[{"Scope":"`+rg+`","Actions":["Microsoft.Storage/storageAccounts/write"]}]` {
		t.Errorf("grants %s", g)
	}
	if len(r.Checks) != 1 || r.Checks[0].Type != "Microsoft.Storage/storageAccounts" {
		t.Errorf("checks %+v", r.Checks)
	}
}

// keyRef makes the configuration refer to the account's key.
func keyRef(p *tfplan.Plan) *tfplan.Plan {
	p.Configuration.RootModule.Resources = append(p.Configuration.RootModule.Resources, tfplan.ConfigResource{
		Address: "azurerm_linux_function_app.f",
		Expressions: map[string]json.RawMessage{"storage_account_access_key": json.RawMessage(
			`{"references":["azurerm_storage_account.s.primary_access_key","azurerm_storage_account.s"]}`)},
	})
	return p
}

func TestStorageKeysOnlyWhenUsedAndExact(t *testing.T) {
	id := rg + "/providers/Microsoft.Storage/storageAccounts/s"
	up := storage([]string{"update"}, map[string]any{"id": id, "name": "s", "resource_group_name": "app"})
	if g := grants(Map(features(plan(t, up), noDataPlane), Target{sub})); strings.Contains(g, "listKeys") {
		t.Errorf("listKeys granted though nothing uses the keys: %s", g)
	}
	up = storage([]string{"update"}, map[string]any{"id": id, "name": "s", "resource_group_name": "app"})
	r := Map(keyRef(features(plan(t, up), noDataPlane)), Target{sub})
	if g := grants(r); !strings.Contains(g, `{"Scope":"`+id+`","Actions":["Microsoft.Storage/storageAccounts/listKeys/action"]}`) {
		t.Errorf("grants %s", g)
	}
	r = Map(keyRef(features(plan(t, storage([]string{"create"}, nil)), noDataPlane)), Target{sub})
	if len(r.Problems) == 0 || strings.Contains(grants(r), "listKeys") {
		t.Errorf("new account's keys: got %v / %s", r.Problems, grants(r))
	}
}

func TestStorageDataPlaneBlocksRefused(t *testing.T) {
	c := storage([]string{"create"}, nil)
	c.Change.After["static_website"] = []any{map[string]any{"index_document": "i"}}
	if r := Map(features(plan(t, c), noDataPlane), Target{sub}); len(r.Problems) == 0 {
		t.Error("static_website accepted")
	}
	c = storage([]string{"create"}, nil)
	c.Change.After["blob_properties"] = []any{map[string]any{"versioning_enabled": true}}
	p := features(plan(t, c), noDataPlane)
	if g := grants(Map(p, Target{sub})); strings.Contains(g, "blobServices/write") {
		t.Errorf("blob service write granted though the configuration doesn't set it: %s", g)
	}
	p.Configuration.RootModule.Resources = []tfplan.ConfigResource{{Address: "azurerm_storage_account.s",
		Expressions: map[string]json.RawMessage{"blob_properties": json.RawMessage(`[{"versioning_enabled":{"constant_value":true}}]`)}}}
	if g := grants(Map(p, Target{sub})); !strings.Contains(g, "blobServices/write") || strings.Contains(g, "fileServices") {
		t.Errorf("grants %s", g)
	}
}

// A dynamic identity block hides the reference from the configuration:
// the unknown value alone must refuse it.
func TestUnknownIdentityIsRefused(t *testing.T) {
	c := rc("azurerm_storage_account", "azurerm_storage_account.s", []string{"update"},
		map[string]any{"id": rg + "/providers/Microsoft.Storage/storageAccounts/s", "name": "s", "resource_group_name": "app"},
		map[string]any{"name": "s", "resource_group_name": "app", "identity": []any{map[string]any{"type": "UserAssigned"}}})
	c.Change.AfterUnknown = map[string]any{"identity": []any{map[string]any{"identity_ids": true}}}
	r := Map(features(plan(t, c), noDataPlane), Target{sub})
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Reason, "identity_ids") {
		t.Errorf("got %v", r.Problems)
	}
	// principal_id of a new identity is not an identity reference.
	c.Change.AfterUnknown = map[string]any{"identity": []any{map[string]any{"principal_id": true}}}
	if r := Map(features(plan(t, c), noDataPlane), Target{sub}); len(r.Problems) != 0 {
		t.Errorf("got %v", r.Problems)
	}
}

func TestNewIdentityUseIsRefused(t *testing.T) {
	uai := rc("azurerm_user_assigned_identity", "azurerm_user_assigned_identity.i", []string{"create"}, nil,
		map[string]any{"name": "i", "resource_group_name": "app"})
	df := rc("azurerm_data_factory", "azurerm_data_factory.r", []string{"create"}, nil,
		map[string]any{"name": "r", "resource_group_name": "app",
			"identity": []any{map[string]any{"type": "UserAssigned", "identity_ids": []any{rg + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/i"}}}})
	r := Map(plan(t, uai, df), Target{sub})
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Reason, "apply the identity first") {
		t.Errorf("got %v", r.Problems)
	}
	if strings.Contains(grants(r), "assign") {
		t.Errorf("grants %s", grants(r))
	}
	other := "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/x/providers/Microsoft.ManagedIdentity/userAssignedIdentities/i"
	df.Change.After["identity"] = []any{map[string]any{"type": "UserAssigned", "identity_ids": []any{other}}}
	if r := Map(plan(t, df), Target{sub}); len(r.Problems) != 1 {
		t.Errorf("identity in another subscription: got %v", r.Problems)
	}
}

func TestVaultExistingAndSettings(t *testing.T) {
	id := rg + "/providers/Microsoft.KeyVault/vaults/v"
	base := func() map[string]any {
		return map[string]any{"id": id, "name": "v", "resource_group_name": "app", "location": "uksouth", "tenant_id": tenant,
			"public_network_access_enabled": false}
	}
	upd := Map(plan(t, rc("azurerm_key_vault", "azurerm_key_vault.v", []string{"update"}, base(), base())), Target{sub})
	if len(upd.Vaults) != 1 || !upd.Vaults[0].Existing || upd.Vaults[0].Settings["publicNetworkAccess"] != "Disabled" {
		t.Errorf("update: %+v", upd.Vaults)
	}
	cr := Map(plan(t, rc("azurerm_key_vault", "azurerm_key_vault.v", []string{"create"}, nil, base())), Target{sub})
	if len(cr.Vaults) != 1 || cr.Vaults[0].Existing || !cr.Vaults[0].Created {
		t.Errorf("create: %+v", cr.Vaults)
	}
}

// A vault created and another deleted in the same group: the one being
// deleted may not count as already there, or a recovery could hide as it.
func TestGroupCheckLeavesOutDeletedVaults(t *testing.T) {
	gone := rg + "/providers/Microsoft.KeyVault/vaults/old"
	p := plan(t,
		rc("azurerm_key_vault", "azurerm_key_vault.v", []string{"create"}, nil,
			map[string]any{"name": "v", "resource_group_name": "app", "location": "uksouth", "tenant_id": tenant}),
		rc("azurerm_key_vault", "azurerm_key_vault.old", []string{"delete"},
			map[string]any{"id": gone, "name": "old", "resource_group_name": "app", "location": "uksouth", "tenant_id": tenant}, nil))
	r := Map(p, Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	for _, c := range r.Checks {
		for a := range c.Allowed {
			if strings.EqualFold(a, gone) {
				t.Errorf("deleted vault allowed in %+v", c)
			}
		}
	}
}

func TestStorageAccountRecorded(t *testing.T) {
	after := map[string]any{"name": "s", "resource_group_name": "app", "location": "uksouth",
		"shared_access_key_enabled": false, "allow_nested_items_to_be_public": false}
	r := Map(features(plan(t, rc("azurerm_storage_account", "azurerm_storage_account.s", []string{"create"}, nil, after)), noDataPlane), Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	if len(r.Accounts) != 1 || r.Accounts[0].Settings["allowSharedKeyAccess"] != "false" || r.Accounts[0].Settings["allowBlobPublicAccess"] != "false" {
		t.Errorf("accounts %+v", r.Accounts)
	}
}
