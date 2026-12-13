package azsens

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/azmap"
	"github.com/geek0ps/asplanned/internal/azrun"
	"github.com/geek0ps/asplanned/internal/tfplan"
)

const (
	sub     = "00000000-0000-0000-0000-000000000001"
	rg      = "/subscriptions/" + sub + "/resourceGroups/app"
	apply   = "aaaaaaaa-0000-0000-0000-000000000001"
	target  = "bbbbbbbb-0000-0000-0000-000000000002"
	reader  = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
	owner   = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
	custom  = "cccccccc-0000-0000-0000-000000000003"
	contrib = "b24988ac-6180-42dd-9ccc-ca2a7e6c4a8a"
	tenant  = "99999999-8888-7777-6666-555555555555"
)

// fake answers GETs from a map of path prefixes to JSON bodies.
type fake struct {
	get     map[string]string
	assigns map[string][]azrun.Assignment
	paths   []string
}

func (f *fake) Get(_ context.Context, path string, out any) (int, error) {
	f.paths = append(f.paths, path)
	for k, v := range f.get {
		if strings.HasPrefix(path, k) {
			return 200, json.Unmarshal([]byte(v), out)
		}
	}
	return http.StatusNotFound, nil
}

func (f *fake) Assignments(_ context.Context, scope string) ([]azrun.Assignment, error) {
	return f.assigns[strings.ToLower(scope)], nil
}

func role(guid, name string, actions, notActions []string) string {
	b, _ := json.Marshal(map[string]any{"id": "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleDefinitions/" + guid, "name": guid,
		"properties": map[string]any{"roleName": name, "permissions": []any{map[string]any{"actions": actions, "notActions": notActions}}}})
	return string(b)
}

func defs() *fake {
	p := "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleDefinitions/"
	return &fake{get: map[string]string{
		p + reader:  role(reader, "Reader", []string{"*/read"}, nil),
		p + owner:   role(owner, "Owner", []string{"*"}, nil),
		p + contrib: role(contrib, "Contributor", []string{"*"}, []string{"Microsoft.Authorization/*/Delete", "Microsoft.Authorization/*/Write", "Microsoft.Authorization/elevateAccess/Action"}),
		p + custom:  role(custom, "my-role", []string{"Microsoft.Storage/*", "Microsoft.Authorization/locks/*"}, nil),
		rg + "/providers/Microsoft.Authorization/roleDefinitions?$filter=": `{"value":[` + role(reader, "Reader", []string{"*/read"}, nil) + `]}`,
	}}
}

func ra(op tfplan.Op, roleID, principal string) azmap.RoleAssignment {
	return azmap.RoleAssignment{Address: "azurerm_role_assignment.a", Op: op, Scope: rg, RoleDefinition: roleID, Principal: principal}
}

func opts() Options {
	return Options{Subscription: sub, ApplyPrincipal: apply, ApplyClientID: "dddddddd-0000-0000-0000-000000000004"}
}

func TestVetRefusesPrivilegedAndSelf(t *testing.T) {
	for name, c := range map[string]azmap.RoleAssignment{
		"owner":          ra(tfplan.OpCreate, owner, target),
		"authz wildcard": ra(tfplan.OpCreate, custom, target),
		"self":           ra(tfplan.OpCreate, reader, apply),
		"self delete":    ra(tfplan.OpDelete, reader, apply),
		"missing role":   ra(tfplan.OpCreate, "eeeeeeee-0000-0000-0000-000000000005", target),
	} {
		chk, problems, err := Vet(context.Background(), defs(), azmap.Result{RoleAssignments: []azmap.RoleAssignment{c}}, opts())
		if err != nil || len(problems) != 1 || chk != nil {
			t.Errorf("%s: got %v / %v / %v", name, chk, problems, err)
		}
	}
	// Contributor excludes Microsoft.Authorization writes: allowed.
	if _, problems, _ := Vet(context.Background(), defs(), azmap.Result{RoleAssignments: []azmap.RoleAssignment{ra(tfplan.OpCreate, contrib, target)}}, opts()); len(problems) != 0 {
		t.Errorf("contributor: %v", problems)
	}
	o := opts()
	o.AllowPrivileged = true
	if _, problems, _ := Vet(context.Background(), defs(), azmap.Result{RoleAssignments: []azmap.RoleAssignment{ra(tfplan.OpCreate, owner, target)}}, o); len(problems) != 0 {
		t.Errorf("owner with the flag: %v", problems)
	}
	// Even with the flag, never to the apply identity.
	if _, problems, _ := Vet(context.Background(), defs(), azmap.Result{RoleAssignments: []azmap.RoleAssignment{ra(tfplan.OpCreate, owner, apply)}}, o); len(problems) != 1 {
		t.Errorf("owner to self with the flag: %v", problems)
	}
}

func TestVetRefusesAsplannedRoles(t *testing.T) {
	f := defs()
	f.get["/subscriptions/"+sub+"/providers/Microsoft.Authorization/roleDefinitions/"+custom] = role(custom, "asplanned-run-0", []string{"Microsoft.Network/*/read"}, nil)
	if _, problems, _ := Vet(context.Background(), f, azmap.Result{RoleAssignments: []azmap.RoleAssignment{ra(tfplan.OpCreate, custom, target)}}, opts()); len(problems) != 1 {
		t.Errorf("got %v", problems)
	}
}

func TestVetResolvesNameAndBuildsCondition(t *testing.T) {
	c := ra(tfplan.OpCreate, "", target)
	c.RoleName = "Reader"
	d := ra(tfplan.OpDelete, contrib, target)
	f := defs()
	chk, problems, err := Vet(context.Background(), f, azmap.Result{RoleAssignments: []azmap.RoleAssignment{c, d}}, opts())
	if err != nil || len(problems) > 0 {
		t.Fatal(err, problems)
	}
	if chk.RoleAssignments[0].RoleDefinition != reader {
		t.Errorf("resolved %+v", chk.RoleAssignments[0])
	}
	if !strings.Contains(strings.Join(f.paths, " "), "%27Reader%27") {
		t.Errorf("name not escaped in %v", f.paths)
	}
	if len(chk.Conditionals) != 1 {
		t.Fatalf("got %+v", chk.Conditionals)
	}
	cg := chk.Conditionals[0]
	want := "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR ((@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {" + reader +
		"} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {" + target + "}))) AND " +
		"((!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})) OR ((@Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {" + contrib +
		"} AND @Resource[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {" + target + "})))"
	if cg.Condition != want || cg.Scope != rg {
		t.Errorf("condition\n%s\nwant\n%s", cg.Condition, want)
	}
	if strings.Join(cg.Actions, ",") != "Microsoft.Authorization/roleAssignments/delete,Microsoft.Authorization/roleAssignments/read,Microsoft.Authorization/roleAssignments/write,Microsoft.Authorization/roleDefinitions/read" {
		t.Errorf("actions %v", cg.Actions)
	}
}

// Two planned pairs at one scope: the condition allows each pair, not
// every combination of their roles and principals.
func TestConditionKeepsPairsTogether(t *testing.T) {
	other := "ffffffff-0000-0000-0000-000000000006"
	cg := Conditionals([]azmap.RoleAssignment{ra(tfplan.OpCreate, reader, target), ra(tfplan.OpCreate, contrib, other)})[0]
	for _, want := range []string{
		"GuidEquals {" + reader + "} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {" + target + "})",
		"GuidEquals {" + contrib + "} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {" + other + "})",
	} {
		if !strings.Contains(cg.Condition, want) {
			t.Errorf("missing %s in %s", want, cg.Condition)
		}
	}
	if strings.Contains(cg.Actions[len(cg.Actions)-1], "delete") || strings.Contains(strings.Join(cg.Actions, ","), "delete") {
		t.Errorf("delete granted with no planned delete: %v", cg.Actions)
	}
}

func assignment(id, roleGUID, principal string) azrun.Assignment {
	return azrun.Assignment{ID: rg + "/providers/Microsoft.Authorization/roleAssignments/" + id, Scope: rg,
		RoleDefinitionID: "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleDefinitions/" + roleGUID, PrincipalID: principal}
}

func snap(as ...azrun.Assignment) *Snapshot {
	s := &Snapshot{Assignments: map[string]azrun.Assignment{}}
	for _, a := range as {
		s.Assignments[strings.ToLower(a.ID)] = a
	}
	return s
}

func TestVerifyRoleAssignments(t *testing.T) {
	existing := assignment("11111111-0000-0000-0000-000000000000", contrib, "12121212-0000-0000-0000-000000000000")
	ours := assignment("22222222-0000-0000-0000-000000000000", custom, apply)
	planned := assignment("33333333-0000-0000-0000-000000000000", reader, target)
	chk := &Checked{RoleAssignments: []azmap.RoleAssignment{ra(tfplan.OpCreate, reader, target)}}
	before := snap(existing, ours)

	if f := Verify(before, snap(existing, ours, planned), chk, []string{ours.ID}, opts()); len(f) != 0 {
		t.Errorf("planned change flagged: %v", f)
	}
	// The planned pair twice: only one was planned.
	twice := assignment("44444444-0000-0000-0000-000000000000", reader, target)
	if f := Verify(before, snap(existing, ours, planned, twice), chk, []string{ours.ID}, opts()); len(f) != 1 {
		t.Errorf("second copy: %v", f)
	}
	// The planned pair at a child scope.
	child := planned
	child.Scope = rg + "/providers/Microsoft.Storage/storageAccounts/s"
	child.ID = child.Scope + "/providers/Microsoft.Authorization/roleAssignments/33333333-0000-0000-0000-000000000000"
	if f := Verify(before, snap(existing, ours, child), chk, []string{ours.ID}, opts()); len(f) != 1 {
		t.Errorf("child scope: %v", f)
	}
	// The planned pair without the planned condition.
	chk2 := &Checked{RoleAssignments: []azmap.RoleAssignment{ra(tfplan.OpCreate, reader, target)}}
	chk2.RoleAssignments[0].Condition = "@Resource[x] StringEquals 'y'"
	if f := Verify(before, snap(existing, ours, planned), chk2, []string{ours.ID}, opts()); len(f) != 1 {
		t.Errorf("dropped condition: %v", f)
	}
	// Unplanned removal and change of an existing assignment.
	if f := Verify(before, snap(ours), chk, []string{ours.ID}, opts()); len(f) != 1 || !strings.Contains(f[0], "removed") {
		t.Errorf("removal: %v", f)
	}
	changed := existing
	changed.Condition = ""
	changed.PrincipalID = target
	if f := Verify(before, snap(changed, ours), chk, []string{ours.ID}, opts()); len(f) != 1 || !strings.Contains(f[0], "changed") {
		t.Errorf("change: %v", f)
	}
	// Self-assignment shows twice: unplanned and to the apply identity.
	self := assignment("55555555-0000-0000-0000-000000000000", reader, apply)
	if f := Verify(before, snap(existing, ours, self), chk, []string{ours.ID}, opts()); len(f) != 2 {
		t.Errorf("self: %v", f)
	}
	// Above the planned scope: not something this run could write.
	above := assignment("66666666-0000-0000-0000-000000000000", reader, "77777777-0000-0000-0000-000000000000")
	above.Scope = "/subscriptions/" + sub
	above.ID = above.Scope + "/providers/Microsoft.Authorization/roleAssignments/66666666-0000-0000-0000-000000000000"
	if f := Verify(before, snap(existing, ours, above), chk, []string{ours.ID}, opts()); len(f) != 0 {
		t.Errorf("above the scope: %v", f)
	}
	// A planned delete.
	del := &Checked{RoleAssignments: []azmap.RoleAssignment{{Op: tfplan.OpDelete, ID: existing.ID, Scope: rg, RoleDefinition: contrib, Principal: existing.PrincipalID}}}
	if f := Verify(before, snap(ours), del, []string{ours.ID}, opts()); len(f) != 0 {
		t.Errorf("planned delete: %v", f)
	}
}

func TestVerifySettingsAndNewResources(t *testing.T) {
	id := rg + "/providers/Microsoft.Storage/storageAccounts/s"
	k := strings.ToLower(id)
	chk := &Checked{Accounts: []azmap.Account{{ID: id, Settings: map[string]string{"allowSharedKeyAccess": "false"}}}}
	with := func(set map[string]string, ids ...string) *Snapshot {
		s := snap()
		s.Accounts = map[string]map[string]string{k: set}
		s.InGroups = map[string]map[string]bool{"g": {}}
		for _, i := range ids {
			s.InGroups["g"][strings.ToLower(i)] = true
		}
		return s
	}
	before := with(map[string]string{"allowSharedKeyAccess": "true", "publicNetworkAccess": "Disabled"})
	if f := Verify(before, with(map[string]string{"allowSharedKeyAccess": "false", "publicNetworkAccess": "Disabled"}, id), chk, nil, opts()); len(f) != 0 {
		t.Errorf("planned setting: %v", f)
	}
	if f := Verify(before, with(map[string]string{"allowSharedKeyAccess": "false", "publicNetworkAccess": "Enabled"}), chk, nil, opts()); len(f) != 1 {
		t.Errorf("unplanned setting: %v", f)
	}
	other := rg + "/providers/Microsoft.Storage/storageAccounts/x"
	if f := Verify(before, with(map[string]string{"allowSharedKeyAccess": "false", "publicNetworkAccess": "Disabled"}, id, other), chk, nil, opts()); len(f) != 1 || !strings.Contains(f[0], "new resource") {
		t.Errorf("unplanned resource: %v", f)
	}
}
