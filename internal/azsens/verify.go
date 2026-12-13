package azsens

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/geek0ps/asplanned/internal/azmap"
	"github.com/geek0ps/asplanned/internal/azrun"
	"github.com/geek0ps/asplanned/internal/tfplan"
)

const (
	vaultAPI   = "2023-07-01"
	storageAPI = "2023-05-01"
)

// Snapshot is the access-related state asplanned compares before and after
// a run.
type Snapshot struct {
	// Assignments: every role assignment at, above or below each planned
	// role assignment scope, by lower-case ID.
	Assignments map[string]azrun.Assignment
	// Gone: scopes that no longer exist (their resource was deleted).
	Gone []string
	// Vaults: each planned vault, nil if it doesn't exist.
	Vaults map[string]*VaultState
	// Accounts: each planned storage account's access settings, nil if it
	// doesn't exist.
	Accounts map[string]map[string]string
	// InGroups: for each "type group" the plan creates in, the lower-case
	// IDs of the resources of that type there.
	InGroups map[string]map[string]bool
}

// VaultState is the part of a Key Vault that says who can reach its data.
type VaultState struct {
	RBAC     bool
	Policies map[string]azmap.AccessPolicy
	Settings map[string]string
}

// Settings compared after the run, by ARM property path (under
// properties). azmap records the plan's values for them.
var (
	vaultSettings   = []string{"enabledForDeployment", "enabledForTemplateDeployment", "enabledForDiskEncryption", "publicNetworkAccess", "networkAcls.defaultAction"}
	accountSettings = []string{"allowBlobPublicAccess", "allowSharedKeyAccess", "publicNetworkAccess", "networkAcls.defaultAction", "isLocalUserEnabled", "isSftpEnabled", "azureFilesIdentityBasedAuthentication.defaultSharePermission"}
)

// readSettings reads properties.<path> for each path, as strings.
func readSettings(raw json.RawMessage, paths []string) map[string]string {
	var doc struct {
		Properties map[string]any `json:"properties"`
	}
	out := map[string]string{}
	if json.Unmarshal(raw, &doc) != nil {
		return out
	}
	for _, p := range paths {
		var v any = doc.Properties
		for _, k := range strings.Split(p, ".") {
			m, _ := v.(map[string]any)
			v = m[k]
		}
		if v != nil {
			out[p] = fmt.Sprint(v)
		}
	}
	return out
}

type vaultJSON struct {
	Properties struct {
		EnableRbacAuthorization bool `json:"enableRbacAuthorization"`
		AccessPolicies          []struct {
			TenantID      string `json:"tenantId"`
			ObjectID      string `json:"objectId"`
			ApplicationID string `json:"applicationId"`
			Permissions   struct {
				Keys         []string `json:"keys"`
				Secrets      []string `json:"secrets"`
				Certificates []string `json:"certificates"`
				Storage      []string `json:"storage"`
			} `json:"permissions"`
		} `json:"accessPolicies"`
	} `json:"properties"`
}

// Take reads the state the checked plan can change, as the granter.
func Take(ctx context.Context, api API, chk *Checked) (*Snapshot, error) {
	s := &Snapshot{Assignments: map[string]azrun.Assignment{}, Vaults: map[string]*VaultState{},
		Accounts: map[string]map[string]string{}, InGroups: map[string]map[string]bool{}}
	seen := map[string]bool{}
	for _, ra := range chk.RoleAssignments {
		k := strings.ToLower(ra.Scope)
		if seen[k] {
			continue
		}
		seen[k] = true
		list, err := api.Assignments(ctx, ra.Scope)
		if err != nil {
			if errors.Is(err, azrun.ErrNotFound) {
				s.Gone = append(s.Gone, ra.Scope)
				continue
			}
			return nil, fmt.Errorf("listing role assignments at %s: %w", ra.Scope, err)
		}
		for _, a := range list {
			s.Assignments[strings.ToLower(a.ID)] = a
		}
	}
	for _, v := range chk.Vaults {
		var raw json.RawMessage
		code, err := api.Get(ctx, v.ID+"?api-version="+vaultAPI, &raw)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", v.ID, err)
		}
		if code == http.StatusNotFound {
			s.Vaults[strings.ToLower(v.ID)] = nil
			continue
		}
		var vj vaultJSON
		if err := json.Unmarshal(raw, &vj); err != nil {
			return nil, fmt.Errorf("reading %s: %w", v.ID, err)
		}
		st := &VaultState{RBAC: vj.Properties.EnableRbacAuthorization, Policies: map[string]azmap.AccessPolicy{},
			Settings: readSettings(raw, vaultSettings)}
		for _, p := range vj.Properties.AccessPolicies {
			ap := azmap.AccessPolicy{TenantID: p.TenantID, ObjectID: p.ObjectID, ApplicationID: p.ApplicationID,
				Keys: p.Permissions.Keys, Secrets: p.Permissions.Secrets, Certificates: p.Permissions.Certificates, Storage: p.Permissions.Storage}
			st.Policies[ap.Key()] = ap
		}
		s.Vaults[strings.ToLower(v.ID)] = st
	}
	for _, a := range chk.Accounts {
		var raw json.RawMessage
		code, err := api.Get(ctx, a.ID+"?api-version="+storageAPI, &raw)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", a.ID, err)
		}
		if code == http.StatusNotFound {
			s.Accounts[strings.ToLower(a.ID)] = nil
			continue
		}
		s.Accounts[strings.ToLower(a.ID)] = readSettings(raw, accountSettings)
	}
	for typ, groups := range chk.Groups {
		v := vaultAPI
		if typ == storageType {
			v = storageAPI
		}
		ns, rest, _ := strings.Cut(typ, "/")
		for _, g := range groups {
			var list struct {
				Value []struct {
					ID string `json:"id"`
				} `json:"value"`
				NextLink string `json:"nextLink"`
			}
			code, err := api.Get(ctx, g+"/providers/"+ns+"/"+rest+"?api-version="+v, &list)
			if err != nil || code == http.StatusNotFound {
				return nil, fmt.Errorf("listing %s in %s: %v (status %d)", typ, g, err, code)
			}
			if list.NextLink != "" {
				return nil, fmt.Errorf("listing %s in %s: more than one page", typ, g)
			}
			ids := map[string]bool{}
			for _, r := range list.Value {
				ids[strings.ToLower(r.ID)] = true
			}
			s.InGroups[typ+" "+strings.ToLower(g)] = ids
		}
	}
	return s, nil
}

// compareSettings reports settings that changed to something the plan
// doesn't set. before is nil for a resource the run created.
func compareSettings(id string, before, after, planned map[string]string) []string {
	var out []string
	var keys []string
	for k := range after {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a := after[k]
		if before != nil && strings.EqualFold(before[k], a) {
			continue
		}
		p, ok := planned[k]
		if before == nil && !ok {
			continue // a default the plan leaves alone
		}
		if !strings.EqualFold(p, a) {
			out = append(out, fmt.Sprintf("%s: %s is %s, which the plan doesn't set", id, k, a))
		}
	}
	return out
}

func guidOf(id string) string { return strings.ToLower(id[strings.LastIndex(id, "/")+1:]) }

func sameAssignment(a, b azrun.Assignment) bool {
	return strings.EqualFold(a.Scope, b.Scope) && guidOf(a.RoleDefinitionID) == guidOf(b.RoleDefinitionID) &&
		strings.EqualFold(a.PrincipalID, b.PrincipalID) && strings.TrimSpace(a.Condition) == strings.TrimSpace(b.Condition) &&
		(a.Condition == "" || b.ConditionVersion == "" || a.ConditionVersion == b.ConditionVersion)
}

func describe(a azrun.Assignment) string {
	s := fmt.Sprintf("%s (role %s, principal %s, scope %s", a.ID, guidOf(a.RoleDefinitionID), a.PrincipalID, a.Scope)
	if a.Condition != "" {
		s += ", with a condition"
	}
	return s + ")"
}

// Verify compares the state before and after a run with what the plan
// allows. ours are asplanned's own temporary assignment IDs. Each finding
// is a change the plan didn't contain.
func Verify(before, after *Snapshot, chk *Checked, ours []string, o Options) []string {
	var out []string
	skip := map[string]bool{}
	for _, id := range ours {
		skip[strings.ToLower(id)] = true
	}
	creates := map[int]bool{}
	gone := func(id string) bool {
		for _, g := range after.Gone {
			if strings.HasPrefix(strings.ToLower(id), strings.ToLower(g)+"/") {
				return true
			}
		}
		return false
	}

	// The run can only write role assignments where it holds the
	// conditioned grant: at a planned scope or below it. Changes above
	// (another run's grant on the subscription, say) are someone else's;
	// the apply identity's own assignments are checked separately.
	covered := func(a azrun.Assignment) bool {
		s := strings.ToLower(a.Scope)
		for _, ra := range chk.RoleAssignments {
			p := strings.ToLower(strings.TrimSuffix(ra.Scope, "/"))
			if s == p || strings.HasPrefix(s, p+"/") {
				return true
			}
		}
		return false
	}
	var ids []string
	for id := range after.Assignments {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		a := after.Assignments[id]
		if skip[id] || !covered(a) {
			continue
		}
		if b, ok := before.Assignments[id]; ok {
			if !sameAssignment(a, b) {
				out = append(out, "role assignment changed: "+describe(b)+" is now "+describe(a))
			}
			continue
		}
		matched := false
		for i, ra := range chk.RoleAssignments {
			if creates[i] || ra.Op != tfplan.OpCreate {
				continue
			}
			want := azrun.Assignment{Scope: ra.Scope, RoleDefinitionID: ra.RoleDefinition, PrincipalID: ra.Principal, Condition: ra.Condition}
			if sameAssignment(a, want) && (ra.ID == "" || strings.EqualFold(ra.ID, a.ID)) {
				creates[i] = true
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, "role assignment not in the plan: "+describe(a))
		}
		if strings.EqualFold(a.PrincipalID, o.ApplyPrincipal) {
			out = append(out, "role assignment to the apply identity itself: "+describe(a))
		}
	}
	ids = ids[:0]
	for id := range before.Assignments {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if _, ok := after.Assignments[id]; ok || skip[id] || gone(id) || !covered(before.Assignments[id]) {
			continue
		}
		planned := false
		for _, ra := range chk.RoleAssignments {
			if ra.Op == tfplan.OpDelete && strings.EqualFold(ra.ID, id) {
				planned = true
			}
		}
		if !planned {
			out = append(out, "role assignment removed but not in the plan: "+describe(before.Assignments[id]))
		}
	}

	for _, v := range chk.Vaults {
		k := strings.ToLower(v.ID)
		b, a := before.Vaults[k], after.Vaults[k]
		if a == nil {
			continue // deleted, or never created: nobody can reach its data
		}
		if b == nil {
			b = &VaultState{RBAC: a.RBAC, Policies: map[string]azmap.AccessPolicy{}}
			if v.RBAC != nil {
				b.RBAC = *v.RBAC
			}
		}
		if a.RBAC != b.RBAC && (v.RBAC == nil || *v.RBAC != a.RBAC || !a.RBAC) {
			out = append(out, fmt.Sprintf("%s: enableRbacAuthorization changed from %t to %t, which the plan doesn't contain", v.ID, b.RBAC, a.RBAC))
		}
		var keys []string
		for key := range a.Policies {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			ap := a.Policies[key]
			if strings.EqualFold(ap.ObjectID, o.ApplyPrincipal) || (o.ApplyClientID != "" && strings.EqualFold(ap.ApplicationID, o.ApplyClientID)) {
				out = append(out, fmt.Sprintf("%s: an access policy gives the apply identity access (%s)", v.ID, ap.Perms()))
			}
			if old, ok := b.Policies[key]; ok && old.Perms() == ap.Perms() {
				continue
			}
			if want, ok := v.Allowed[key]; ok && want.Perms() == ap.Perms() {
				continue
			}
			out = append(out, fmt.Sprintf("%s: access policy for object %s not in the plan (%s)", v.ID, ap.ObjectID, ap.Perms()))
		}
		keys = keys[:0]
		for key := range b.Policies {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if _, ok := a.Policies[key]; !ok && !v.Removable[key] {
				out = append(out, fmt.Sprintf("%s: access policy for object %s removed but not in the plan", v.ID, b.Policies[key].ObjectID))
			}
		}
	}
	for _, v := range chk.Vaults {
		k := strings.ToLower(v.ID)
		if a := after.Vaults[k]; a != nil {
			var b map[string]string
			if bs := before.Vaults[k]; bs != nil {
				b = bs.Settings
			}
			out = append(out, compareSettings(v.ID, b, a.Settings, v.Settings)...)
		}
	}
	for _, acc := range chk.Accounts {
		k := strings.ToLower(acc.ID)
		if a := after.Accounts[k]; a != nil {
			out = append(out, compareSettings(acc.ID, before.Accounts[k], a, acc.Settings)...)
		}
	}
	planned := map[string]bool{}
	for _, v := range chk.Vaults {
		planned[strings.ToLower(v.ID)] = true
	}
	for _, a := range chk.Accounts {
		planned[strings.ToLower(a.ID)] = true
	}
	var gk []string
	for k := range after.InGroups {
		gk = append(gk, k)
	}
	sort.Strings(gk)
	for _, k := range gk {
		var ids []string
		for id := range after.InGroups[k] {
			if !before.InGroups[k][id] && !planned[id] {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		for _, id := range ids {
			out = append(out, "a new resource not in the plan: "+id)
		}
	}
	return out
}
