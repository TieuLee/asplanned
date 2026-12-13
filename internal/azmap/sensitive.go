package azmap

// Sensitive types: role assignments, Key Vaults and their access policies,
// storage accounts, and the use of user-assigned managed identities. The
// generic table refuses them because each can give someone access the plan
// doesn't show. They are mapped by hand here, and each comes with what
// asplanned must check with Azure before the run (Checks, the role
// assignments' role definitions) and after it (RoleAssignments,
// Vaults): see
// internal/azsens. Creates granted on a whole resource group go through
// Map's Checks: the group must hold no other resource of the type.

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

const (
	roleAssignmentType = "Microsoft.Authorization/roleAssignments"
	vaultType          = "Microsoft.KeyVault/vaults"
	storageType        = "Microsoft.Storage/storageAccounts"
	// AssignIdentity lets a resource use a user-assigned identity. Granted
	// only on exactly the identities the plan's resources refer to.
	AssignIdentity = identityType + "/assign/action"
)

// RoleAssignment is a planned azurerm_role_assignment create or delete.
// asplanned grants Microsoft.Authorization/roleAssignments/write (or delete)
// at Scope with an Azure ABAC condition that allows only this role
// definition for this principal, and checks the assignments at Scope after
// the run.
type RoleAssignment struct {
	Address string
	Op      tfplan.Op // OpCreate or OpDelete
	// ID is the assignment's full ID: the existing one for a delete, and for
	// a create only if the plan names it (otherwise the provider picks one).
	ID    string
	Scope string
	// RoleDefinition is the role definition's GUID. Empty when the plan
	// gives only RoleName: asplanned looks the name up at Scope before the
	// run.
	RoleDefinition string
	RoleName       string
	Principal      string // object ID
	PrincipalType  string
	Condition      string // the assignment's own ABAC condition, if any
	ConditionVer   string
}

// AccessPolicy is one Key Vault access policy.
type AccessPolicy struct {
	TenantID, ObjectID, ApplicationID    string
	Keys, Secrets, Certificates, Storage []string
}

// Key identifies the policy within a vault, as Azure does.
func (a AccessPolicy) Key() string {
	return strings.ToLower(a.TenantID + "/" + a.ObjectID + "/" + a.ApplicationID)
}

// Perms is the policy's permissions, normalised for comparison.
func (a AccessPolicy) Perms() string {
	f := func(l []string) string {
		c := make([]string, len(l))
		for i, s := range l {
			c[i] = strings.ToLower(s)
		}
		sort.Strings(c)
		return strings.Join(c, ",")
	}
	return "keys=" + f(a.Keys) + ";secrets=" + f(a.Secrets) + ";certificates=" + f(a.Certificates) + ";storage=" + f(a.Storage)
}

// Vault is a Key Vault the plan creates or changes, with the access policy
// changes the plan allows. asplanned compares the vault before and after the
// run and fails on any other change to who can reach its data.
type Vault struct {
	ID      string
	Created bool
	Deleted bool
	// Existing: the plan writes a vault that exists before the run (its
	// properties or access policies). Azure can't limit such a write to the
	// planned policies, so anything running as the apply identity could
	// give itself access to the vault's secrets for the length of the run.
	Existing bool
	// Settings are the planned values of the vault's other access settings
	// (ARM property paths), compared after the run.
	Settings map[string]string
	// RBAC is the planned enableRbacAuthorization when the plan writes the
	// vault itself.
	RBAC *bool
	// Allowed: for each policy key the plan sets, the permissions it sets.
	Allowed map[string]AccessPolicy
	// Removable: policy keys the plan removes.
	Removable map[string]bool
}

// Account is a storage account the plan creates, changes or deletes, with
// the planned values of its access settings (ARM property paths), compared
// after the run.
type Account struct {
	ID       string
	Created  bool
	Deleted  bool
	Settings map[string]string
}

// onOff turns a planned bool into Azure's Enabled/Disabled.
func onOff(v any) string {
	if b, ok := v.(bool); ok {
		if b {
			return "Enabled"
		}
		return "Disabled"
	}
	return ""
}

func boolStr(v any) string {
	if b, ok := v.(bool); ok {
		return fmt.Sprint(b)
	}
	return ""
}

// first returns key from the first element of a block list.
func first(vals map[string]any, block, key string) any {
	l, _ := vals[block].([]any)
	if len(l) == 0 {
		return nil
	}
	m, _ := l[0].(map[string]any)
	return m[key]
}

func str(v any) string { s, _ := v.(string); return s }

// settings keeps the known, non-empty values.
func settings(kv map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range kv {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

// vaultSettings and accountSettings are the settings asplanned compares
// after the run, by ARM property path: each can open a vault's or an
// account's data to more people.
func vaultSettings(after map[string]any) map[string]string {
	return settings(map[string]string{
		"enabledForDeployment":         boolStr(after["enabled_for_deployment"]),
		"enabledForTemplateDeployment": boolStr(after["enabled_for_template_deployment"]),
		"enabledForDiskEncryption":     boolStr(after["enabled_for_disk_encryption"]),
		"publicNetworkAccess":          onOff(after["public_network_access_enabled"]),
		"networkAcls.defaultAction":    str(first(after, "network_acls", "default_action")),
	})
}

func accountSettings(after map[string]any) map[string]string {
	return settings(map[string]string{
		"allowBlobPublicAccess":     boolStr(after["allow_nested_items_to_be_public"]),
		"allowSharedKeyAccess":      boolStr(after["shared_access_key_enabled"]),
		"publicNetworkAccess":       onOff(after["public_network_access_enabled"]),
		"networkAcls.defaultAction": str(first(after, "network_rules", "default_action")),
		"isLocalUserEnabled":        boolStr(after["local_user_enabled"]),
		"isSftpEnabled":             boolStr(after["sftp_enabled"]),
		"azureFilesIdentityBasedAuthentication.defaultSharePermission": str(first(after, "azure_files_authentication", "default_share_level_permission")),
	})
}

var guidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// IsGUID reports whether s is a GUID in its usual form.
func IsGUID(s string) bool { return guidRE.MatchString(s) }

// mapper carries Map's state into the sensitive handlers.
type mapper struct {
	p        *tfplan.Plan
	t        Target
	res      *Result
	created  map[string]bool
	groups   map[string]bool
	vaults   map[string]*Vault
	accounts map[string]*Account
	add      func(addr, scope string, actions ...string) bool
	problem  func(addr, format string, args ...any)
	setTier  func(addr string, tr Tier)
	scopeFor func(a armID) (armID, Tier)
	refs     func(rc tfplan.ResourceChange, a armID)
	check    func(addr string, scope armID, typ, reason string)
}

// sensitive maps the types handled here. Each handler is given every
// managed change of its type.
var sensitive = map[string]func(m *mapper, rc tfplan.ResourceChange){
	"azurerm_role_assignment":         (*mapper).roleAssignment,
	"azurerm_role_definition":         (*mapper).roleDefinition,
	"azurerm_key_vault":               (*mapper).keyVault,
	"azurerm_key_vault_access_policy": (*mapper).accessPolicy,
	"azurerm_storage_account":         (*mapper).storageAccount,
}

// SensitiveTypes lists the types mapped by hand, which Supported includes.
func SensitiveTypes() []string {
	var s []string
	for k := range sensitive {
		if k != "azurerm_role_definition" {
			s = append(s, k)
		}
	}
	sort.Strings(s)
	return s
}

// addExact grants actions the generic rules never grant, on a scope the
// handler has already checked. It still refuses anything outside the
// subscription and any wildcard.
func (m *mapper) addExact(addr, scope string, actions ...string) bool {
	for _, a := range actions {
		if strings.Contains(a, "*") {
			m.problem(addr, "asplanned never grants %s", a)
			return false
		}
	}
	if !strings.EqualFold(subscriptionOf(scope), m.t.Subscription) {
		m.problem(addr, "%s is outside subscription %s; asplanned only grants in the subscription it applies to", scope, m.t.Subscription)
		return false
	}
	m.res.Grants = append(m.res.Grants, Grant{Scope: scope, Actions: actions})
	if g, ok := groupOf(scope); ok {
		m.groups[g] = true
	}
	return true
}

// identityUse grants assign/action on exactly a user-assigned identity a
// planned resource refers to. Attaching an identity lets the resource act
// as it, so asplanned never grants this on a resource group: an identity
// created in the same plan has to be applied first.
func (m *mapper) identityUse(addr string, r armID) {
	if !strings.EqualFold(r.sub, m.t.Subscription) {
		m.problem(addr, "uses the managed identity %s in another subscription; asplanned can only grant %s in subscription %s", r, AssignIdentity, m.t.Subscription)
		return
	}
	if m.created[strings.ToLower(r.String())] {
		m.problem(addr, "uses the managed identity %s, which this plan creates; asplanned grants %s only on an identity that already exists, so apply the identity first", r, AssignIdentity)
		return
	}
	m.addExact(addr, r.String(), AssignIdentity)
}

// value reads a planned string: after for create and update, before for
// delete. A value that is unknown is an error; a missing one is "".
func value(rc tfplan.ResourceChange, op tfplan.Op, key string) (string, error) {
	if op != tfplan.OpDelete {
		if u, _ := rc.Change.AfterUnknown[key].(bool); u {
			return "", fmt.Errorf("%q is not known until apply, so asplanned can't check it; set it to a fixed value, or apply the resources it depends on first", key)
		}
	}
	src := rc.Change.After
	if op == tfplan.OpDelete {
		src = rc.Change.Before
	}
	s, _ := src[key].(string)
	return s, nil
}

// anyUnknown reports whether an attribute, or anything inside it, is unknown
// until apply.
func anyUnknown(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case []any:
		for _, e := range x {
			if anyUnknown(e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if anyUnknown(e) {
				return true
			}
		}
	}
	return false
}

// validScope checks a role assignment scope: the subscription itself, a
// resource group, or a resource in it. Management groups, other
// subscriptions and extension resources are refused.
func (m *mapper) validScope(scope string) (armID, bool, error) {
	if strings.EqualFold(scope, "/subscriptions/"+m.t.Subscription) {
		return armID{sub: m.t.Subscription}, true, nil
	}
	a, ok := parseID(scope)
	if !ok {
		return armID{}, false, fmt.Errorf("scope %q is not a subscription, resource group or resource asplanned can check", scope)
	}
	if !strings.EqualFold(a.sub, m.t.Subscription) {
		return armID{}, false, fmt.Errorf("scope %s is outside subscription %s", scope, m.t.Subscription)
	}
	return a, false, nil
}

const roleDefPrefix = "/providers/microsoft.authorization/roledefinitions/"

// roleGUID takes the GUID from a role definition ID, which azurerm accepts
// in subscription form or tenant form.
func (m *mapper) roleGUID(id string) (string, error) {
	l := strings.ToLower(id)
	rest, ok := strings.CutPrefix(l, "/subscriptions/"+strings.ToLower(m.t.Subscription)+roleDefPrefix)
	if !ok {
		rest, ok = strings.CutPrefix(l, roleDefPrefix)
	}
	if !ok || !IsGUID(rest) {
		return "", fmt.Errorf("role_definition_id %q is not a role definition in subscription %s", id, m.t.Subscription)
	}
	return rest, nil
}

func (m *mapper) roleAssignment(rc tfplan.ResourceChange) {
	addr := rc.Address
	fail := func(err error) { m.problem(addr, "%s", err) }
	for _, op := range rc.Change.Ops() {
		ra := RoleAssignment{Address: addr, Op: op}
		var err error
		// get reads a value that must be known; opt one the provider may
		// fill in at apply (an unknown one is "").
		get := func(k string) string {
			v, e := value(rc, op, k)
			if e != nil && err == nil {
				err = e
			}
			return v
		}
		opt := func(k string) string {
			v, _ := value(rc, op, k)
			return v
		}
		ra.Scope = get("scope")
		ra.Principal = strings.ToLower(get("principal_id"))
		ra.PrincipalType = opt("principal_type")
		ra.Condition = get("condition")
		ra.ConditionVer = opt("condition_version")
		rdID := opt("role_definition_id")
		rdName := opt("role_definition_name")
		name := opt("name")
		delegated := get("delegated_managed_identity_resource_id")
		if op == tfplan.OpUpdate {
			// Every argument forces a new assignment, so an in-place update
			// would be something the provider doesn't do.
			m.problem(addr, "azurerm_role_assignment can't be updated in place; asplanned only grants creates and deletes of role assignments")
			return
		}
		if err != nil {
			fail(err)
			return
		}
		if delegated != "" {
			m.problem(addr, "delegated_managed_identity_resource_id (cross-tenant delegation) is not supported")
			return
		}
		a, isSub, err := m.validScope(ra.Scope)
		if err != nil {
			fail(err)
			return
		}
		if !IsGUID(ra.Principal) {
			m.problem(addr, "principal_id %q is not an object ID", ra.Principal)
			return
		}
		switch {
		case rdID != "":
			if ra.RoleDefinition, err = m.roleGUID(rdID); err != nil {
				fail(err)
				return
			}
		case op == tfplan.OpCreate && rdName != "":
			if strings.ContainsAny(rdName, "'\"\\") || strings.IndexFunc(rdName, func(r rune) bool { return r < ' ' || r == 0x7f }) >= 0 {
				m.problem(addr, "role_definition_name %q has characters asplanned won't send in a query", rdName)
				return
			}
			ra.RoleName = rdName
		default:
			m.problem(addr, "the plan has no role definition for this assignment")
			return
		}
		if op == tfplan.OpCreate {
			if m.created[strings.ToLower(ra.Scope)] {
				m.problem(addr, "its scope %s is created in this plan; asplanned can only grant on a scope that exists, so apply it first", ra.Scope)
				return
			}
			if name != "" {
				if !IsGUID(name) {
					m.problem(addr, "name %q is not a GUID", name)
					return
				}
				ra.ID = strings.TrimSuffix(ra.Scope, "/") + "/providers/" + roleAssignmentType + "/" + strings.ToLower(name)
			}
		} else {
			id, _ := rc.Change.Before["id"].(string)
			prefix := strings.ToLower(ra.Scope + "/providers/" + roleAssignmentType + "/")
			if !strings.HasPrefix(strings.ToLower(id), prefix) || !IsGUID(id[len(prefix):]) {
				m.problem(addr, "%q is not a role assignment at its scope %s", id, ra.Scope)
				return
			}
			ra.ID = id
		}
		if !isSub {
			m.groups[a.groupID()] = true
		}
		m.res.RoleAssignments = append(m.res.RoleAssignments, ra)
		m.setTier(addr, TierExact)
	}
}

func (m *mapper) roleDefinition(rc tfplan.ResourceChange) {
	// A custom role is a set of actions that anyone with roleAssignments/
	// write anywhere in its assignable scopes can hand out, and an update
	// changes every existing assignment of it at once. Azure has no
	// condition that limits roleDefinitions/write to particular actions, so
	// a grant can't be bounded to the planned definition's content.
	m.problem(rc.Address, "azurerm_role_definition is not supported: Azure can't limit roleDefinitions/write to the planned actions, and a changed role changes every assignment of it; create custom roles outside asplanned")
}

// providerFeature reads features.<block>.<attr> from every azurerm provider
// configuration in the plan. It returns the constant values set, and
// whether any configuration leaves it unset or not constant.
func providerFeature(p *tfplan.Plan, block, attr string) (vals []any, unset bool) {
	if p.Configuration == nil {
		return nil, true
	}
	n := 0
	for _, pc := range p.Configuration.ProviderConfig {
		if !IsAzure(pc.FullName) && pc.Name != "azurerm" {
			continue
		}
		n++
		var feats []map[string]json.RawMessage
		if json.Unmarshal(pc.Expressions["features"], &feats) != nil || len(feats) == 0 {
			unset = true
			continue
		}
		var blocks []map[string]struct {
			ConstantValue any `json:"constant_value"`
		}
		if json.Unmarshal(feats[0][block], &blocks) != nil || len(blocks) == 0 {
			unset = true
			continue
		}
		e, ok := blocks[0][attr]
		if !ok || e.ConstantValue == nil {
			unset = true
			continue
		}
		vals = append(vals, e.ConstantValue)
	}
	if n == 0 {
		unset = true
	}
	return vals, unset
}

// featureFalse reports whether every azurerm provider configuration sets
// features.<block>.<attr> = false.
func featureFalse(p *tfplan.Plan, block, attr string) bool {
	vals, unset := providerFeature(p, block, attr)
	if unset {
		return false
	}
	for _, v := range vals {
		if b, ok := v.(bool); !ok || b {
			return false
		}
	}
	return true
}

// handTypes are the sensitive types whose IDs Map works out itself, for
// references to them and for knowing what a plan creates.
var handTypes = map[string]string{
	"azurerm_key_vault":       vaultType,
	"azurerm_storage_account": storageType,
}

// idType returns the type to build an azurerm type's ID with: the table's,
// or for a hand-mapped type the standard resource group template.
func idType(typ string) (azType, bool) {
	if arm, ok := handTypes[typ]; ok {
		ty := table.Types[typ]
		ty.ARM, ty.No, ty.Writes = arm, "", false
		if ty.ID == "" {
			ty.ID = "/subscriptions/{subscription}/resourceGroups/{resource_group_name}/providers/" + arm + "/{name}"
		}
		return ty, true
	}
	ty, ok := table.Types[typ]
	return ty, ok && ty.No == ""
}

// createOrExact handles the create, update and delete grants shared by the
// sensitive resource types: creates on the resource group, which must have
// no other resource of the type; updates and deletes exactly.
func (m *mapper) createOrExact(rc tfplan.ResourceChange, op tfplan.Op, arm string, writes []string) (armID, bool) {
	addr := rc.Address
	ty, _ := idType(rc.Type)
	c := ctx{m.p, rc, op, m.t}
	var id string
	var err error
	if op == tfplan.OpCreate {
		id, err = c.build(ty)
	} else if v, ok := rc.Change.Before["id"].(string); ok && v != "" {
		id = v
	} else {
		err = fmt.Errorf("the plan has no ID for this resource")
	}
	if err != nil {
		m.problem(addr, "%s", err)
		return armID{}, false
	}
	a, ok := parseID(id)
	if !ok || !strings.EqualFold(a.Type(), arm) || len(a.keys) != 1 {
		m.problem(addr, "%s is not a %s ID, so asplanned can't scope it", id, arm)
		return armID{}, false
	}
	if !strings.EqualFold(a.sub, m.t.Subscription) {
		m.problem(addr, "%s is outside subscription %s; asplanned only grants in the subscription it applies to", id, m.t.Subscription)
		return armID{}, false
	}
	switch op {
	case tfplan.OpCreate:
		g := a.parent()
		if !m.add(addr, g.String(), writes...) {
			return armID{}, false
		}
		m.check(addr, g, arm, "creating one grants write on every "+arm+" in the group, which can give access to their data")
		m.setTier(addr, TierGroup)
	case tfplan.OpDelete:
		if !m.add(addr, a.String(), arm+"/delete") {
			return armID{}, false
		}
		m.setTier(addr, TierExact)
	default:
		if !m.add(addr, a.String(), writes...) {
			return armID{}, false
		}
		m.setTier(addr, TierExact)
	}
	if op != tfplan.OpDelete {
		m.refs(rc, a)
	}
	return a, true
}

// policies reads access policies from a list of policy objects, as both
// azurerm_key_vault's access_policy and azurerm_key_vault_access_policy
// spell them.
func policyFrom(v map[string]any) AccessPolicy {
	str := func(k string) string { s, _ := v[k].(string); return s }
	list := func(k string) []string {
		var out []string
		l, _ := v[k].([]any)
		for _, e := range l {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return AccessPolicy{
		TenantID: str("tenant_id"), ObjectID: str("object_id"), ApplicationID: str("application_id"),
		Keys: list("key_permissions"), Secrets: list("secret_permissions"),
		Certificates: list("certificate_permissions"), Storage: list("storage_permissions"),
	}
}

func inlinePolicies(vals map[string]any) []AccessPolicy {
	var out []AccessPolicy
	l, _ := vals["access_policy"].([]any)
	for _, e := range l {
		if mp, ok := e.(map[string]any); ok {
			out = append(out, policyFrom(mp))
		}
	}
	return out
}

func (m *mapper) vault(id string) *Vault {
	k := strings.ToLower(id)
	if m.vaults[k] == nil {
		m.vaults[k] = &Vault{ID: id, Allowed: map[string]AccessPolicy{}, Removable: map[string]bool{}}
	}
	return m.vaults[k]
}

func (m *mapper) allow(addr string, v *Vault, ap AccessPolicy) bool {
	if !IsGUID(ap.TenantID) || !IsGUID(ap.ObjectID) || (ap.ApplicationID != "" && !IsGUID(ap.ApplicationID)) {
		m.problem(addr, "access policy for object %q has a tenant, object or application ID that isn't a GUID", ap.ObjectID)
		return false
	}
	if old, ok := v.Allowed[ap.Key()]; ok && old.Perms() != ap.Perms() {
		m.problem(addr, "the plan sets two different access policies for object %s on %s", ap.ObjectID, v.ID)
		return false
	}
	v.Allowed[ap.Key()] = ap
	return true
}

func (m *mapper) keyVault(rc tfplan.ResourceChange) {
	addr := rc.Address
	for _, op := range rc.Change.Ops() {
		if op != tfplan.OpDelete {
			// Unknown and not in the configuration: the provider leaves the
			// vault's policies to azurerm_key_vault_access_policy, and the
			// after-run check compares them with the plan.
			if anyUnknown(rc.Change.AfterUnknown["access_policy"]) && configures(m.p, rc, "access_policy") {
				m.problem(addr, "its access policies are not known until apply, so asplanned can't check who they give access to")
				return
			}
			if l, _ := rc.Change.After["contact"].([]any); len(l) > 0 {
				m.problem(addr, "contact uses the Key Vault data plane; use azurerm_key_vault_certificate_contacts outside asplanned")
				return
			}
		}
		a, ok := m.createOrExact(rc, op, vaultType, []string{vaultType + "/write"})
		if !ok {
			return
		}
		v := m.vault(a.String())
		switch op {
		case tfplan.OpDelete:
			v.Deleted = true
			// The provider purges a deleted vault unless purge protection
			// is on or the provider is told not to. Purge is granted on
			// exactly this vault's deleted-vault entry, which Azure accepts
			// as a role assignment scope.
			pp, _ := rc.Change.Before["purge_protection_enabled"].(bool)
			loc, _ := rc.Change.Before["location"].(string)
			if !pp && !featureFalse(m.p, "key_vault", "purge_soft_delete_on_destroy") {
				loc = strings.ToLower(strings.ReplaceAll(loc, " ", ""))
				if loc == "" || strings.ContainsAny(loc, "/?#%\\.") {
					m.problem(addr, "location %q is not a location asplanned can scope a purge to", loc)
					return
				}
				m.addExact(addr, "/subscriptions/"+a.sub+"/providers/Microsoft.KeyVault/locations/"+loc+"/deletedVaults/"+a.names[0],
					"Microsoft.KeyVault/locations/deletedVaults/purge/action")
			}
		default:
			if op == tfplan.OpCreate {
				v.Created = true
			} else {
				v.Existing = true
			}
			v.Settings = vaultSettings(rc.Change.After)
			rbac, _ := rc.Change.After["rbac_authorization_enabled"].(bool)
			if b, ok := rc.Change.After["enable_rbac_authorization"].(bool); ok && b {
				rbac = true
			}
			v.RBAC = &rbac
			before, _ := rc.Change.Before["rbac_authorization_enabled"].(bool)
			if b, ok := rc.Change.Before["enable_rbac_authorization"].(bool); ok && b {
				before = true
			}
			if op == tfplan.OpUpdate && before && !rbac {
				m.problem(addr, "switches the vault from Azure RBAC to access policies, which lets access policies grant its data again; asplanned doesn't grant that")
				return
			}
			after := inlinePolicies(rc.Change.After)
			for _, ap := range after {
				if !m.allow(addr, v, ap) {
					return
				}
			}
			if op == tfplan.OpUpdate {
				keep := map[string]bool{}
				for _, ap := range after {
					keep[ap.Key()] = true
				}
				for _, ap := range inlinePolicies(rc.Change.Before) {
					if !keep[ap.Key()] {
						v.Removable[ap.Key()] = true
					}
				}
			}
		}
	}
}

func (m *mapper) accessPolicy(rc tfplan.ResourceChange) {
	addr := rc.Address
	for _, op := range rc.Change.Ops() {
		src := rc.Change.After
		if op == tfplan.OpDelete {
			src = rc.Change.Before
		} else if anyUnknown(rc.Change.AfterUnknown) {
			for _, k := range []string{"tenant_id", "object_id", "application_id", "key_permissions", "secret_permissions", "certificate_permissions", "storage_permissions"} {
				if anyUnknown(rc.Change.AfterUnknown[k]) {
					m.problem(addr, "%q is not known until apply, so asplanned can't check who the policy gives access to", k)
					return
				}
			}
		}
		kv, _ := src["key_vault_id"].(string)
		a, ok := parseID(kv)
		if !ok || !strings.EqualFold(a.Type(), vaultType) {
			// A vault created in this plan: follow the configuration
			// reference to its ID.
			if v, rok := m.p.Resolve(rc, op, "key_vault_id", (ctx{m.p, rc, op, m.t}).derive); rok {
				kv = v
				a, ok = parseID(kv)
			}
		}
		if !ok || !strings.EqualFold(a.Type(), vaultType) || !strings.EqualFold(a.sub, m.t.Subscription) {
			m.problem(addr, "key_vault_id %q is not a Key Vault in subscription %s", kv, m.t.Subscription)
			return
		}
		ap := policyFrom(src)
		v := m.vault(a.String())
		scope, tr := m.scopeFor(a)
		if !m.add(addr, scope.String(), vaultType+"/accessPolicies/write") {
			return
		}
		if tr != TierExact {
			m.check(addr, scope, vaultType, "the vault is new, so accessPolicies/write is granted on every vault in the group")
			m.setTier(addr, TierGroup)
		} else {
			v.Existing = true
			m.setTier(addr, TierExact)
		}
		switch op {
		case tfplan.OpDelete:
			v.Removable[ap.Key()] = true
		default:
			if !m.allow(addr, v, ap) {
				return
			}
			if op == tfplan.OpUpdate {
				if b := policyFrom(rc.Change.Before); b.Key() != ap.Key() {
					v.Removable[b.Key()] = true
				}
			}
		}
	}
}

// storageKeyAttrs are the storage account attributes that hold its keys.
var storageKeyAttrs = []string{
	"primary_access_key", "secondary_access_key",
	"primary_connection_string", "secondary_connection_string",
	"primary_blob_connection_string", "secondary_blob_connection_string",
}

func (m *mapper) storageAccount(rc tfplan.ResourceChange) {
	addr := rc.Address
	for _, op := range rc.Change.Ops() {
		writes := []string{storageType + "/write"}
		if op != tfplan.OpDelete {
			// With the data plane on (the provider's default), creating an
			// account calls the blob and queue services with the account's
			// keys, which needs listKeys on every account it creates.
			if !featureFalse(m.p, "storage", "data_plane_available") {
				m.problem(addr, "set features { storage { data_plane_available = false } } in the azurerm provider: with the data plane on, the provider reads every account's keys, which asplanned doesn't grant")
				return
			}
			for _, k := range []string{"queue_properties", "static_website"} {
				if l, _ := rc.Change.After[k].([]any); len(l) > 0 {
					m.problem(addr, "%s uses the storage data plane, which asplanned doesn't grant; use the separate azurerm_storage_account_%s resource outside asplanned", k, k)
					return
				}
			}
			// The provider writes the blob and file service settings only
			// when the configuration sets them (create) or they change
			// (update).
			for attr, action := range map[string]string{"blob_properties": "/blobServices/write", "share_properties": "/fileServices/write"} {
				if !configures(m.p, rc, attr) {
					continue
				}
				if op == tfplan.OpCreate || anyUnknown(rc.Change.AfterUnknown[attr]) || !reflect.DeepEqual(rc.Change.Before[attr], rc.Change.After[attr]) {
					writes = append(writes, storageType+action)
				}
			}
			sort.Strings(writes)
		}
		a, ok := m.createOrExact(rc, op, storageType, writes)
		if !ok {
			continue
		}
		k := strings.ToLower(a.String())
		if m.accounts[k] == nil {
			m.accounts[k] = &Account{ID: a.String()}
		}
		acc := m.accounts[k]
		if op == tfplan.OpDelete {
			acc.Deleted = true
			continue
		}
		acc.Created = acc.Created || op == tfplan.OpCreate
		acc.Settings = accountSettings(rc.Change.After)
		// The provider reads the keys after every write, but carries on
		// without them (the key attributes are then empty). Only grant
		// listKeys when the configuration uses them, and only on an
		// account that already exists: the keys give full access to its
		// data.
		if refsAttr(m.p, rc, storageKeyAttrs) {
			if op == tfplan.OpCreate {
				m.problem(addr, "the configuration uses this new account's keys; asplanned grants %s/listKeys/action only on an existing account, so apply the account first", storageType)
				return
			}
			m.addExact(addr, a.String(), storageType+"/listKeys/action")
		}
	}
}

// refsAttr reports whether anything in the configuration refers to one of
// rc's attributes, in rc's module: a resource argument or a module output.
func refsAttr(p *tfplan.Plan, rc tfplan.ResourceChange, attrs []string) bool {
	if p.Configuration == nil {
		return false
	}
	local := rc.Type + "." + rc.Name
	want := map[string]bool{}
	for _, at := range attrs {
		want[local+"."+at] = true
	}
	found := false
	var scan func(v any)
	scan = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if l, ok := x["references"].([]any); ok {
				for _, r := range l {
					if s, ok := r.(string); ok && want[stripIndexes(s)] {
						found = true
					}
				}
			}
			for _, e := range x {
				scan(e)
			}
		case []any:
			for _, e := range x {
				scan(e)
			}
		}
	}
	var walk func(mod tfplan.Module, prefix string)
	walk = func(mod tfplan.Module, prefix string) {
		if prefix == modulePrefix(rc) {
			for _, r := range mod.Resources {
				for _, raw := range r.Expressions {
					var v any
					if json.Unmarshal(raw, &v) == nil {
						scan(v)
					}
				}
			}
			for _, raw := range mod.Outputs {
				var v any
				if json.Unmarshal(raw, &v) == nil {
					scan(v)
				}
			}
			for _, mc := range mod.ModuleCalls {
				for _, raw := range mc.Expressions {
					var v any
					if json.Unmarshal(raw, &v) == nil {
						scan(v)
					}
				}
			}
		}
		for name, mc := range mod.ModuleCalls {
			walk(mc.Module, prefix+"module."+name+".")
		}
	}
	walk(p.Configuration.RootModule, "")
	return found
}

// configures reports whether rc's configuration sets an argument or block.
// Without the configuration in the plan, it assumes it does.
func configures(p *tfplan.Plan, rc tfplan.ResourceChange, arg string) bool {
	if p.Configuration == nil {
		return true
	}
	want := configKey(rc)
	found := false
	var walk func(mod tfplan.Module, prefix string)
	walk = func(mod tfplan.Module, prefix string) {
		for _, r := range mod.Resources {
			if prefix+r.Address == want {
				if _, ok := r.Expressions[arg]; ok {
					found = true
				}
			}
		}
		for name, mc := range mod.ModuleCalls {
			walk(mc.Module, prefix+"module."+name+".")
		}
	}
	walk(p.Configuration.RootModule, "")
	return found
}

// The generated table only has list versions for the types it supports.
func init() {
	if table.Versions == nil {
		table.Versions = map[string]string{}
	}
	for t, v := range map[string]string{
		"microsoft.keyvault/vaults":         "2023-07-01",
		"microsoft.storage/storageaccounts": "2023-05-01",
	} {
		if table.Versions[t] == "" {
			table.Versions[t] = v
		}
	}
}

// unknownIdentity names an identity reference (identity_ids, or an
// attribute ending in identity_id or identity_ids) that is not known until
// apply.
func unknownIdentity(v any, key string) string {
	switch x := v.(type) {
	case bool:
		if x && (key == "identity_ids" || strings.HasSuffix(key, "identity_id") || strings.HasSuffix(key, "identity_ids")) {
			return key
		}
	case []any:
		for _, e := range x {
			if k := unknownIdentity(e, key); k != "" {
				return k
			}
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if r := unknownIdentity(x[k], k); r != "" {
				return r
			}
		}
	}
	return ""
}
