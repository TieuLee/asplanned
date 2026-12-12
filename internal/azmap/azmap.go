// Package azmap maps planned azurerm changes to the Azure actions and scopes
// that applying them needs.
//
// Azure can't limit a token the way an AWS session policy does, so asplanned
// grants the apply identity custom roles at specific scopes for the run. A
// role can only be assigned on something that exists, so:
//   - changes and deletes are granted on the exact resource (its ID is in the
//     plan);
//   - creates are granted on the resource group, limited to the resource's
//     type.
package azmap

import (
	"fmt"
	"sort"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// Target is where the plan applies.
type Target struct{ Subscription string }

// Grant is a set of actions allowed at one scope.
type Grant struct {
	Scope   string
	Actions []string
}

// Tier says how tightly a resource's permissions are limited.
type Tier string

const (
	// TierExact: granted on the resource's own ID.
	TierExact Tier = "exact"
	// TierGroup: a create, granted on the resource group for the resource's
	// type.
	TierGroup Tier = "resource group"
	// TierSubscription: creating a resource group, granted on the
	// subscription.
	TierSubscription Tier = "subscription"
)

// Problem is a change asplanned can't scope. Any problem stops the run.
type Problem struct{ Address, Reason string }

func (p Problem) String() string { return p.Address + ": " + p.Reason }

// Result is the outcome of mapping one plan.
type Result struct {
	Grants   []Grant
	Groups   []string        // resource group IDs the run touches (reads are granted there)
	Tiers    map[string]Tier // address -> tier (the loosest of its operations)
	Problems []Problem
}

// IsAzure reports whether a provider address is the azurerm provider.
func IsAzure(providerName string) bool {
	return strings.HasSuffix(providerName, "/hashicorp/azurerm")
}

// join is an action on another resource a change refers to, such as
// joining a network security group to a subnet.
type join struct{ attr, action string }

// azType describes one azurerm resource type.
type azType struct {
	// rtype is the ARM resource type, such as Microsoft.Network/virtualNetworks.
	// Empty for associations, which change another resource.
	rtype string
	// id builds the resource's ID from its planned attributes.
	id func(c ctx) (string, error)
	// writes is set for associations: the attribute naming the resource the
	// association changes, and the ARM type of that resource.
	writes          string
	writesType      string
	joins           []join
	isResourceGroup bool
}

// types is filled in init, because its ID builders refer back to it.
var types map[string]azType

func init() {
	types = map[string]azType{
		"azurerm_resource_group": {rtype: "Microsoft.Resources/subscriptions/resourceGroups", isResourceGroup: true,
			id: func(c ctx) (string, error) {
				n, err := c.need("name")
				return fmt.Sprintf("/subscriptions/%s/resourceGroups/%s", c.t.Subscription, n), err
			}},
		"azurerm_virtual_network":            {rtype: "Microsoft.Network/virtualNetworks", id: top("Microsoft.Network/virtualNetworks")},
		"azurerm_network_security_group":     {rtype: "Microsoft.Network/networkSecurityGroups", id: top("Microsoft.Network/networkSecurityGroups")},
		"azurerm_route_table":                {rtype: "Microsoft.Network/routeTables", id: top("Microsoft.Network/routeTables")},
		"azurerm_application_security_group": {rtype: "Microsoft.Network/applicationSecurityGroups", id: top("Microsoft.Network/applicationSecurityGroups")},
		"azurerm_user_assigned_identity":     {rtype: "Microsoft.ManagedIdentity/userAssignedIdentities", id: top("Microsoft.ManagedIdentity/userAssignedIdentities")},
		"azurerm_subnet": {rtype: "Microsoft.Network/virtualNetworks/subnets",
			id: child("Microsoft.Network/virtualNetworks", "virtual_network_name", "subnets")},
		"azurerm_network_security_rule": {rtype: "Microsoft.Network/networkSecurityGroups/securityRules",
			id: child("Microsoft.Network/networkSecurityGroups", "network_security_group_name", "securityRules")},
		"azurerm_route": {rtype: "Microsoft.Network/routeTables/routes",
			id: child("Microsoft.Network/routeTables", "route_table_name", "routes")},
		"azurerm_subnet_network_security_group_association": {
			writes: "subnet_id", writesType: "Microsoft.Network/virtualNetworks/subnets",
			joins: []join{{"network_security_group_id", "Microsoft.Network/networkSecurityGroups/join/action"}}},
		"azurerm_subnet_route_table_association": {
			writes: "subnet_id", writesType: "Microsoft.Network/virtualNetworks/subnets",
			joins: []join{{"route_table_id", "Microsoft.Network/routeTables/join/action"}}},
	}
}

// Supported lists the azurerm resource types asplanned knows.
func Supported() []string {
	var s []string
	for k := range types {
		s = append(s, k)
	}
	sort.Strings(s)
	return s
}

type ctx struct {
	p  *tfplan.Plan
	rc tfplan.ResourceChange
	op tfplan.Op
	t  Target
}

func (c ctx) need(key string) (string, error) {
	v, ok := c.p.Resolve(c.rc, c.op, key, c.derive)
	if !ok {
		return "", fmt.Errorf("%q is not known until apply, so asplanned can't scope it; set it to a fixed value, or apply the resources it depends on first", key)
	}
	return v, nil
}

// derive works out the ID of a resource created in the same plan.
func (c ctx) derive(m tfplan.ResourceChange, attr string) (string, bool) {
	if v, ok := m.Value(tfplan.OpCreate, attr); ok {
		return v, true
	}
	switch attr {
	case "id":
		if ty, ok := types[m.Type]; ok && ty.id != nil {
			id, err := ty.id(ctx{c.p, m, tfplan.OpCreate, c.t})
			return id, err == nil
		}
	case "name", "resource_group_name":
		return m.Value(tfplan.OpCreate, attr)
	}
	return "", false
}

func top(rtype string) func(c ctx) (string, error) {
	return func(c ctx) (string, error) {
		rg, err := c.need("resource_group_name")
		if err != nil {
			return "", err
		}
		n, err := c.need("name")
		return fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/%s/%s", c.t.Subscription, rg, rtype, n), err
	}
}

func child(parentType, parentKey, kind string) func(c ctx) (string, error) {
	return func(c ctx) (string, error) {
		rg, err := c.need("resource_group_name")
		if err != nil {
			return "", err
		}
		parent, err := c.need(parentKey)
		if err != nil {
			return "", err
		}
		n, err := c.need("name")
		return fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/%s/%s/%s/%s", c.t.Subscription, rg, parentType, parent, kind, n), err
	}
}

// groupOf returns the resource group ID an Azure resource ID is in.
func groupOf(id string) (string, bool) {
	parts := strings.Split(strings.TrimPrefix(id, "/"), "/")
	if len(parts) < 4 || !strings.EqualFold(parts[0], "subscriptions") || !strings.EqualFold(parts[2], "resourceGroups") {
		return "", false
	}
	return "/" + strings.Join(parts[:4], "/"), true
}

// existing reports whether a value came from a resource that already exists
// (it was known in the plan), as opposed to one created in this run.
func (c ctx) existing(key string) bool {
	_, ok := c.rc.Value(c.op, key)
	return ok
}

// guarded actions are never granted: they could give the apply identity, or
// anything else, more access.
func guarded(action string) bool {
	return strings.HasPrefix(strings.ToLower(action), "microsoft.authorization/")
}

// Map works out the grants for a plan. Changes to other providers are skipped.
func Map(p *tfplan.Plan, t Target) Result {
	res := Result{Tiers: map[string]Tier{}}
	groups := map[string]bool{}
	creatingGroups := map[string]bool{}
	rank := map[Tier]int{TierExact: 0, TierGroup: 1, TierSubscription: 2}
	setTier := func(addr string, tr Tier) {
		if old, ok := res.Tiers[addr]; !ok || rank[tr] > rank[old] {
			res.Tiers[addr] = tr
		}
	}
	add := func(scope string, actions ...string) {
		for _, a := range actions {
			if guarded(a) {
				panic("asplanned: refusing to grant " + a) // the table must never contain these
			}
		}
		res.Grants = append(res.Grants, Grant{Scope: scope, Actions: actions})
		if g, ok := groupOf(scope); ok {
			groups[g] = true
		}
	}
	linked := subnetLinks(p)
	// Writing a subnet sends all of its links (network security group, route
	// table) again, and Azure checks join/action on each one. Writing a
	// virtual network does the same for every subnet in it.
	addLinks := func(addr, rtype, target string) {
		var ids []string
		switch rtype {
		case "Microsoft.Network/virtualNetworks/subnets":
			ids = linked[strings.ToLower(target)]
		case "Microsoft.Network/virtualNetworks":
			prefix := strings.ToLower(target) + "/subnets/"
			for s, l := range linked {
				if strings.HasPrefix(s, prefix) {
					ids = append(ids, l...)
				}
			}
		}
		for _, id := range ids {
			if a := joinAction(id); a != "" {
				add(id, a)
			}
		}
	}
	for _, rc := range p.ResourceChanges {
		if !rc.IsManaged() || !IsAzure(rc.ProviderName) {
			continue
		}
		ty, ok := types[rc.Type]
		if !ok {
			res.Problems = append(res.Problems, Problem{rc.Address, fmt.Sprintf("resource type %s is not supported yet", rc.Type)})
			continue
		}
		for _, op := range rc.Change.Ops() {
			c := ctx{p, rc, op, t}
			// The resource this change writes: itself, or for an association
			// the resource it changes.
			var target, rtype string
			var err error
			if ty.writes != "" {
				rtype = ty.writesType
				target, err = c.need(ty.writes)
			} else {
				rtype = ty.rtype
				if op == tfplan.OpCreate {
					target, err = ty.id(c)
				} else {
					target, err = c.need("id")
				}
			}
			if err != nil {
				res.Problems = append(res.Problems, Problem{rc.Address, err.Error()})
				break
			}
			switch {
			case op == tfplan.OpCreate && ty.isResourceGroup:
				creatingGroups[strings.ToLower(target)] = true
				add("/subscriptions/"+t.Subscription, rtype+"/write")
				setTier(rc.Address, TierSubscription)
			case op == tfplan.OpCreate && ty.writes == "":
				g, _ := groupOf(target)
				add(g, rtype+"/write")
				setTier(rc.Address, TierGroup)
			case ty.writes != "" && !c.existing(ty.writes):
				// An association with a subnet created in this run.
				g, _ := groupOf(target)
				add(g, rtype+"/write")
				setTier(rc.Address, TierGroup)
			case op == tfplan.OpDelete && ty.writes == "":
				add(target, rtype+"/delete")
				setTier(rc.Address, TierExact)
			default:
				add(target, rtype+"/write")
				setTier(rc.Address, TierExact)
			}
			if op != tfplan.OpCreate || ty.writes != "" {
				addLinks(rc.Address, rtype, target)
			}
			if op == tfplan.OpDelete {
				continue
			}
			for _, j := range ty.joins {
				id, err := c.need(j.attr)
				if err != nil {
					res.Problems = append(res.Problems, Problem{rc.Address, err.Error()})
					continue
				}
				if c.existing(j.attr) {
					add(id, j.action)
				} else {
					g, _ := groupOf(id)
					add(g, j.action)
					setTier(rc.Address, TierGroup)
				}
			}
		}
	}
	for g := range groups {
		if creatingGroups[strings.ToLower(g)] {
			res.Problems = append(res.Problems, Problem{g, "this plan creates the resource group and resources in it; asplanned can only grant on a resource group that already exists, so apply the resource group first"})
			continue
		}
		res.Groups = append(res.Groups, g)
	}
	sort.Strings(res.Groups)
	return res
}

// linkTypes are associations that link a subnet to another resource.
var linkTypes = map[string]string{
	"azurerm_subnet_network_security_group_association": "network_security_group_id",
	"azurerm_subnet_route_table_association":            "route_table_id",
}

// subnetLinks lists, for each subnet, the existing resources linked to it,
// before or after this plan, from the plan's associations (including ones
// that don't change).
func subnetLinks(p *tfplan.Plan) map[string][]string {
	out := map[string][]string{}
	seen := map[string]bool{}
	for _, rc := range p.ResourceChanges {
		attr, ok := linkTypes[rc.Type]
		if !ok || !rc.IsManaged() {
			continue
		}
		for _, vals := range []map[string]any{rc.Change.Before, rc.Change.After} {
			s, _ := vals["subnet_id"].(string)
			l, _ := vals[attr].(string)
			if s == "" || l == "" || seen[s+l] {
				continue
			}
			seen[s+l] = true
			k := strings.ToLower(s)
			out[k] = append(out[k], l)
		}
	}
	return out
}

// joinAction is the action that links a resource to a subnet.
func joinAction(id string) string {
	l := strings.ToLower(id)
	switch {
	case strings.Contains(l, "/microsoft.network/networksecuritygroups/"):
		return "Microsoft.Network/networkSecurityGroups/join/action"
	case strings.Contains(l, "/microsoft.network/routetables/"):
		return "Microsoft.Network/routeTables/join/action"
	}
	return ""
}
