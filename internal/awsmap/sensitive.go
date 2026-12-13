package awsmap

// Shared helpers for the sensitive resource types: IAM identities, KMS keys
// and audit logging (CloudTrail, GuardDuty, Config). These types can change who
// has access or turn off the record of what happened, so each one is mapped to
// exact ARNs or conditions, and what IAM can't limit is checked after the
// apply (see Sensitive and internal/verify).

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// register adds a mapper. Two files mapping the same type is a bug.
func register(typ string, m mapper) {
	if _, dup := mappers[typ]; dup {
		panic("asplanned: resource type mapped twice: " + typ)
	}
	mappers[typ] = m
}

func init() {
	// These actions give an IAM user permissions. With --boundary they are
	// only allowed on users that have the boundary, like the role actions.
	for _, a := range []string{"iam:CreateUser", "iam:PutUserPolicy", "iam:AttachUserPolicy", "iam:PutUserPermissionsBoundary"} {
		boundaryActions[a] = true
	}
}

// auditOff lists resource addresses whose plan stops or deletes audit
// logging, which the user has explicitly allowed with --allow-audit-off.
var auditOff = map[string]bool{}

// AllowAuditOff allows the plan to stop or delete audit logging (CloudTrail
// trails, GuardDuty detectors, the Config recorder and delivery channel) for
// exactly these resource addresses. Without it such plans are refused.
func AllowAuditOff(addresses ...string) {
	for _, a := range addresses {
		if a = strings.TrimSpace(a); a != "" {
			auditOff[a] = true
		}
	}
}

// requireAuditOff returns an error unless the user allowed this resource to
// turn audit logging off.
func (c ctx) requireAuditOff(what string) error {
	if auditOff[c.rc.Address] {
		return nil
	}
	return fmt.Errorf("this plan %s, which turns off audit logging; if that is intended, run again with --allow-audit-off %s", what, c.rc.Address)
}

// iamNameARNs returns ARNs for an IAM user, group or role by name. When the
// path is known only the exact ARN is returned. Otherwise the name is matched
// under any path: names are unique in an account whatever the path, and the
// last part of the ARN is always the name, so "KIND/*/NAME" plus "KIND/NAME"
// match exactly one entity.
func (c ctx) iamNameARNs(kind, name, path string) []string {
	base := fmt.Sprintf("arn:%s:iam::%s:%s", c.t.Partition, c.t.Account, kind)
	if path != "" {
		return []string{base + path + name}
	}
	return []string{base + "/" + name, base + "/*/" + name}
}

// iamEntityARNs works out the ARNs of the user, group or role named in key,
// using the path of the entity when the plan creates or changes it.
func (c ctx) iamEntityARNs(key, kind string) (string, []string, error) {
	name, err := c.need(key)
	if err != nil {
		return "", nil, err
	}
	if strings.HasPrefix(name, "arn:") {
		return "", nil, fmt.Errorf("%q must be a name, not an ARN", key)
	}
	if strings.ContainsAny(name, "*?/") {
		return "", nil, fmt.Errorf("%q has a character IAM names can't have: %q", key, name)
	}
	path := c.plannedPath("aws_iam_"+kind, name)
	if err := policySafe("path", path); err != nil {
		return "", nil, err
	}
	return name, c.iamNameARNs(kind, name, path), nil
}

// plannedPath returns the path of the IAM entity of this type and name that
// the plan creates or keeps, or "" if the plan doesn't say.
func (c ctx) plannedPath(typ, name string) string {
	for _, m := range c.p.ResourceChanges {
		if m.Type != typ || !m.IsManaged() {
			continue
		}
		if n, ok := m.Value(tfplan.OpCreate, "name"); !ok || n != name {
			continue
		}
		if p, ok := m.Value(tfplan.OpCreate, "path"); ok {
			return p
		}
		return "/"
	}
	return ""
}

// readGrant is a grant of read actions the provider makes, for services
// whose reads the session policy doesn't add on its own.
func readGrant(actions ...string) Grant {
	return Grant{Actions: actions, Resources: []string{"*"}}
}

// refTarget returns the one resource in the plan of type typ that key refers
// to, such as the key that target_key_id = aws_kms_key.k.key_id points at.
func (c ctx) refTarget(key, typ string) (tfplan.ResourceChange, bool) {
	targets := map[string]bool{}
	for _, ref := range configRefs(c.p, c.rc, key) {
		// References look like aws_kms_key.k.key_id or aws_eks_cluster.c[0].identity[0].
		parts := strings.Split(stripIndexes(ref), ".")
		if len(parts) >= 2 && parts[0] == typ {
			targets[modulePrefixOf(c.rc)+typ+"."+parts[1]] = true
		}
	}
	var found []tfplan.ResourceChange
	for _, m := range c.p.ResourceChanges {
		if m.IsManaged() && m.Type == typ && targets[configKeyOf(m)] {
			found = append(found, m)
		}
	}
	if len(found) != 1 {
		return tfplan.ResourceChange{}, false // none, or several instances: can't tell which
	}
	return found[0], true
}

func stripIndexes(addr string) string {
	var b []byte
	depth := 0
	for i := 0; i < len(addr); i++ {
		switch ch := addr[i]; {
		case ch == '[':
			depth++
		case ch == ']':
			depth--
		case depth == 0:
			b = append(b, ch)
		}
	}
	return string(b)
}

// configRefs returns the references of one attribute in the configuration.
func configRefs(p *tfplan.Plan, rc tfplan.ResourceChange, key string) []string {
	if p.Configuration == nil {
		return nil
	}
	want := configKeyOf(rc)
	var refs []string
	var walk func(m tfplan.Module, prefix string)
	walk = func(m tfplan.Module, prefix string) {
		for _, r := range m.Resources {
			if prefix+r.Address != want {
				continue
			}
			var e struct {
				References []string `json:"references"`
			}
			if raw, ok := r.Expressions[key]; ok && json.Unmarshal(raw, &e) == nil {
				refs = append(refs, e.References...)
			}
		}
		names := make([]string, 0, len(m.ModuleCalls))
		for n := range m.ModuleCalls {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			walk(m.ModuleCalls[n].Module, prefix+"module."+n+".")
		}
	}
	walk(p.Configuration.RootModule, "")
	return refs
}

func configKeyOf(rc tfplan.ResourceChange) string {
	return modulePrefixOf(rc) + rc.Type + "." + rc.Name
}

func modulePrefixOf(rc tfplan.ResourceChange) string {
	if rc.ModuleAddress == "" {
		return ""
	}
	return stripIndexes(rc.ModuleAddress) + "."
}

// stringList returns a known list of strings for key, or ok=false if it is
// unknown or holds something else.
func stringList(rc tfplan.ResourceChange, op tfplan.Op, key string) ([]string, bool) {
	src := rc.Change.After
	if op == tfplan.OpDelete {
		src = rc.Change.Before
	} else if rc.Change.AfterUnknown[key] == true {
		return nil, false
	} else if u, ok := rc.Change.AfterUnknown[key].([]any); ok {
		for _, x := range u {
			if x == true {
				return nil, false
			}
		}
	}
	raw, ok := src[key]
	if !ok || raw == nil {
		return nil, true
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	var out []string
	for _, x := range list {
		s, ok := x.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return out, true
}

// boolAttr returns a known bool attribute, or def if it is missing.
func boolAttr(rc tfplan.ResourceChange, op tfplan.Op, key string, def bool) (bool, bool) {
	src := rc.Change.After
	if op == tfplan.OpDelete {
		src = rc.Change.Before
	} else if rc.Change.AfterUnknown[key] == true {
		return false, false
	}
	v, ok := src[key]
	if !ok || v == nil {
		return def, true
	}
	b, ok := v.(bool)
	return b, ok
}

// beforeBool returns the bool before the change, or def.
func beforeBool(rc tfplan.ResourceChange, key string, def bool) bool {
	if b, ok := rc.Change.Before[key].(bool); ok {
		return b
	}
	return def
}

// knownTags returns the tags the resource will have (tags_all, which includes
// the provider's default_tags), and ok=false if they aren't known.
func knownTags(rc tfplan.ResourceChange, op tfplan.Op) (map[string]string, bool) {
	src := rc.Change.After
	if op == tfplan.OpDelete {
		src = rc.Change.Before
	} else if u := rc.Change.AfterUnknown["tags_all"]; u != nil && u != false {
		if m, isMap := u.(map[string]any); !isMap || len(m) > 0 {
			return nil, false
		}
	}
	out := map[string]string{}
	raw, _ := src["tags_all"].(map[string]any)
	if raw == nil {
		raw, _ = src["tags"].(map[string]any)
	}
	for k, v := range raw {
		s, ok := v.(string)
		if !ok {
			return nil, false
		}
		out[k] = s
	}
	return out, true
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// configured reports whether the configuration sets key on this resource.
// Optional, computed attributes the configuration leaves out show as unknown
// in the plan, though the provider sends nothing for them. If the resource
// can't be found in the configuration, it assumes key is set.
func configured(p *tfplan.Plan, rc tfplan.ResourceChange, key string) bool {
	if p.Configuration == nil {
		return true
	}
	want := configKeyOf(rc)
	found, set := false, false
	var walk func(m tfplan.Module, prefix string)
	walk = func(m tfplan.Module, prefix string) {
		for _, r := range m.Resources {
			if prefix+r.Address == want {
				found = true
				_, set = r.Expressions[key]
			}
		}
		for n, mc := range m.ModuleCalls {
			walk(mc.Module, prefix+"module."+n+".")
		}
	}
	walk(p.Configuration.RootModule, "")
	return !found || set
}

// tagChangeGrants allows exactly the tag changes an update makes: tagging
// with the added or changed tags, and untagging the removed keys. Tags can
// give access through tag-based (ABAC) policies, so they aren't left open.
func (c ctx) tagChangeGrants(tagAct, untagAct string, arns []string) ([]Grant, error) {
	if c.op != tfplan.OpUpdate {
		return nil, nil
	}
	after, ok := knownTags(c.rc, c.op)
	if !ok {
		return nil, fmt.Errorf("the tags must be known at plan time")
	}
	before, _ := knownTags(c.rc, tfplan.OpDelete)
	set := map[string][]string{}
	var setKeys, removed []string
	for _, k := range sortedKeys(after) {
		if v, had := before[k]; !had || v != after[k] {
			set["aws:RequestTag/"+k] = []string{after[k]}
			setKeys = append(setKeys, k)
		}
	}
	for _, k := range sortedKeys(before) {
		if _, kept := after[k]; !kept {
			removed = append(removed, k)
		}
	}
	for _, k := range setKeys {
		if err := tagSafe(k, after[k]); err != nil {
			return nil, err
		}
	}
	var gs []Grant
	if len(setKeys) > 0 {
		gs = append(gs, Grant{Actions: []string{tagAct}, Resources: arns, Condition: map[string]map[string][]string{
			"StringEquals": set, "ForAllValues:StringEquals": {"aws:TagKeys": setKeys}}})
	}
	if len(removed) > 0 {
		gs = append(gs, Grant{Actions: []string{untagAct}, Resources: arns, Condition: map[string]map[string][]string{
			"ForAllValues:StringEquals": {"aws:TagKeys": removed}}})
	}
	return gs, nil
}

// tagSafe refuses a tag that would read as a policy variable or wildcard in
// a condition or ARN.
func tagSafe(k, v string) error {
	if err := policySafe("tag key", k); err != nil {
		return err
	}
	return policySafe("tag "+k, v)
}

// requestTags is the condition that a request sets exactly these tags (and no
// other keys). It is used for tagging on create, where the resource's ARN
// may not be known.
func requestTags(tags map[string]string) (map[string]map[string][]string, error) {
	cond := map[string]map[string][]string{"StringEquals": {}, "ForAllValues:StringEquals": {"aws:TagKeys": sortedKeys(tags)}}
	for _, k := range sortedKeys(tags) {
		if err := tagSafe(k, tags[k]); err != nil {
			return nil, err
		}
		cond["StringEquals"]["aws:RequestTag/"+k] = []string{tags[k]}
	}
	return cond, nil
}

// createTagGrant grants tagAct on arns with exactly the tags the plan gives a
// new resource, or nothing if it has none.
func (c ctx) createTagGrant(tagAct string, arns []string) ([]Grant, error) {
	tags, ok := knownTags(c.rc, c.op)
	if !ok {
		return nil, fmt.Errorf("the tags must be known at plan time")
	}
	if len(tags) == 0 || len(arns) == 0 {
		return nil, nil
	}
	cond, err := requestTags(tags)
	if err != nil {
		return nil, err
	}
	return []Grant{{Actions: []string{tagAct}, Resources: arns, Condition: cond}}, nil
}

// changed reports whether an update changes any of these attributes (or
// leaves one unknown until apply).
func (c ctx) changed(keys ...string) bool {
	for _, k := range keys {
		if unknownAttr(c.rc, k) || fmt.Sprint(c.rc.Change.Before[k]) != fmt.Sprint(c.rc.Change.After[k]) {
			return true
		}
	}
	return false
}

// unknownAttr reports whether any part of an attribute is unknown until apply.
func unknownAttr(rc tfplan.ResourceChange, key string) bool {
	return hasTrue(rc.Change.AfterUnknown[key])
}

func hasTrue(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case []any:
		for _, e := range x {
			if hasTrue(e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if hasTrue(e) {
				return true
			}
		}
	}
	return false
}
