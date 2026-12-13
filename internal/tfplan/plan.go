// Package tfplan reads the JSON form of a Terraform or OpenTofu plan
// (the output of `terraform show -json plan.tfplan`).
package tfplan

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Plan is the subset of the plan JSON that asplanned needs.
type Plan struct {
	FormatVersion   string           `json:"format_version"`
	ResourceChanges []ResourceChange `json:"resource_changes"`
	Configuration   *Config          `json:"configuration"`
	PriorState      *State           `json:"prior_state"`
}

// ResourceChange is one planned change to one resource instance.
type ResourceChange struct {
	Address       string `json:"address"`
	ModuleAddress string `json:"module_address"`
	Mode          string `json:"mode"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	ProviderName  string `json:"provider_name"`
	Change        Change `json:"change"`
}

// Change holds the planned actions and the before and after values.
type Change struct {
	Actions      []string       `json:"actions"`
	Before       map[string]any `json:"before"`
	After        map[string]any `json:"after"`
	AfterUnknown map[string]any `json:"after_unknown"`
}

// Parse decodes plan JSON.
func Parse(r io.Reader) (*Plan, error) {
	var p Plan
	if err := json.NewDecoder(r).Decode(&p); err != nil {
		return nil, fmt.Errorf("reading plan JSON: %w", err)
	}
	if p.FormatVersion == "" {
		return nil, fmt.Errorf("reading plan JSON: no format_version; is this the output of `terraform show -json`?")
	}
	return &p, nil
}

// Op is a simplified view of what happens to a resource.
type Op int

const (
	OpNone Op = iota
	OpCreate
	OpUpdate
	OpDelete
)

func (o Op) String() string {
	return [...]string{"none", "create", "update", "delete"}[o]
}

// Ops turns the plan's action list into the operations asplanned must allow.
// A replacement (["delete","create"] or ["create","delete"]) needs both.
func (c Change) Ops() []Op {
	var ops []Op
	for _, a := range c.Actions {
		switch a {
		case "create":
			ops = append(ops, OpCreate)
		case "update":
			ops = append(ops, OpUpdate)
		case "delete":
			ops = append(ops, OpDelete)
		}
	}
	return ops
}

// IsManaged reports whether the change is to a managed resource (not a data source).
func (rc ResourceChange) IsManaged() bool { return rc.Mode == "managed" }

// Value returns a known string attribute for an operation: the after value for
// create and update, the before value for delete. ok is false if the value is
// missing or not known until apply.
func (rc ResourceChange) Value(op Op, key string) (string, bool) {
	src := rc.Change.After
	if op == OpDelete {
		src = rc.Change.Before
	} else if u, isUnknown := rc.Change.AfterUnknown[key].(bool); isUnknown && u {
		return "", false
	}
	v, ok := src[key].(string)
	if !ok || v == "" {
		return "", false
	}
	return v, true
}

// Config is the configuration section of the plan JSON.
type Config struct {
	RootModule     Module                    `json:"root_module"`
	ProviderConfig map[string]ProviderConfig `json:"provider_config"`
}

// ProviderConfig is one provider block in the configuration.
type ProviderConfig struct {
	Name        string                     `json:"name"`
	FullName    string                     `json:"full_name"`
	Expressions map[string]json.RawMessage `json:"expressions"`
}

// Module is one module's configuration.
type Module struct {
	Resources   []ConfigResource           `json:"resources"`
	ModuleCalls map[string]ModuleCall      `json:"module_calls"`
	Outputs     map[string]json.RawMessage `json:"outputs"`
}

// ModuleCall is a call to a child module.
type ModuleCall struct {
	Module      Module                     `json:"module"`
	Expressions map[string]json.RawMessage `json:"expressions"`
}

// ConfigResource is a resource block in the configuration.
type ConfigResource struct {
	Address     string                     `json:"address"`
	Expressions map[string]json.RawMessage `json:"expressions"`
}

type expression struct {
	References []string `json:"references"`
}

// configKey is a resource's address without instance keys, matching how the
// configuration section names it, for example module.app.aws_sqs_queue.q.
func (rc ResourceChange) configKey() string {
	k := rc.Type + "." + rc.Name
	if rc.ModuleAddress != "" {
		k = stripIndexes(rc.ModuleAddress) + "." + k
	}
	return k
}

func stripIndexes(addr string) string {
	var b []byte
	depth := 0
	for i := 0; i < len(addr); i++ {
		switch c := addr[i]; {
		case c == '[':
			depth++
		case c == ']':
			depth--
		case depth == 0:
			b = append(b, c)
		}
	}
	return string(b)
}

func modulePrefix(rc ResourceChange) string {
	if rc.ModuleAddress == "" {
		return ""
	}
	return stripIndexes(rc.ModuleAddress) + "."
}

func (p *Plan) references(rc ResourceChange, key string) []string {
	if p.Configuration == nil {
		return nil
	}
	want := rc.configKey()
	var refs []string
	var walk func(m Module, prefix string)
	walk = func(m Module, prefix string) {
		for _, r := range m.Resources {
			if prefix+r.Address != want {
				continue
			}
			var e expression
			if raw, ok := r.Expressions[key]; ok && json.Unmarshal(raw, &e) == nil {
				refs = e.References
			}
		}
		for name, mc := range m.ModuleCalls {
			walk(mc.Module, prefix+"module."+name+".")
		}
	}
	walk(p.Configuration.RootModule, "")
	return refs
}

// Deriver works out a referenced attribute of another resource in the plan,
// for example the arn of a role whose name is known.
type Deriver func(target ResourceChange, attr string) (string, bool)

// Resolve returns a known value for key. If the plan shows it as unknown
// because it refers to another resource created in the same plan (for example
// bucket = aws_s3_bucket.b.id), Resolve follows the reference and asks derive
// for the other resource's attribute.
func (p *Plan) Resolve(rc ResourceChange, op Op, key string, derive Deriver) (string, bool) {
	if v, ok := rc.Value(op, key); ok {
		return v, true
	}
	if op == OpDelete {
		return "", false
	}
	// An expression can name several resources, for example
	// cond ? aws_iam_role.a.arn : aws_iam_role.b.arn. Which one is used isn't
	// known until apply, so give up rather than guess.
	found := ""
	for _, ref := range p.references(rc, key) {
		i := strings.LastIndex(ref, ".")
		if i < 0 {
			continue
		}
		target, attr := modulePrefix(rc)+ref[:i], ref[i+1:]
		var matches []ResourceChange
		for _, other := range p.ResourceChanges {
			if other.IsManaged() && other.configKey() == target {
				matches = append(matches, other)
			}
		}
		if len(matches) != 1 {
			continue // missing, or several instances: can't tell which one
		}
		if v, ok := derive(matches[0], attr); ok {
			if found != "" && found != v {
				return "", false
			}
			found = v
		}
	}
	return found, found != ""
}
