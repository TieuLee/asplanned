package awsmap

import (
	"fmt"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// A Route 53 record is changed through its hosted zone. The zone's id is
// chosen by AWS, so it must be known at plan time (an existing zone, usually
// read with a data source). Changes are also limited to the record's exact
// name, type and change actions with Route 53's condition keys, so the
// provider can't change other records in the zone, such as its NS records.
func init() {
	register(map[string]mapper{
		"aws_route53_record": {
			create: []string{"route53:ChangeResourceRecordSets"},
			update: []string{"route53:ChangeResourceRecordSets"},
			delete: []string{"route53:ChangeResourceRecordSets"},
			arns:   func(c ctx) ([]string, error) { return nil, nil }, // all grants come from extra
			extra:  extras(route53RecordGrant, reads),
		},
	})
}

func route53RecordGrant(c ctx) ([]Grant, error) {
	zone, err := c.need("zone_id")
	if err != nil {
		return nil, err
	}
	zone = strings.TrimPrefix(zone, "/hostedzone/")
	if zone == "" || strings.ContainsAny(zone, "/:") {
		return nil, fmt.Errorf("zone_id %q isn't a hosted zone id", zone)
	}
	typ, err := c.need("type")
	if err != nil {
		return nil, err
	}
	var names []string
	if fqdn, ok := c.rc.Value(c.op, "fqdn"); ok {
		// Known for records that already exist.
		names = []string{route53Norm(fqdn)}
	} else {
		// needRaw: wildcard records are valid, and route53Norm escapes
		// * and ? so they can't act as wildcards in the condition.
		name, err := c.needRaw("name")
		if err != nil {
			return nil, err
		}
		// The provider adds the zone's name to a name that doesn't end
		// with it, so the zone's name is needed for the exact record name:
		// from the zone in the plan (Terraform lists unchanged resources
		// too) or a data source read at plan time. A fully qualified name
		// (ending in a dot) needs neither.
		n := route53Norm(name)
		switch z, ok := zoneName(c, zone); {
		case strings.HasSuffix(name, "."):
		case ok:
			if n != z && !strings.HasSuffix(n, "."+z) {
				n += "." + z
			}
		default:
			return nil, fmt.Errorf("the name of hosted zone %s isn't in the plan, so asplanned can't tell the record's full name; read the zone with a data source or resource in this configuration, or give a fully qualified name ending in a dot", zone)
		}
		names = []string{n}
	}
	// An update deletes the old record and creates the new one in one change.
	if c.op == tfplan.OpUpdate {
		if old, ok := c.rc.Value(tfplan.OpDelete, "fqdn"); ok {
			if n := route53Norm(old); n != names[0] {
				names = append(names, n)
			}
		}
		if old, ok := c.rc.Value(tfplan.OpDelete, "type"); ok && old != typ {
			if err := policySafe("type", old); err != nil {
				return nil, err
			}
			return []Grant{route53Grant(c, zone, names, []string{typ, old})}, nil
		}
	}
	return []Grant{route53Grant(c, zone, names, []string{typ})}, nil
}

// route53Grant limits a change to the zone, and to the record's names,
// types and change actions: creating a new record can't overwrite an
// existing one unless allow_overwrite is set, and deleting one can't create.
func route53Grant(c ctx, zone string, names, types []string) Grant {
	var actions []string
	switch c.op {
	case tfplan.OpCreate:
		actions = []string{"CREATE"}
		if v, _ := c.rc.Change.After["allow_overwrite"].(bool); v {
			actions = append(actions, "UPSERT")
		}
	case tfplan.OpUpdate:
		actions = []string{"CREATE", "DELETE", "UPSERT"}
	case tfplan.OpDelete:
		actions = []string{"DELETE"}
	}
	return Grant{
		Actions:   []string{"route53:ChangeResourceRecordSets"},
		Resources: []string{fmt.Sprintf("arn:%s:route53:::hostedzone/%s", c.t.Partition, zone)},
		Condition: map[string]map[string][]string{"ForAllValues:StringEquals": {
			"route53:ChangeResourceRecordSetsNormalizedRecordNames": names,
			"route53:ChangeResourceRecordSetsRecordTypes":           types,
			"route53:ChangeResourceRecordSetsActions":               actions,
		}},
	}
}

// route53Norm normalizes a record name the way Route 53 does for the
// NormalizedRecordNames condition key: lower case, no trailing dot, and
// characters other than a-z, 0-9, hyphen, underscore and dot escaped as
// \ followed by three octal digits (so a * becomes \052).
func route53Norm(name string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		ch := name[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9', ch == '-', ch == '_', ch == '.':
			b.WriteByte(ch)
		default:
			fmt.Fprintf(&b, "\\%03o", ch)
		}
	}
	return b.String()
}

// zoneName finds a hosted zone's normalized name in the plan: a zone
// resource, or a zone data source read at plan time.
func zoneName(c ctx, id string) (string, bool) {
	match := func(vals map[string]any) (string, bool) {
		z, _ := vals["zone_id"].(string)
		n, _ := vals["name"].(string)
		if z == id && n != "" {
			return route53Norm(n), true
		}
		return "", false
	}
	for _, o := range c.p.ResourceChanges {
		if o.Type != "aws_route53_zone" {
			continue
		}
		for _, src := range []map[string]any{o.Change.After, o.Change.Before} {
			if n, ok := match(src); ok {
				return n, true
			}
		}
	}
	var found string
	c.p.PriorResources(func(r tfplan.StateResource) {
		if r.Type == "aws_route53_zone" && found == "" {
			found, _ = match(r.Values)
		}
	})
	return found, found != ""
}
