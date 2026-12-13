package awsmap

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestRoute53RecordLimitedToNameAndType(t *testing.T) {
	// A fully qualified name (trailing dot) is exact.
	r := mustMap(t, plan(rc("aws_route53_record", "r", create, nil, map[string]any{
		"zone_id": "Z0123456789ABC", "name": "*.App.example.com.", "type": "CNAME", "fqdn": nil,
	})))
	gs := grantsFor(r, "route53:ChangeResourceRecordSets")
	if len(gs) != 1 {
		t.Fatalf("grants: %+v", gs)
	}
	g := gs[0]
	if !slices.Equal(g.Resources, []string{"arn:aws:route53:::hostedzone/Z0123456789ABC"}) {
		t.Errorf("resources: %v", g.Resources)
	}
	b, _ := json.Marshal(g.Condition)
	want := `{"ForAllValues:StringEquals":{"route53:ChangeResourceRecordSetsRecordTypes":["CNAME"]},"ForAllValues:StringLike":{"route53:ChangeResourceRecordSetsNormalizedRecordNames":["\\052.app.example.com"]}}`
	if string(b) != want {
		t.Errorf("condition:\n got %s\nwant %s", b, want)
	}
	checkGrants(t, r)
}

func TestRoute53DeleteUsesFQDN(t *testing.T) {
	r := mustMap(t, plan(rc("aws_route53_record", "r", []string{"delete"}, map[string]any{
		"zone_id": "Z1", "name": "www", "type": "A", "fqdn": "www.example.com",
	}, nil)))
	g := grantsFor(r, "route53:ChangeResourceRecordSets")[0]
	if got := g.Condition["ForAllValues:StringLike"]["route53:ChangeResourceRecordSetsNormalizedRecordNames"]; !slices.Equal(got, []string{"www.example.com"}) {
		t.Errorf("names: %v", got)
	}
}

func TestRoute53UnknownZoneFailsClosed(t *testing.T) {
	r := Map(plan(rc("aws_route53_record", "r", create, nil, map[string]any{"zone_id": nil, "name": "www", "type": "A"})), target)
	if len(r.Problems) != 1 || len(r.Grants) != 0 {
		t.Errorf("grants=%v problems=%v", r.Grants, r.Problems)
	}
}

func TestRoute53ExactWithZoneInPlan(t *testing.T) {
	zone := rc("aws_route53_zone", "z", []string{"no-op"}, map[string]any{"zone_id": "Z1", "name": "Example.com"}, map[string]any{"zone_id": "Z1", "name": "Example.com"})
	r := mustMap(t, plan(zone, rc("aws_route53_record", "r", create, nil, map[string]any{"zone_id": "Z1", "name": "www", "type": "A", "fqdn": nil})))
	g := grantsFor(r, "route53:ChangeResourceRecordSets")[0]
	if got := g.Condition["ForAllValues:StringLike"]["route53:ChangeResourceRecordSetsNormalizedRecordNames"]; !slices.Equal(got, []string{"www.example.com"}) {
		t.Errorf("names: %v", got)
	}
}

func TestRoute53ZoneNotInPlan(t *testing.T) {
	r := mustMap(t, plan(rc("aws_route53_record", "r", create, nil, map[string]any{"zone_id": "Z1", "name": "api", "type": "A", "fqdn": nil})))
	g := grantsFor(r, "route53:ChangeResourceRecordSets")[0]
	if got := g.Condition["ForAllValues:StringLike"]["route53:ChangeResourceRecordSetsNormalizedRecordNames"]; !slices.Equal(got, []string{"api", "api.*"}) {
		t.Errorf("names: %v", got)
	}
}
