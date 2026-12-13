package awsmap

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

func r53Cond(t *testing.T, r Result) map[string][]string {
	t.Helper()
	gs := grantsFor(r, "route53:ChangeResourceRecordSets")
	if len(gs) != 1 {
		t.Fatalf("grants: %+v", gs)
	}
	return gs[0].Condition["ForAllValues:StringEquals"]
}

func TestRoute53RecordLimitedToNameTypeAndAction(t *testing.T) {
	// A fully qualified name (trailing dot) is exact; * is escaped.
	r := mustMap(t, plan(rc("aws_route53_record", "r", create, nil, map[string]any{
		"zone_id": "Z0123456789ABC", "name": "*.App.example.com.", "type": "CNAME", "fqdn": nil,
	})))
	g := grantsFor(r, "route53:ChangeResourceRecordSets")[0]
	if !slices.Equal(g.Resources, []string{"arn:aws:route53:::hostedzone/Z0123456789ABC"}) {
		t.Errorf("resources: %v", g.Resources)
	}
	b, _ := json.Marshal(g.Condition)
	want := `{"ForAllValues:StringEquals":{"route53:ChangeResourceRecordSetsActions":["CREATE"],"route53:ChangeResourceRecordSetsNormalizedRecordNames":["\\052.app.example.com"],"route53:ChangeResourceRecordSetsRecordTypes":["CNAME"]}}`
	if string(b) != want {
		t.Errorf("condition:\n got %s\nwant %s", b, want)
	}
	checkGrants(t, r)
}

func TestRoute53DeleteUsesFQDN(t *testing.T) {
	r := mustMap(t, plan(rc("aws_route53_record", "r", []string{"delete"}, map[string]any{
		"zone_id": "Z1", "name": "www", "type": "A", "fqdn": "www.example.com",
	}, nil)))
	c := r53Cond(t, r)
	if !slices.Equal(c["route53:ChangeResourceRecordSetsNormalizedRecordNames"], []string{"www.example.com"}) || !slices.Equal(c["route53:ChangeResourceRecordSetsActions"], []string{"DELETE"}) {
		t.Errorf("condition: %v", c)
	}
}

func TestRoute53UnknownZoneFailsClosed(t *testing.T) {
	r := Map(plan(rc("aws_route53_record", "r", create, nil, map[string]any{"zone_id": nil, "name": "www", "type": "A"})), target)
	if len(r.Problems) != 1 || len(r.Grants) != 0 {
		t.Errorf("grants=%v problems=%v", r.Grants, r.Problems)
	}
	// A zone whose name isn't in the plan, with a relative name.
	r = Map(plan(rc("aws_route53_record", "r", create, nil, map[string]any{"zone_id": "Z1", "name": "api", "type": "A", "fqdn": nil})), target)
	if len(r.Problems) != 1 || len(r.Grants) != 0 {
		t.Errorf("grants=%v problems=%v", r.Grants, r.Problems)
	}
}

func TestRoute53ExactWithZoneInPlan(t *testing.T) {
	zone := rc("aws_route53_zone", "z", []string{"no-op"}, map[string]any{"zone_id": "Z1", "name": "Example.com"}, map[string]any{"zone_id": "Z1", "name": "Example.com"})
	r := mustMap(t, plan(zone, rc("aws_route53_record", "r", create, nil, map[string]any{"zone_id": "Z1", "name": "www", "type": "A", "fqdn": nil, "allow_overwrite": true})))
	c := r53Cond(t, r)
	if !slices.Equal(c["route53:ChangeResourceRecordSetsNormalizedRecordNames"], []string{"www.example.com"}) || !slices.Equal(c["route53:ChangeResourceRecordSetsActions"], []string{"CREATE", "UPSERT"}) {
		t.Errorf("condition: %v", c)
	}
}

func TestRoute53ZoneFromDataSource(t *testing.T) {
	p := plan(rc("aws_route53_record", "r", create, nil, map[string]any{"zone_id": "Z1", "name": "api", "type": "A", "fqdn": nil}))
	p.PriorState = &tfplan.State{}
	p.PriorState.Values.RootModule.Resources = []tfplan.StateResource{{Address: "data.aws_route53_zone.z", Mode: "data", Type: "aws_route53_zone", Values: map[string]any{"zone_id": "Z1", "name": "example.com."}}}
	c := r53Cond(t, mustMap(t, p))
	if !slices.Equal(c["route53:ChangeResourceRecordSetsNormalizedRecordNames"], []string{"api.example.com"}) {
		t.Errorf("names: %v", c)
	}
	// A name ending like the zone without a dot before it isn't in it.
	p.ResourceChanges[0].Change.After["name"] = "fooexample.com"
	c = r53Cond(t, mustMap(t, p))
	if !slices.Equal(c["route53:ChangeResourceRecordSetsNormalizedRecordNames"], []string{"fooexample.com.example.com"}) {
		t.Errorf("names: %v", c)
	}
}
