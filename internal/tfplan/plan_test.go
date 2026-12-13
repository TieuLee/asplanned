package tfplan

import (
	"strings"
	"testing"
)

const refPlan = `{"format_version":"1.2",
 "resource_changes":[
  {"address":"module.app.aws_s3_bucket.b","module_address":"module.app","mode":"managed","type":"aws_s3_bucket","name":"b",
   "change":{"actions":["create"],"after":{"bucket":"my-bucket"},"after_unknown":{"id":true}}},
  {"address":"module.app.aws_s3_bucket_versioning.v","module_address":"module.app","mode":"managed","type":"aws_s3_bucket_versioning","name":"v",
   "change":{"actions":["create"],"after":{},"after_unknown":{"bucket":true}}},
  {"address":"aws_sqs_queue.q[0]","mode":"managed","type":"aws_sqs_queue","name":"q","index":0,"change":{"actions":["create"],"after":{"name":"a"}}},
  {"address":"aws_sqs_queue.q[1]","mode":"managed","type":"aws_sqs_queue","name":"q","index":1,"change":{"actions":["create"],"after":{"name":"b"}}},
  {"address":"aws_sns_topic.t","mode":"managed","type":"aws_sns_topic","name":"t","change":{"actions":["create"],"after":{},"after_unknown":{"name":true}}}
 ],
 "configuration":{"root_module":{
  "resources":[{"address":"aws_sns_topic.t","expressions":{"name":{"references":["aws_sqs_queue.q.name","aws_sqs_queue.q"]}}}],
  "module_calls":{"app":{"module":{"resources":[
   {"address":"aws_s3_bucket_versioning.v","expressions":{"bucket":{"references":["aws_s3_bucket.b.id","aws_s3_bucket.b"]}}}]}}}}}}`

var ids Deriver = func(m ResourceChange, attr string) (string, bool) {
	if attr == "id" && m.Type == "aws_s3_bucket" {
		attr = "bucket"
	}
	return m.Value(OpCreate, attr)
}

func parse(t *testing.T) *Plan {
	p, err := Parse(strings.NewReader(refPlan))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestResolveFollowsIDReferenceInModule(t *testing.T) {
	p := parse(t)
	v, ok := p.Resolve(p.ResourceChanges[1], OpCreate, "bucket", ids)
	if !ok || v != "my-bucket" {
		t.Errorf("got %q %v", v, ok)
	}
}

func TestResolveRefusesAmbiguousInstances(t *testing.T) {
	p := parse(t)
	if v, ok := p.Resolve(p.ResourceChanges[4], OpCreate, "name", ids); ok {
		t.Errorf("want unresolved for counted resource, got %q", v)
	}
}

func TestOpsAndUnknown(t *testing.T) {
	c := Change{Actions: []string{"delete", "create"}}
	if ops := c.Ops(); len(ops) != 2 || ops[0] != OpDelete || ops[1] != OpCreate {
		t.Errorf("ops %v", ops)
	}
	rc := ResourceChange{Change: Change{After: map[string]any{"name": "x"}, AfterUnknown: map[string]any{"name": true}}}
	if _, ok := rc.Value(OpCreate, "name"); ok {
		t.Error("unknown value should not be returned")
	}
}

func TestStripIndexes(t *testing.T) {
	if got := stripIndexes(`module.a["x.y"].module.b[0]`); got != "module.a.module.b" {
		t.Errorf("got %q", got)
	}
}

func TestResolveRefusesConditionalBetweenResources(t *testing.T) {
	p, err := Parse(strings.NewReader(`{"format_version":"1.2",
 "resource_changes":[
  {"address":"aws_s3_bucket.a","mode":"managed","type":"aws_s3_bucket","name":"a","change":{"actions":["create"],"after":{"bucket":"bucket-a"}}},
  {"address":"aws_s3_bucket.b","mode":"managed","type":"aws_s3_bucket","name":"b","change":{"actions":["create"],"after":{"bucket":"bucket-b"}}},
  {"address":"aws_s3_bucket_policy.p","mode":"managed","type":"aws_s3_bucket_policy","name":"p","change":{"actions":["create"],"after":{},"after_unknown":{"bucket":true}}}
 ],
 "configuration":{"root_module":{"resources":[
  {"address":"aws_s3_bucket_policy.p","expressions":{"bucket":{"references":["var.use_a","aws_s3_bucket.a.id","aws_s3_bucket.a","aws_s3_bucket.b.id","aws_s3_bucket.b"]}}}]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := p.Resolve(p.ResourceChanges[2], OpCreate, "bucket", ids); ok {
		t.Errorf("cond ? a : b must not resolve to one of them, got %q", v)
	}
}

func TestPriorResources(t *testing.T) {
	p, err := Parse(strings.NewReader(`{"format_version":"1.2","prior_state":{"values":{"root_module":{
		"resources":[{"address":"data.aws_route53_zone.z","mode":"data","type":"aws_route53_zone","values":{"zone_id":"Z1","name":"example.com"}}],
		"child_modules":[{"resources":[{"address":"module.m.data.aws_route53_zone.y","mode":"data","type":"aws_route53_zone","values":{"zone_id":"Z2"}}]}]}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	p.PriorResources(func(r StateResource) { got = append(got, r.Address) })
	if len(got) != 2 || got[0] != "data.aws_route53_zone.z" || got[1] != "module.m.data.aws_route53_zone.y" {
		t.Errorf("got %v", got)
	}
}
