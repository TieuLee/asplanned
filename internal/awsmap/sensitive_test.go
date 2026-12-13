package awsmap

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// planRC is one resource change for a test plan.
type planRC struct {
	addr, actions string // actions: "create", "update", "delete", "delete,create"
	before, after map[string]any
	unknown       map[string]any
}

// planOf builds plan JSON; refs maps "address.attribute" to references in the
// configuration.
func planOf(t *testing.T, refs map[string][]string, changes ...planRC) Result {
	t.Helper()
	return Map(rawPlan(t, refs, changes...), target)
}

func rawPlan(t *testing.T, refs map[string][]string, changes ...planRC) *tfplan.Plan {
	t.Helper()
	var rcs []map[string]any
	cfg := map[string]map[string]any{}
	for _, c := range changes {
		typ, name, _ := strings.Cut(c.addr, ".")
		after := c.after
		if c.actions == "delete" {
			after = nil
		}
		rcs = append(rcs, map[string]any{
			"address": c.addr, "mode": "managed", "type": typ, "name": name,
			"provider_name": "registry.terraform.io/hashicorp/aws",
			"change":        map[string]any{"actions": strings.Split(c.actions, ","), "before": c.before, "after": after, "after_unknown": c.unknown},
		})
		cfg[c.addr] = map[string]any{}
	}
	for k, v := range refs {
		i := strings.LastIndex(k, ".")
		cfg[k[:i]][k[i+1:]] = map[string]any{"references": v}
	}
	var res []map[string]any
	for addr, ex := range cfg {
		res = append(res, map[string]any{"address": addr, "expressions": ex})
	}
	b, _ := json.Marshal(map[string]any{"format_version": "1.2", "resource_changes": rcs, "configuration": map[string]any{"root_module": map[string]any{"resources": res}}})
	return parse(t, string(b))
}

func grantsWith(r Result, action string) []Grant {
	var out []Grant
	for _, g := range r.Grants {
		if slices.Contains(g.Actions, action) {
			out = append(out, g)
		}
	}
	return out
}

func noProblems(t *testing.T, r Result) {
	t.Helper()
	if len(r.Problems) > 0 {
		t.Fatalf("unexpected problems: %v", r.Problems)
	}
}

func oneProblem(t *testing.T, r Result, contains string) {
	t.Helper()
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Reason, contains) {
		t.Fatalf("want one problem containing %q, got %v", contains, r.Problems)
	}
}

func TestOIDCProviderExact(t *testing.T) {
	r := planOf(t, nil, planRC{addr: "aws_iam_openid_connect_provider.gh", actions: "create",
		after: map[string]any{"url": "https://token.actions.githubusercontent.com", "client_id_list": []any{"sts.amazonaws.com"}}})
	noProblems(t, r)
	g := grantsWith(r, "iam:CreateOpenIDConnectProvider")
	if len(g) != 1 || !slices.Equal(g[0].Resources, []string{"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"}) {
		t.Errorf("got %v", g)
	}
	// Unknown URL without an EKS cluster: refused.
	r = planOf(t, nil, planRC{addr: "aws_iam_openid_connect_provider.x", actions: "create", after: map[string]any{}, unknown: map[string]any{"url": true}})
	oneProblem(t, r, "not known until apply")
}

func TestOIDCProviderForEKSClusterInPlan(t *testing.T) {
	r := planOf(t, map[string][]string{"aws_iam_openid_connect_provider.eks.url": {"aws_eks_cluster.c.identity[0].oidc[0].issuer", "aws_eks_cluster.c.identity[0].oidc[0]", "aws_eks_cluster.c"}},
		planRC{addr: "aws_eks_cluster.c", actions: "create", after: map[string]any{"name": "demo"}},
		planRC{addr: "aws_iam_openid_connect_provider.eks", actions: "create", after: map[string]any{"client_id_list": []any{"sts.amazonaws.com"}}, unknown: map[string]any{"url": true}})
	if p := problemsFor(r, "aws_iam_openid_connect_provider.eks"); len(p) > 0 {
		t.Fatal(p)
	}
	g := grantsWith(r, "iam:CreateOpenIDConnectProvider")
	if len(g) != 1 || g[0].Resources[0] != "arn:aws:iam::111122223333:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/*" {
		t.Errorf("got %v", g)
	}
	e := ExpectSensitive(rawPlan(t, map[string][]string{"aws_iam_openid_connect_provider.eks.url": {"aws_eks_cluster.c"}},
		planRC{addr: "aws_eks_cluster.c", actions: "create", after: map[string]any{"name": "demo"}},
		planRC{addr: "aws_iam_openid_connect_provider.eks", actions: "create", after: map[string]any{}, unknown: map[string]any{"url": true}}), target)
	if len(e.OIDC) != 1 || e.OIDC[0].EKSCluster != "demo" || e.OIDC[0].ARN != "" {
		t.Errorf("expect: %+v", e.OIDC)
	}
}

func problemsFor(r Result, addr string) []Problem {
	var out []Problem
	for _, p := range r.Problems {
		if p.Address == addr {
			out = append(out, p)
		}
	}
	return out
}

func TestServiceLinkedRole(t *testing.T) {
	r := planOf(t, nil, planRC{addr: "aws_iam_service_linked_role.es", actions: "create", after: map[string]any{"aws_service_name": "opensearchservice.amazonaws.com"}})
	noProblems(t, r)
	g := grantsWith(r, "iam:CreateServiceLinkedRole")
	if len(g) != 1 || g[0].Resources[0] != "arn:aws:iam::111122223333:role/aws-service-role/opensearchservice.amazonaws.com/*" ||
		!slices.Equal(g[0].Condition["StringEquals"]["iam:AWSServiceName"], []string{"opensearchservice.amazonaws.com"}) {
		t.Errorf("got %+v", g)
	}
	r = planOf(t, nil, planRC{addr: "aws_iam_service_linked_role.x", actions: "create", after: map[string]any{"aws_service_name": "evil.example.com"}})
	oneProblem(t, r, "not an AWS service principal")
	r = planOf(t, nil, planRC{addr: "aws_iam_service_linked_role.x", actions: "create", after: map[string]any{"aws_service_name": "*"}})
	oneProblem(t, r, "wildcard")
}

func TestUserExactAndBoundary(t *testing.T) {
	user := planRC{addr: "aws_iam_user.u", actions: "create", after: map[string]any{"name": "ci", "path": "/bots/"}}
	r := planOf(t, nil, user)
	noProblems(t, r)
	if g := grantsWith(r, "iam:CreateUser"); len(g) != 1 || !slices.Equal(g[0].Resources, []string{"arn:aws:iam::111122223333:user/bots/ci"}) {
		t.Errorf("got %v", g)
	}
	bt := target
	bt.Boundary = "arn:aws:iam::111122223333:policy/b"
	r = Map(rawPlan(t, nil, user), bt)
	oneProblem(t, r, "must set permissions_boundary")
	user.after["permissions_boundary"] = bt.Boundary
	r = Map(rawPlan(t, nil, user), bt)
	noProblems(t, r)
	g := grantsWith(r, "iam:CreateUser")
	if len(g) != 1 || !slices.Equal(g[0].Condition["StringEquals"]["iam:PermissionsBoundary"], []string{bt.Boundary}) {
		t.Errorf("CreateUser should need the boundary: %+v", g)
	}
}

func TestUserUpdateAndDelete(t *testing.T) {
	r := planOf(t, nil, planRC{addr: "aws_iam_user.u", actions: "update",
		before: map[string]any{"name": "ci", "path": "/", "permissions_boundary": "arn:aws:iam::111122223333:policy/b"},
		after:  map[string]any{"name": "ci", "path": "/"}})
	noProblems(t, r)
	if len(grantsWith(r, "iam:DeleteUserPermissionsBoundary")) != 1 || len(grantsWith(r, "iam:UpdateUser")) != 0 {
		t.Errorf("got %v", r.Grants)
	}
	r = planOf(t, nil, planRC{addr: "aws_iam_user.u", actions: "delete", before: map[string]any{"name": "ci", "path": "/", "force_destroy": false}})
	noProblems(t, r)
	if len(grantsWith(r, "iam:DeleteAccessKey")) != 0 || len(grantsWith(r, "iam:DeleteUser")) != 1 {
		t.Errorf("got %v", r.Grants)
	}
	r = planOf(t, nil, planRC{addr: "aws_iam_user.u", actions: "delete", before: map[string]any{"name": "ci", "path": "/", "force_destroy": true}})
	if g := grantsWith(r, "iam:DeleteAccessKey"); len(g) != 1 || g[0].Resources[0] != "arn:aws:iam::111122223333:user/ci" {
		t.Errorf("got %v", r.Grants)
	}
}

func TestUserPolicyAttachmentAnyPath(t *testing.T) {
	r := planOf(t, nil, planRC{addr: "aws_iam_user_policy_attachment.a", actions: "create", after: map[string]any{"user": "existing", "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}})
	noProblems(t, r)
	g := grantsWith(r, "iam:AttachUserPolicy")
	want := []string{"arn:aws:iam::111122223333:user/existing", "arn:aws:iam::111122223333:user/*/existing"}
	if len(g) != 1 || !slices.Equal(g[0].Resources, want) || !slices.Equal(g[0].Condition["ArnEquals"]["iam:PolicyARN"], []string{"arn:aws:iam::aws:policy/ReadOnlyAccess"}) {
		t.Errorf("got %+v", g)
	}
	// A user created in the plan with a path: the exact ARN.
	r = planOf(t, nil,
		planRC{addr: "aws_iam_user.u", actions: "create", after: map[string]any{"name": "ci", "path": "/bots/"}},
		planRC{addr: "aws_iam_user_policy_attachment.a", actions: "create", after: map[string]any{"user": "ci", "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}})
	if g := grantsWith(r, "iam:AttachUserPolicy"); len(g) != 1 || !slices.Equal(g[0].Resources, []string{"arn:aws:iam::111122223333:user/bots/ci"}) {
		t.Errorf("got %+v", g)
	}
	r = planOf(t, nil, planRC{addr: "aws_iam_group_policy_attachment.a", actions: "create", after: map[string]any{"group": "g", "policy_arn": "arn:aws:iam::aws:policy/*"}})
	oneProblem(t, r, "wildcard")
}

func TestMemberships(t *testing.T) {
	r := planOf(t, nil, planRC{addr: "aws_iam_user_group_membership.m", actions: "update",
		before: map[string]any{"user": "ci", "groups": []any{"a", "b"}},
		after:  map[string]any{"user": "ci", "groups": []any{"b", "c"}}})
	noProblems(t, r)
	add, rm := grantsWith(r, "iam:AddUserToGroup"), grantsWith(r, "iam:RemoveUserFromGroup")
	if len(add) != 1 || !slices.Contains(add[0].Resources, "arn:aws:iam::111122223333:group/c") || slices.Contains(add[0].Resources, "arn:aws:iam::111122223333:group/b") {
		t.Errorf("add: %v", add)
	}
	if len(rm) != 1 || !slices.Contains(rm[0].Resources, "arn:aws:iam::111122223333:group/a") {
		t.Errorf("remove: %v", rm)
	}
	bt := target
	bt.Boundary = "arn:aws:iam::111122223333:policy/b"
	r = Map(rawPlan(t, nil, planRC{addr: "aws_iam_group_membership.m", actions: "create", after: map[string]any{"name": "m", "group": "g", "users": []any{"existing"}}}), bt)
	oneProblem(t, r, "isn't created by this plan")
	r = Map(rawPlan(t, nil, planRC{addr: "aws_iam_group_policy.p", actions: "create", after: map[string]any{"name": "p", "group": "existing", "policy": "{}"}}), bt)
	oneProblem(t, r, "isn't created by this plan")
}

func TestNeverGrantsCredentials(t *testing.T) {
	// Every IAM type this file maps, with every operation.
	var changes []planRC
	for typ, after := range map[string]map[string]any{
		"aws_iam_user":                   {"name": "u", "path": "/", "force_destroy": true},
		"aws_iam_group":                  {"name": "g", "path": "/"},
		"aws_iam_user_policy":            {"name": "p", "user": "u", "policy": "{}"},
		"aws_iam_group_policy":           {"name": "p", "group": "g", "policy": "{}"},
		"aws_iam_user_group_membership":  {"user": "u", "groups": []any{"g"}},
		"aws_iam_group_membership":       {"name": "m", "group": "g", "users": []any{"u"}},
		"aws_iam_user_policy_attachment": {"user": "u", "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
	} {
		for i, a := range []string{"create", "update", "delete"} {
			changes = append(changes, planRC{addr: fmt.Sprintf("%s.x%d", typ, i), actions: a, before: after, after: after})
		}
	}
	r := planOf(t, nil, changes...)
	noProblems(t, r)
	for _, g := range r.Grants {
		for _, a := range g.Actions {
			if a == "iam:CreateAccessKey" || a == "iam:CreateLoginProfile" || a == "iam:UpdateLoginProfile" || strings.HasPrefix(a, "sts:") {
				t.Errorf("granted %s", a)
			}
			for _, res := range g.Resources {
				if res == "*" && !IsRead(a) {
					t.Errorf("%s on *", a)
				}
			}
		}
	}
}

func TestKMSKeyCreateFailsClosed(t *testing.T) {
	key := planRC{addr: "aws_kms_key.k", actions: "create", after: map[string]any{
		"customer_master_key_spec": "SYMMETRIC_DEFAULT", "key_usage": "ENCRYPT_DECRYPT", "is_enabled": true,
		"enable_key_rotation": true, "multi_region": false, "bypass_policy_lockout_safety_check": false,
		"tags_all": map[string]any{"app": "demo"},
	}, unknown: map[string]any{"arn": true, "key_id": true}}
	r := planOf(t, nil, key)
	oneProblem(t, r, "creating KMS keys isn't supported")
	for _, a := range []string{"kms:CreateKey", "kms:PutKeyPolicy", "kms:TagResource"} {
		if g := grantsWith(r, a); len(g) != 0 {
			t.Errorf("%s granted: %+v", a, g)
		}
	}
}

func TestKMSKeyUpdatePolicyKeepsLockoutCheck(t *testing.T) {
	arn := "arn:aws:kms:eu-west-1:111122223333:key/1234"
	before := map[string]any{"arn": arn, "policy": "{}", "is_enabled": true}
	after := map[string]any{"arn": arn, "policy": `{"Version":"2012-10-17"}`, "is_enabled": true}
	r := planOf(t, nil, planRC{addr: "aws_kms_key.k", actions: "update", before: before, after: after})
	noProblems(t, r)
	g := grantsWith(r, "kms:PutKeyPolicy")
	if len(g) != 1 || g[0].Resources[0] != arn || g[0].Condition["BoolIfExists"]["kms:BypassPolicyLockoutSafetyCheck"][0] != "false" {
		t.Errorf("got %+v", g)
	}
}

func TestKMSKeyUpdateGrantsOnlyChanges(t *testing.T) {
	arn := "arn:aws:kms:eu-west-1:111122223333:key/1234"
	before := map[string]any{"arn": arn, "description": "a", "policy": "{}", "is_enabled": true, "enable_key_rotation": true}
	after := map[string]any{"arn": arn, "description": "b", "policy": "{}", "is_enabled": true, "enable_key_rotation": true}
	r := planOf(t, nil, planRC{addr: "aws_kms_key.k", actions: "update", before: before, after: after})
	noProblems(t, r)
	if len(grantsWith(r, "kms:UpdateKeyDescription")) != 1 || len(grantsWith(r, "kms:PutKeyPolicy")) != 0 || len(grantsWith(r, "kms:DisableKey")) != 0 {
		t.Errorf("got %v", r.Grants)
	}
}

func TestKMSAlias(t *testing.T) {
	alias := planRC{addr: "aws_kms_alias.a", actions: "create", after: map[string]any{"name": "alias/demo", "target_key_id": "1234"}}
	r := planOf(t, nil, alias)
	noProblems(t, r)
	res := allResources(grantsWith(r, "kms:CreateAlias"))
	if !slices.Equal(res, []string{"arn:aws:kms:eu-west-1:111122223333:alias/demo", "arn:aws:kms:eu-west-1:111122223333:key/1234"}) {
		t.Errorf("got %v", res)
	}
	// The key must be known, in this account and Region.
	alias.after = map[string]any{"name": "alias/demo"}
	alias.unknown = map[string]any{"target_key_id": true}
	oneProblem(t, planOf(t, nil, alias), "not known until apply")
	alias.after = map[string]any{"name": "alias/demo", "target_key_id": "arn:aws:kms:eu-west-1:444455556666:key/1234"}
	alias.unknown = nil
	oneProblem(t, planOf(t, nil, alias), "not a key in this account")
	oneProblem(t, planOf(t, nil, planRC{addr: "aws_kms_alias.a", actions: "create", after: map[string]any{"name": "alias/aws/s3", "target_key_id": "x"}}), "alias/aws/")
}

func TestUpdatesGrantOnlyWhatChanges(t *testing.T) {
	oidc := "arn:aws:iam::111122223333:oidc-provider/token.example.com"
	trail := map[string]any{"name": "main", "s3_bucket_name": "logs", "enable_logging": true, "is_multi_region_trail": true, "include_global_service_events": true, "tags_all": map[string]any{}}
	retagged := map[string]any{"name": "main", "s3_bucket_name": "logs", "enable_logging": true, "is_multi_region_trail": true, "include_global_service_events": true, "tags_all": map[string]any{"team": "sec"}}
	det := "arn:aws:guardduty:eu-west-1:111122223333:detector/abc"
	for _, tc := range []struct {
		change      planRC
		want, never []string
	}{
		{planRC{addr: "aws_iam_openid_connect_provider.p", actions: "update",
			before: map[string]any{"arn": oidc, "client_id_list": []any{"a"}, "thumbprint_list": []any{"x"}},
			after:  map[string]any{"arn": oidc, "client_id_list": []any{"a", "b"}, "thumbprint_list": []any{"x"}}},
			[]string{"iam:AddClientIDToOpenIDConnectProvider"},
			[]string{"iam:RemoveClientIDFromOpenIDConnectProvider", "iam:UpdateOpenIDConnectProviderThumbprint"}},
		{planRC{addr: "aws_cloudtrail.t", actions: "update", before: trail, after: retagged},
			[]string{"cloudtrail:AddTags"},
			[]string{"cloudtrail:UpdateTrail", "cloudtrail:StartLogging", "cloudtrail:StopLogging", "cloudtrail:PutEventSelectors"}},
		{planRC{addr: "aws_guardduty_detector.d", actions: "update",
			before: map[string]any{"arn": det, "enable": true, "tags_all": map[string]any{}},
			after:  map[string]any{"arn": det, "enable": true, "tags_all": map[string]any{"team": "sec"}}},
			[]string{"guardduty:TagResource"}, []string{"guardduty:UpdateDetector"}},
		{planRC{addr: "aws_iam_group_membership.m", actions: "update",
			before: map[string]any{"group": "ops", "users": []any{"a"}},
			after:  map[string]any{"group": "ops", "users": []any{"a", "b"}}},
			[]string{"iam:AddUserToGroup"}, []string{"iam:RemoveUserFromGroup"}},
		{planRC{addr: "aws_config_delivery_channel.c", actions: "update",
			before: map[string]any{"name": "default", "s3_bucket_name": "logs"},
			after:  map[string]any{"name": "default", "s3_bucket_name": "logs"}},
			nil, []string{"config:PutDeliveryChannel"}},
	} {
		r := planOf(t, nil, tc.change)
		noProblems(t, r)
		for _, a := range tc.want {
			if len(grantsWith(r, a)) == 0 {
				t.Errorf("%s: %s not granted", tc.change.addr, a)
			}
		}
		for _, a := range tc.never {
			if g := grantsWith(r, a); len(g) != 0 {
				t.Errorf("%s: %s granted: %+v", tc.change.addr, a, g)
			}
		}
	}
}

func TestNarrowingMonitoringNeedsFlag(t *testing.T) {
	t.Cleanup(func() { auditOff = map[string]bool{} })
	det := "arn:aws:guardduty:eu-west-1:111122223333:detector/abc"
	ds := func(on bool) []any {
		return []any{map[string]any{"s3_logs": []any{map[string]any{"enable": on}}}}
	}
	group := func(all bool) []any { return []any{map[string]any{"all_supported": all}} }
	cases := []planRC{
		{addr: "aws_guardduty_detector.d", actions: "update",
			before: map[string]any{"arn": det, "enable": true, "datasources": ds(true)},
			after:  map[string]any{"arn": det, "enable": true, "datasources": ds(false)}},
		{addr: "aws_config_configuration_recorder.r", actions: "update",
			before: map[string]any{"name": "default", "recording_group": group(true)},
			after:  map[string]any{"name": "default", "recording_group": group(false)}},
	}
	for _, c := range cases {
		oneProblem(t, planOf(t, nil, c), "--allow-audit-off "+c.addr)
		AllowAuditOff(c.addr)
		noProblems(t, planOf(t, nil, c))
	}
	// Turning a protection on needs no flag; an unknown setting is refused.
	on := planRC{addr: "aws_guardduty_detector.e", actions: "update",
		before: map[string]any{"arn": det, "enable": true, "datasources": ds(false)},
		after:  map[string]any{"arn": det, "enable": true, "datasources": ds(true)}}
	r := planOf(t, nil, on)
	noProblems(t, r)
	if len(grantsWith(r, "guardduty:UpdateDetector")) != 1 {
		t.Errorf("got %v", r.Grants)
	}
	on.unknown = map[string]any{"datasources": true}
	oneProblem(t, planOf(t, map[string][]string{"aws_guardduty_detector.e.datasources": {"var.x"}}, on), "not known until apply")
}

func TestCreateTagsAreExact(t *testing.T) {
	r := planOf(t, nil, planRC{addr: "aws_iam_user.u", actions: "create", after: map[string]any{"name": "ci", "tags_all": map[string]any{"team": "w3"}}})
	noProblems(t, r)
	g := grantsWith(r, "iam:TagUser")
	if len(g) != 1 || g[0].Condition["StringEquals"]["aws:RequestTag/team"][0] != "w3" ||
		!slices.Equal(g[0].Condition["ForAllValues:StringEquals"]["aws:TagKeys"], []string{"team"}) {
		t.Errorf("got %+v", g)
	}
	// A tag that IAM would read as a policy variable is refused.
	r = planOf(t, nil, planRC{addr: "aws_iam_user.u", actions: "create", after: map[string]any{"name": "ci", "tags_all": map[string]any{"team": "${aws:username}"}}})
	oneProblem(t, r, "policy variable")
}

func TestAuditOffNeedsFlag(t *testing.T) {
	t.Cleanup(func() { auditOff = map[string]bool{} })
	trail := map[string]any{"name": "main", "s3_bucket_name": "logs", "enable_logging": true, "is_multi_region_trail": true, "include_global_service_events": true}
	stopped := map[string]any{"name": "main", "s3_bucket_name": "logs", "enable_logging": false, "is_multi_region_trail": true, "include_global_service_events": true}
	cases := []planRC{
		{addr: "aws_cloudtrail.t", actions: "delete", before: trail},
		{addr: "aws_cloudtrail.t", actions: "update", before: trail, after: stopped},
		{addr: "aws_cloudtrail.t", actions: "update", before: trail, after: map[string]any{"name": "main", "s3_bucket_name": "logs", "is_multi_region_trail": false}},
		{addr: "aws_cloudtrail.t", actions: "update", before: trail, after: map[string]any{"name": "main", "s3_bucket_name": "logs", "event_selector": []any{map[string]any{"include_management_events": false}}}},
		{addr: "aws_guardduty_detector.d", actions: "update", before: map[string]any{"enable": true, "arn": "arn:aws:guardduty:eu-west-1:111122223333:detector/abc"}, after: map[string]any{"enable": false, "arn": "arn:aws:guardduty:eu-west-1:111122223333:detector/abc"}},
		{addr: "aws_guardduty_detector.d", actions: "delete", before: map[string]any{"arn": "arn:aws:guardduty:eu-west-1:111122223333:detector/abc"}},
		{addr: "aws_config_configuration_recorder_status.s", actions: "update", before: map[string]any{"name": "default", "is_enabled": true}, after: map[string]any{"name": "default", "is_enabled": false}},
		{addr: "aws_config_configuration_recorder_status.s", actions: "delete", before: map[string]any{"name": "default", "is_enabled": true}},
		{addr: "aws_config_delivery_channel.c", actions: "delete", before: map[string]any{"name": "default"}},
	}
	for _, c := range cases {
		r := planOf(t, nil, c)
		if len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Reason, "--allow-audit-off "+c.addr) {
			t.Errorf("%s %s: want refusal, got %v", c.addr, c.actions, r.Problems)
		}
		if len(grantsWith(r, "cloudtrail:StopLogging"))+len(grantsWith(r, "cloudtrail:DeleteTrail"))+len(grantsWith(r, "config:StopConfigurationRecorder")) > 0 {
			t.Errorf("%s: granted a stop action without the flag", c.addr)
		}
	}
	AllowAuditOff("aws_cloudtrail.t")
	r := planOf(t, nil, planRC{addr: "aws_cloudtrail.t", actions: "update", before: trail, after: stopped})
	noProblems(t, r)
	if g := grantsWith(r, "cloudtrail:StopLogging"); len(g) != 1 || g[0].Resources[0] != "arn:aws:cloudtrail:eu-west-1:111122223333:trail/main" {
		t.Errorf("got %v", g)
	}
	// Allowing one resource doesn't allow another.
	r = planOf(t, nil, planRC{addr: "aws_cloudtrail.other", actions: "delete", before: trail})
	oneProblem(t, r, "--allow-audit-off")
}

func TestCloudTrailCreate(t *testing.T) {
	r := planOf(t, nil, planRC{addr: "aws_cloudtrail.t", actions: "create", after: map[string]any{"name": "main", "s3_bucket_name": "logs", "cloud_watch_logs_role_arn": "arn:aws:iam::111122223333:role/ct"}})
	noProblems(t, r)
	if len(grantsWith(r, "cloudtrail:StopLogging")) != 0 {
		t.Error("StopLogging on create")
	}
	if g := grantsWith(r, "iam:PassRole"); len(g) != 1 || g[0].Condition["StringEquals"]["iam:PassedToService"][0] != "cloudtrail.amazonaws.com" {
		t.Errorf("PassRole: %v", g)
	}
	oneProblem(t, planOf(t, nil, planRC{addr: "aws_cloudtrail.t", actions: "create", after: map[string]any{"name": "org", "s3_bucket_name": "logs", "is_organization_trail": true}}), "organization trails")
}

func TestExpectSensitive(t *testing.T) {
	p := rawPlan(t, nil,
		planRC{addr: "aws_iam_user.u", actions: "create", after: map[string]any{"name": "ci"}},
		planRC{addr: "aws_iam_user_policy.p", actions: "create", after: map[string]any{"name": "inline", "user": "ci", "policy": `{"Version":"2012-10-17","Statement":[]}`}},
		planRC{addr: "aws_iam_user_group_membership.m", actions: "create", after: map[string]any{"user": "ci", "groups": []any{"devs"}}},
		planRC{addr: "aws_kms_key.k", actions: "create", after: map[string]any{"tags_all": map[string]any{"app": "demo"}}},
		planRC{addr: "aws_cloudtrail.t", actions: "create", after: map[string]any{"name": "main", "s3_bucket_name": "logs"}},
	)
	e := ExpectSensitive(p, target)
	u := e.Users["ci"]
	if u == nil || !u.Created || !slices.Equal(u.InlineNames, []string{"inline"}) || !slices.Equal(u.Groups, []string{"devs"}) || !u.BoundaryKnown {
		t.Errorf("user: %+v", u)
	}
	if g := e.Groups["devs"]; g == nil || g.Created || !slices.Equal(g.Members, []string{"ci"}) {
		t.Errorf("group: %+v", g)
	}
	if len(e.Keys) != 1 || e.Keys[0].Tags["app"] != "demo" || !e.Keys[0].PolicyKnown || e.Keys[0].Policy != "" {
		t.Errorf("keys: %+v", e.Keys)
	}
	if len(e.Audit) != 1 || e.Audit[0].Want["s3_bucket_name"] != "logs" || e.Audit[0].Want["enable_logging"] != "true" {
		t.Errorf("audit: %+v", e.Audit)
	}
}

func TestTagChangesAreExact(t *testing.T) {
	arn := "arn:aws:kms:eu-west-1:111122223333:key/1234"
	r := planOf(t, nil, planRC{addr: "aws_kms_key.k", actions: "update",
		before: map[string]any{"arn": arn, "tags_all": map[string]any{"a": "1", "b": "2"}},
		after:  map[string]any{"arn": arn, "tags_all": map[string]any{"a": "9", "c": "3"}}})
	noProblems(t, r)
	tag, untag := grantsWith(r, "kms:TagResource"), grantsWith(r, "kms:UntagResource")
	if len(tag) != 1 || tag[0].Condition["StringEquals"]["aws:RequestTag/a"][0] != "9" || !slices.Equal(tag[0].Condition["ForAllValues:StringEquals"]["aws:TagKeys"], []string{"a", "c"}) {
		t.Errorf("tag: %+v", tag)
	}
	if len(untag) != 1 || !slices.Equal(untag[0].Condition["ForAllValues:StringEquals"]["aws:TagKeys"], []string{"b"}) {
		t.Errorf("untag: %+v", untag)
	}
	// No tag change: no tag grants.
	r = planOf(t, nil, planRC{addr: "aws_iam_user.u", actions: "update", before: map[string]any{"name": "u", "path": "/"}, after: map[string]any{"name": "u", "path": "/"}})
	if len(grantsWith(r, "iam:TagUser"))+len(grantsWith(r, "iam:UntagUser")) > 0 {
		t.Errorf("got %v", r.Grants)
	}
}

func TestUnknownDocumentsOnExistingEntitiesRefused(t *testing.T) {
	r := planOf(t, nil, planRC{addr: "aws_iam_user_policy.p", actions: "create", after: map[string]any{"name": "p", "user": "existing"}, unknown: map[string]any{"policy": true}})
	oneProblem(t, r, "not known until apply")
	r = planOf(t, nil,
		planRC{addr: "aws_iam_user.u", actions: "create", after: map[string]any{"name": "new"}},
		planRC{addr: "aws_iam_user_policy.p", actions: "create", after: map[string]any{"name": "p", "user": "new"}, unknown: map[string]any{"policy": true}})
	noProblems(t, r)
	arn := "arn:aws:kms:eu-west-1:111122223333:key/1234"
	r = planOf(t, nil, planRC{addr: "aws_kms_key.k", actions: "update", before: map[string]any{"arn": arn, "policy": "{}"}, after: map[string]any{"arn": arn}, unknown: map[string]any{"policy": true}})
	oneProblem(t, r, "not known until apply")
}

func TestKMSGuardedForOtherTypes(t *testing.T) {
	r := planOf(t, nil, planRC{addr: "aws_kms_grant.g", actions: "create", after: map[string]any{"key_id": "x"}})
	oneProblem(t, r, "must be mapped to exact ARNs")
}

func TestNoEmptyGrants(t *testing.T) {
	for _, typ := range Supported() {
		for _, a := range []string{"create", "update", "delete"} {
			v := map[string]any{"name": "n", "arn": "arn:aws:x:eu-west-1:111122223333:y/n", "user": "u", "group": "g", "policy_arn": "arn:aws:iam::aws:policy/P",
				"url": "https://issuer.example", "aws_service_name": "s.amazonaws.com", "s3_bucket_name": "b", "tags_all": map[string]any{"k": "v"}, "bucket": "b",
				"policy": "{}", "role": "r", "groups": []any{"g"}, "users": []any{"u"}, "target_key_id": "k", "target_key_arn": "arn:aws:kms:eu-west-1:111122223333:key/k",
				"key": "o", "function_name": "f", "queue_url": "https://q/n", "repository": "r", "log_group_name": "l", "alarm_name": "a", "rule": "r"}
			if typ == "aws_kms_alias" {
				v["name"] = "alias/n"
			}
			r := planOf(t, nil, planRC{addr: typ + ".x", actions: a, before: v, after: v})
			for _, g := range r.Grants {
				if len(g.Actions) == 0 || len(g.Resources) == 0 {
					t.Errorf("%s %s: empty grant %+v", typ, a, g)
				}
			}
		}
	}
}

func TestExpectRenamesAndUnknownSettings(t *testing.T) {
	p := rawPlan(t, nil,
		planRC{addr: "aws_iam_user.u", actions: "update", before: map[string]any{"name": "bob", "path": "/"}, after: map[string]any{"name": "robert", "path": "/", "tags_all": map[string]any{"team": "w3"}}},
		planRC{addr: "aws_cloudtrail.t", actions: "create", after: map[string]any{"name": "main", "s3_bucket_name": "logs"}, unknown: map[string]any{"kms_key_id": true}},
	)
	s := ExpectSensitive(p, target)
	if u := s.Users["robert"]; u == nil || u.OldName != "bob" || u.Created || !u.TagsKnown || u.Tags["team"] != "w3" {
		t.Errorf("user: %+v", s.Users["robert"])
	}
	if len(s.Audit) != 1 || !slices.Equal(s.Audit[0].Unknown, []string{"kms_key_id"}) || s.Region != "eu-west-1" {
		t.Errorf("audit: %+v", s.Audit)
	}
}
