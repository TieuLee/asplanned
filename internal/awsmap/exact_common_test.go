package awsmap

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// rc builds one managed AWS resource change. after values that are nil are
// marked unknown.
func rc(typ, name string, actions []string, before, after map[string]any) tfplan.ResourceChange {
	unknown := map[string]any{}
	a := map[string]any{}
	for k, v := range after {
		if v == nil {
			unknown[k] = true
			continue
		}
		a[k] = v
	}
	if after == nil {
		a = nil
	}
	return tfplan.ResourceChange{
		Address: typ + "." + name, Mode: "managed", Type: typ, Name: name,
		ProviderName: "registry.terraform.io/hashicorp/aws",
		Change:       tfplan.Change{Actions: actions, Before: before, After: a, AfterUnknown: unknown},
	}
}

var create = []string{"create"}

// withRefs adds a configuration where resource addr's key refers to ref.
func withRefs(p *tfplan.Plan, addr string, refs map[string]string) *tfplan.Plan {
	exprs := map[string]json.RawMessage{}
	for k, ref := range refs {
		b, _ := json.Marshal(map[string]any{"references": []string{ref, ref[:strings.LastIndex(ref, ".")]}})
		exprs[k] = b
	}
	if p.Configuration == nil {
		p.Configuration = &tfplan.Config{}
	}
	p.Configuration.RootModule.Resources = append(p.Configuration.RootModule.Resources, tfplan.ConfigResource{Address: addr, Expressions: exprs})
	return p
}

func plan(rcs ...tfplan.ResourceChange) *tfplan.Plan {
	return &tfplan.Plan{FormatVersion: "1.2", ResourceChanges: rcs}
}

// grantsFor returns the resources and conditions of grants allowing action.
func grantsFor(r Result, action string) []Grant {
	var out []Grant
	for _, g := range r.Grants {
		if slices.ContainsFunc(g.Actions, func(a string) bool { return strings.EqualFold(a, action) }) {
			out = append(out, g)
		}
	}
	return out
}

func mustMap(t *testing.T, p *tfplan.Plan) Result {
	t.Helper()
	r := Map(p, target)
	if len(r.Problems) > 0 {
		t.Fatalf("problems: %v", r.Problems)
	}
	return r
}

// checkGrants checks a result's grants: every write exists in AWS's
// reference and is limited to resources in the account (never "*"), and
// every grant on "*" is reads only.
func checkGrants(t *testing.T, r Result) {
	t.Helper()
	sarTable()
	for _, g := range r.Grants {
		for _, a := range g.Actions {
			if IsRead(a) {
				continue
			}
			if _, ok := sar.Actions[strings.ToLower(a)]; !ok {
				t.Errorf("%s is not an AWS action", a)
			}
			for _, res := range g.Resources {
				if res == "*" {
					t.Errorf("write %s on *", a)
				}
			}
		}
	}
}

func TestExactTypesRegistered(t *testing.T) {
	// Not exact: PutCompositeAlarm is checked on alarm:*, and SNS data
	// protection policies aren't available in every region to test.
	for _, typ := range []string{"aws_cloudwatch_composite_alarm", "aws_sns_topic_data_protection_policy"} {
		if _, ok := mappers[typ]; ok {
			t.Errorf("%s shouldn't be exact", typ)
		}
	}
	for _, typ := range []string{
		"aws_s3_bucket_replication_configuration", "aws_s3_bucket_accelerate_configuration", "aws_s3_bucket_object_lock_configuration",
		"aws_s3_bucket_intelligent_tiering_configuration", "aws_s3_bucket_inventory", "aws_s3_bucket_analytics_configuration",
		"aws_s3_bucket_metric", "aws_s3_bucket_object", "aws_dynamodb_resource_policy",
		"aws_db_subnet_group", "aws_db_parameter_group", "aws_rds_cluster_parameter_group", "aws_db_option_group",
		"aws_elasticache_subnet_group", "aws_elasticache_parameter_group", "aws_redshift_subnet_group", "aws_redshift_parameter_group",
		"aws_route53_record",
		"aws_lambda_alias", "aws_lambda_function_event_invoke_config", "aws_lambda_function_url", "aws_lambda_function_recursion_config",
		"aws_lambda_provisioned_concurrency_config", "aws_lambda_layer_version",
		"aws_secretsmanager_secret_version", "aws_secretsmanager_secret_policy", "aws_secretsmanager_secret_rotation",
		"aws_cloudwatch_log_stream", "aws_cloudwatch_log_subscription_filter", "aws_cloudwatch_dashboard",
		"aws_cloudwatch_event_bus", "aws_cloudwatch_event_archive", "aws_scheduler_schedule_group", "aws_scheduler_schedule",
		"aws_sns_topic_subscription", "aws_sqs_queue_redrive_policy", "aws_sqs_queue_redrive_allow_policy",
		"aws_ecs_service", "aws_ecs_cluster_capacity_providers", "aws_key_pair", "aws_placement_group",
	} {
		if _, ok := mappers[typ]; !ok {
			t.Errorf("%s isn't mapped", typ)
		}
		if sensitiveType(typ) {
			t.Errorf("%s belongs to a guarded service", typ)
		}
	}
}

func TestSafeRefusesWildcards(t *testing.T) {
	for _, name := range []string{"*", "app-*", "a?c", "${aws:username}"} {
		r := Map(plan(rc("aws_db_subnet_group", "g", create, nil, map[string]any{"name": name})), target)
		if len(r.Problems) != 1 || len(r.Grants) != 0 {
			t.Errorf("name %q: grants=%v problems=%v", name, r.Grants, r.Problems)
		}
	}
}

func TestNamePrefixMatchesGeneratedNamesOnly(t *testing.T) {
	r := mustMap(t, plan(rc("aws_db_parameter_group", "g", create, nil, map[string]any{"name": nil, "name_prefix": "app-"})))
	want := "arn:aws:rds:eu-west-1:111122223333:pg:app-" + strings.Repeat("?", 26)
	if gs := grantsFor(r, "rds:CreateDBParameterGroup"); len(gs) != 1 || !slices.Equal(gs[0].Resources, []string{want}) {
		t.Errorf("got %+v, want %s", gs, want)
	}
	checkGrants(t, r)
	// Unknown name without a prefix fails closed.
	r = Map(plan(rc("aws_db_parameter_group", "g", create, nil, map[string]any{"name": nil})), target)
	if len(r.Problems) != 1 {
		t.Errorf("unknown name: %v", r.Problems)
	}
}

func TestDeleteUsesStateName(t *testing.T) {
	r := mustMap(t, plan(rc("aws_key_pair", "k", []string{"delete"}, map[string]any{"key_name": "old"}, nil)))
	if gs := grantsFor(r, "ec2:DeleteKeyPair"); len(gs) != 1 || gs[0].Resources[0] != "arn:aws:ec2:eu-west-1:111122223333:key-pair/old" {
		t.Errorf("got %+v", gs)
	}
}

func TestReferencesToNewTypesResolve(t *testing.T) {
	// An archive of an event bus created in the same plan.
	p := plan(
		rc("aws_cloudwatch_event_bus", "b", create, nil, map[string]any{"name": "bus", "arn": nil}),
		rc("aws_cloudwatch_event_archive", "a", create, nil, map[string]any{"name": "arch", "event_source_arn": nil}),
	)
	withRefs(p, "aws_cloudwatch_event_archive.a", map[string]string{"event_source_arn": "aws_cloudwatch_event_bus.b.arn"})
	r := mustMap(t, p)
	gs := grantsFor(r, "events:CreateArchive")
	if len(gs) != 1 || !slices.Contains(gs[0].Resources, "arn:aws:events:eu-west-1:111122223333:event-bus/bus") {
		t.Errorf("archive: %+v", gs)
	}
	checkGrants(t, r)
}

func TestNewServicesGetReads(t *testing.T) {
	r := mustMap(t, plan(rc("aws_db_subnet_group", "g", create, nil, map[string]any{"name": "g"})))
	var reads []string
	for _, g := range r.Grants {
		if slices.Equal(g.Resources, []string{"*"}) {
			reads = append(reads, g.Actions...)
		}
	}
	if !slices.Contains(reads, "rds:DescribeDBSubnetGroups") {
		t.Errorf("reads: %v", reads)
	}
	for _, a := range reads {
		if !IsRead(a) {
			t.Errorf("%s on * isn't a read", a)
		}
	}
}

func TestKMSNeedsKeyARN(t *testing.T) {
	key := "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	r := mustMap(t, plan(rc("aws_cloudwatch_event_bus", "b", create, nil, map[string]any{"name": "bus", "kms_key_identifier": key})))
	if gs := grantsFor(r, "kms:GenerateDataKey"); len(gs) != 1 || gs[0].Resources[0] != key {
		t.Errorf("kms: %+v", gs)
	}
	r = Map(plan(rc("aws_cloudwatch_event_bus", "b", create, nil, map[string]any{"name": "bus", "kms_key_identifier": "alias/x"})), target)
	if len(r.Problems) != 1 {
		t.Errorf("alias should be refused: %v", r.Problems)
	}
}

func TestReusedBuildersRefuseWildcards(t *testing.T) {
	for _, c := range []tfplan.ResourceChange{
		rc("aws_s3_bucket_replication_configuration", "r", create, nil, map[string]any{"bucket": "*", "role": "arn:aws:iam::111122223333:role/r"}),
		rc("aws_s3_bucket_object_lock_configuration", "l", create, nil, map[string]any{"bucket": "b?"}),
		rc("aws_sqs_queue_redrive_policy", "q", create, nil, map[string]any{"queue_url": "https://sqs.eu-west-1.amazonaws.com/111122223333/*"}),
	} {
		if r := Map(plan(c), target); len(r.Problems) != 1 || len(r.Grants) != 0 {
			t.Errorf("%s: grants=%v problems=%v", c.Type, r.Grants, r.Problems)
		}
	}
	// S3 keys may contain wildcards: they're escaped.
	r := mustMap(t, plan(rc("aws_s3_bucket_object", "o", create, nil, map[string]any{"bucket": "b", "key": "logs/*"})))
	if gs := grantsFor(r, "s3:PutObject"); len(gs) != 1 || gs[0].Resources[0] != "arn:aws:s3:::b/logs/${*}" {
		t.Errorf("got %+v", gs)
	}
}

func TestReadsAreConfigOnly(t *testing.T) {
	for _, a := range []string{"secretsmanager:GetSecretValue", "s3:GetObject", "ssm:GetParameters", "dynamodb:GetItem", "logs:GetLogEvents", "ecr:GetDownloadUrlForLayer", "s3:PutObject", "dynamodb:BatchGetItem", "scheduler:GetSchedule", "redshift:GetClusterCredentials", "lambda:GetFunctionConfiguration"} {
		if configRead(strings.ToLower(a)) {
			t.Errorf("%s allowed as a configuration read", a)
		}
	}
	for _, a := range []string{"rds:DescribeDBSubnetGroups", "route53:GetChange", "scheduler:GetScheduleGroup", "sns:ListTagsForResource"} {
		if !configRead(strings.ToLower(a)) {
			t.Errorf("%s should be allowed", a)
		}
	}
}
