package awsmap

import (
	"slices"
	"testing"
)

func TestSchedulePassesOnlyItsRole(t *testing.T) {
	p := plan(
		rc("aws_iam_role", "r", create, nil, map[string]any{"name": "sched", "arn": nil}),
		rc("aws_scheduler_schedule", "s", create, nil, map[string]any{"name": "tick", "group_name": nil,
			"target": []any{map[string]any{"arn": "arn:aws:sqs:eu-west-1:111122223333:q"}}}),
	)
	p.ResourceChanges[1].Change.AfterUnknown["target"] = []any{map[string]any{"role_arn": true}}
	// target is a block list: its expressions are a list of objects.
	withRefs(p, "aws_scheduler_schedule.s", nil)
	p.Configuration.RootModule.Resources[0].Expressions["target"] = []byte(`[{"role_arn":{"references":["aws_iam_role.r.arn","aws_iam_role.r"]}}]`)
	r := mustMap(t, p)
	if gs := grantsFor(r, "scheduler:CreateSchedule"); len(gs) != 1 || !slices.Equal(gs[0].Resources, []string{"arn:aws:scheduler:eu-west-1:111122223333:schedule/default/tick"}) {
		t.Errorf("schedule: %+v", gs)
	}
	gs := grantsFor(r, "iam:PassRole")
	if len(gs) != 1 || !slices.Equal(gs[0].Resources, []string{"arn:aws:iam::111122223333:role/sched"}) ||
		!slices.Equal(gs[0].Condition["StringEquals"]["iam:PassedToService"], []string{"scheduler.amazonaws.com"}) {
		t.Errorf("passrole: %+v", gs)
	}
	checkGrants(t, r)
}

func TestSubscriptionFilterDestination(t *testing.T) {
	r := mustMap(t, plan(rc("aws_cloudwatch_log_subscription_filter", "f", create, nil, map[string]any{
		"log_group_name": "/app", "destination_arn": "arn:aws:lambda:eu-west-1:111122223333:function:ship"})))
	gs := grantsFor(r, "logs:PutSubscriptionFilter")
	if len(gs) != 1 || !slices.Equal(gs[0].Resources, []string{"arn:aws:logs:eu-west-1:111122223333:log-group:/app", "arn:aws:logs:eu-west-1:111122223333:log-group:/app:*"}) {
		t.Errorf("got %+v", gs)
	}
}
