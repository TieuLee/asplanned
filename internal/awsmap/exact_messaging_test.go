package awsmap

import (
	"slices"
	"testing"
)

func TestSubscribeLimitedToEndpoint(t *testing.T) {
	topic := "arn:aws:sns:eu-west-1:111122223333:t"
	q := "arn:aws:sqs:eu-west-1:111122223333:q"
	r := mustMap(t, plan(rc("aws_sns_topic_subscription", "s", create, nil, map[string]any{"topic_arn": topic, "protocol": "sqs", "endpoint": q})))
	gs := grantsFor(r, "sns:Subscribe")
	if len(gs) != 1 || gs[0].Resources[0] != topic {
		t.Fatalf("subscribe: %+v", gs)
	}
	se := gs[0].Condition["StringEquals"]
	if !slices.Equal(se["sns:Protocol"], []string{"sqs"}) || !slices.Equal(se["sns:Endpoint"], []string{q}) {
		t.Errorf("condition: %v", gs[0].Condition)
	}
	checkGrants(t, r)

	// An endpoint created in the same plan is followed.
	p := plan(
		rc("aws_sqs_queue", "q", create, nil, map[string]any{"name": "q", "arn": nil}),
		rc("aws_sns_topic_subscription", "s", create, nil, map[string]any{"topic_arn": topic, "protocol": "sqs", "endpoint": nil}),
	)
	withRefs(p, "aws_sns_topic_subscription.s", map[string]string{"endpoint": "aws_sqs_queue.q.arn"})
	r = mustMap(t, p)
	if se := grantsFor(r, "sns:Subscribe")[0].Condition["StringEquals"]; !slices.Equal(se["sns:Endpoint"], []string{q}) {
		t.Errorf("followed endpoint: %v", se)
	}

	// An endpoint that can't be known fails closed.
	r = Map(plan(rc("aws_sns_topic_subscription", "s", create, nil, map[string]any{"topic_arn": topic, "protocol": "https", "endpoint": nil})), target)
	if len(r.Problems) != 1 {
		t.Errorf("unknown endpoint: %v", r.Problems)
	}
}

func TestRedrivePolicyOnQueue(t *testing.T) {
	r := mustMap(t, plan(rc("aws_sqs_queue_redrive_policy", "r", create, nil, map[string]any{"queue_url": "https://sqs.eu-west-1.amazonaws.com/111122223333/main"})))
	if gs := grantsFor(r, "sqs:SetQueueAttributes"); len(gs) != 1 || gs[0].Resources[0] != "arn:aws:sqs:eu-west-1:111122223333:main" {
		t.Errorf("got %+v", gs)
	}
}

func TestUnsetRoleOnUpdateIsIgnored(t *testing.T) {
	before := map[string]any{"topic_arn": "arn:aws:sns:eu-west-1:111122223333:t", "subscription_role_arn": "", "raw_message_delivery": false}
	after := map[string]any{"topic_arn": "arn:aws:sns:eu-west-1:111122223333:t", "subscription_role_arn": "", "raw_message_delivery": true}
	r := mustMap(t, plan(rc("aws_sns_topic_subscription", "s", []string{"update"}, before, after)))
	if len(grantsFor(r, "iam:PassRole")) != 0 {
		t.Errorf("PassRole for an unset role: %+v", r.Grants)
	}
}
