package awsmap

import (
	"slices"
	"testing"
)

func TestECSServiceOnNewCluster(t *testing.T) {
	p := plan(
		rc("aws_ecs_cluster", "c", create, nil, map[string]any{"name": "apps", "id": nil, "arn": nil}),
		rc("aws_ecs_service", "s", create, nil, map[string]any{"name": "web", "cluster": nil, "iam_role": nil}),
	)
	withRefs(p, "aws_ecs_service.s", map[string]string{"cluster": "aws_ecs_cluster.c.id"})
	r := mustMap(t, p)
	if gs := grantsFor(r, "ecs:CreateService"); len(gs) != 1 || !slices.Equal(gs[0].Resources, []string{"arn:aws:ecs:eu-west-1:111122223333:service/apps/web"}) {
		t.Errorf("got %+v", gs)
	}
	checkGrants(t, r)
	// A cluster in another account is refused.
	r = Map(plan(rc("aws_ecs_service", "s", create, nil, map[string]any{"name": "web", "cluster": "arn:aws:ecs:eu-west-1:999999999999:cluster/x"})), target)
	if len(r.Problems) != 1 {
		t.Errorf("problems: %v", r.Problems)
	}
}
