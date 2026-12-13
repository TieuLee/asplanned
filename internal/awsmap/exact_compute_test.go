package awsmap

import (
	"slices"
	"testing"
)

func TestECSServiceOnNewCluster(t *testing.T) {
	p := plan(
		rc("aws_ecs_cluster", "c", create, nil, map[string]any{"name": "apps", "id": nil, "arn": nil}),
		rc("aws_ecs_task_definition", "t", create, nil, map[string]any{"family": "web", "arn": nil}),
		rc("aws_ecs_service", "s", create, nil, map[string]any{"name": "web", "cluster": nil, "task_definition": nil, "iam_role": nil, "enable_execute_command": false}),
	)
	withRefs(p, "aws_ecs_service.s", map[string]string{"cluster": "aws_ecs_cluster.c.id", "task_definition": "aws_ecs_task_definition.t.arn"})
	r := mustMap(t, p)
	gs := grantsFor(r, "ecs:CreateService")
	if len(gs) != 1 || !slices.Equal(gs[0].Resources, []string{"arn:aws:ecs:eu-west-1:111122223333:service/apps/web"}) {
		t.Fatalf("got %+v", gs)
	}
	// Only the planned task definition (any revision of its family, which
	// AWS numbers), and without execute-command.
	if got := gs[0].Condition["ArnLikeIfExists"]["ecs:task-definition"]; !slices.Equal(got, []string{"arn:aws:ecs:eu-west-1:111122223333:task-definition/web:*"}) {
		t.Errorf("task definition: %v", got)
	}
	if got := gs[0].Condition["StringEqualsIfExists"]["ecs:enable-execute-command"]; !slices.Equal(got, []string{"false"}) {
		t.Errorf("exec: %v", got)
	}
	// (The task definition itself is in the actions-only tier here.)
	// A cluster in another account is refused.
	r = Map(plan(rc("aws_ecs_service", "s", create, nil, map[string]any{"name": "web", "task_definition": "web:1", "cluster": "arn:aws:ecs:eu-west-1:999999999999:cluster/x"})), target)
	if len(r.Problems) != 1 {
		t.Errorf("problems: %v", r.Problems)
	}
}

func TestECSServiceUpdateKeepsTaskDefinition(t *testing.T) {
	before := map[string]any{"name": "web", "cluster": "arn:aws:ecs:eu-west-1:111122223333:cluster/apps", "task_definition": "arn:aws:ecs:eu-west-1:111122223333:task-definition/web:3", "desired_count": 1}
	after := map[string]any{"name": "web", "cluster": "arn:aws:ecs:eu-west-1:111122223333:cluster/apps", "task_definition": "arn:aws:ecs:eu-west-1:111122223333:task-definition/web:3", "desired_count": 2}
	for _, op := range [][]string{{"update"}, {"delete"}} {
		a := after
		if op[0] == "delete" {
			a = nil
		}
		r := mustMap(t, plan(rc("aws_ecs_service", "s", op, before, a)))
		gs := grantsFor(r, "ecs:UpdateService")
		if len(gs) != 1 || !slices.Equal(gs[0].Condition["ArnLikeIfExists"]["ecs:task-definition"], []string{"arn:aws:ecs:eu-west-1:111122223333:task-definition/web:3"}) {
			t.Errorf("%s: %+v", op[0], gs)
		}
	}
}
