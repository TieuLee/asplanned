package awsmap

import (
	"slices"
	"testing"
)

func TestSecretVersionOnNewSecret(t *testing.T) {
	p := plan(
		rc("aws_secretsmanager_secret", "s", create, nil, map[string]any{"name": "app", "arn": nil, "id": nil}),
		rc("aws_secretsmanager_secret_version", "v", create, nil, map[string]any{"secret_id": nil, "secret_string": "x"}),
	)
	withRefs(p, "aws_secretsmanager_secret_version.v", map[string]string{"secret_id": "aws_secretsmanager_secret.s.id"})
	r := mustMap(t, p)
	want := []string{"arn:aws:secretsmanager:eu-west-1:111122223333:secret:app-??????"}
	for _, a := range []string{"secretsmanager:PutSecretValue", "secretsmanager:GetSecretValue"} {
		if gs := grantsFor(r, a); len(gs) != 1 || !slices.Equal(gs[0].Resources, want) {
			t.Errorf("%s: %+v", a, gs)
		}
	}
	checkGrants(t, r)
}

func TestRotationInvokesOnlyItsFunction(t *testing.T) {
	fn := "arn:aws:lambda:eu-west-1:111122223333:function:rotate"
	r := mustMap(t, plan(rc("aws_secretsmanager_secret_rotation", "r", create, nil, map[string]any{
		"secret_id": "arn:aws:secretsmanager:eu-west-1:111122223333:secret:app-AbCdEf", "rotation_lambda_arn": fn})))
	if gs := grantsFor(r, "lambda:InvokeFunction"); len(gs) != 1 || !slices.Equal(gs[0].Resources, []string{fn}) {
		t.Errorf("got %+v", gs)
	}
}
