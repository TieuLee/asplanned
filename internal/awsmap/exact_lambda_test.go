package awsmap

import (
	"slices"
	"testing"
)

func TestFunctionURLLimitedToAuthType(t *testing.T) {
	r := mustMap(t, plan(rc("aws_lambda_function_url", "u", create, nil, map[string]any{"function_name": "fn", "authorization_type": "AWS_IAM"})))
	gs := grantsFor(r, "lambda:CreateFunctionUrlConfig")
	if len(gs) != 1 || !slices.Equal(gs[0].Condition["StringEquals"]["lambda:FunctionUrlAuthType"], []string{"AWS_IAM"}) {
		t.Errorf("got %+v", gs)
	}
	if !slices.Equal(gs[0].Resources, []string{"arn:aws:lambda:eu-west-1:111122223333:function:fn"}) {
		t.Errorf("resources: %v", gs[0].Resources)
	}
	checkGrants(t, r)
}

func TestLambdaFunctionARNs(t *testing.T) {
	// A qualified ARN is limited to the function and the qualifier.
	r := mustMap(t, plan(rc("aws_lambda_provisioned_concurrency_config", "p", create, nil, map[string]any{
		"function_name": "arn:aws:lambda:eu-west-1:111122223333:function:fn", "qualifier": "live"})))
	if gs := grantsFor(r, "lambda:PutProvisionedConcurrencyConfig"); len(gs) != 1 || !slices.Equal(gs[0].Resources, []string{"arn:aws:lambda:eu-west-1:111122223333:function:fn:live"}) {
		t.Errorf("got %+v", gs)
	}
	// Another service's ARN is refused.
	r = Map(plan(rc("aws_lambda_alias", "a", create, nil, map[string]any{"function_name": "arn:aws:sqs:eu-west-1:111122223333:q", "name": "live"})), target)
	if len(r.Problems) != 1 {
		t.Errorf("problems: %v", r.Problems)
	}
}

func TestLayerVersionDeleteIsTheVersion(t *testing.T) {
	v := "arn:aws:lambda:eu-west-1:111122223333:layer:deps:3"
	r := mustMap(t, plan(rc("aws_lambda_layer_version", "l", []string{"delete"}, map[string]any{"layer_name": "deps", "arn": v}, nil)))
	if gs := grantsFor(r, "lambda:DeleteLayerVersion"); len(gs) != 1 || gs[0].Resources[0] != v {
		t.Errorf("got %+v", gs)
	}
	r = mustMap(t, plan(rc("aws_lambda_layer_version", "l", create, nil, map[string]any{"layer_name": "deps", "s3_bucket": "b", "s3_key": "deps.zip"})))
	if gs := grantsFor(r, "s3:GetObject"); len(gs) != 1 || gs[0].Resources[0] != "arn:aws:s3:::b/deps.zip" {
		t.Errorf("s3: %+v", gs)
	}
}
