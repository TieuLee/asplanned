package awsmap

import (
	"fmt"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// Lambda function settings, aliases and layers. Each is limited to the
// function or layer the plan names.
func init() {
	register(map[string]mapper{
		"aws_lambda_alias": {
			create: []string{"lambda:CreateAlias"},
			update: []string{"lambda:UpdateAlias"},
			delete: []string{"lambda:DeleteAlias"},
			arns:   lambdaFn("function_name", ""),
			extra:  reads,
		},
		"aws_lambda_function_event_invoke_config": {
			create: []string{"lambda:PutFunctionEventInvokeConfig"},
			update: []string{"lambda:UpdateFunctionEventInvokeConfig", "lambda:PutFunctionEventInvokeConfig"},
			delete: []string{"lambda:DeleteFunctionEventInvokeConfig"},
			arns:   lambdaFn("function_name", "qualifier"),
			extra:  reads,
		},
		// A function URL with authorization_type NONE makes the function
		// public, so URL changes are also limited to the planned auth type.
		"aws_lambda_function_url": {
			create: []string{"lambda:CreateFunctionUrlConfig"},
			update: []string{"lambda:UpdateFunctionUrlConfig"},
			delete: []string{"lambda:DeleteFunctionUrlConfig"},
			arns:   func(c ctx) ([]string, error) { return nil, nil }, // all grants come from extra
			extra:  extras(functionURLGrant, reads),
		},
		"aws_lambda_function_recursion_config": {
			// Deleting it sets recursive loop detection back to Terminate.
			create: []string{"lambda:PutFunctionRecursionConfig"},
			update: []string{"lambda:PutFunctionRecursionConfig"},
			delete: []string{"lambda:PutFunctionRecursionConfig"},
			arns:   lambdaFn("function_name", ""),
			extra:  reads,
		},
		"aws_lambda_provisioned_concurrency_config": {
			create: []string{"lambda:PutProvisionedConcurrencyConfig"},
			update: []string{"lambda:PutProvisionedConcurrencyConfig"},
			delete: []string{"lambda:DeleteProvisionedConcurrencyConfig"},
			arns: func(c ctx) ([]string, error) {
				// Allowed only on the alias or version, which is required.
				fn, err := lambdaFn("function_name", "")(c)
				if err != nil {
					return nil, err
				}
				q, err := c.need("qualifier")
				if err != nil {
					return nil, err
				}
				return []string{fn[0] + ":" + q}, nil
			},
			extra: reads,
		},
		// Publishing acts on the layer; deleting acts on the version, whose
		// number AWS chooses, so it comes from the state.
		"aws_lambda_layer_version": {
			create: []string{"lambda:PublishLayerVersion"},
			update: []string{"lambda:PublishLayerVersion"},
			delete: []string{"lambda:DeleteLayerVersion"},
			arns: func(c ctx) ([]string, error) {
				switch c.op {
				case tfplan.OpUpdate:
					return nil, nil // in-place changes make no API calls
				case tfplan.OpDelete:
					if skip, _ := c.rc.Change.Before["skip_destroy"].(bool); skip {
						return nil, nil
					}
					a, err := c.arnOf("arn", "lambda")
					return []string{a}, err
				}
				name, err := c.need("layer_name")
				if err != nil {
					return nil, err
				}
				return []string{fmt.Sprintf("arn:%s:lambda:%s:%s:layer:%s", c.t.Partition, c.t.Region, c.t.Account, name)}, nil
			},
			extra: extras(layerFromS3, reads),
		},
	})
	registerARNs(map[string]func(m tfplan.ResourceChange, t Target) (string, bool){
		"aws_lambda_alias": func(m tfplan.ResourceChange, t Target) (string, bool) {
			fn, ok1 := m.Value(tfplan.OpCreate, "function_name")
			n, ok2 := m.Value(tfplan.OpCreate, "name")
			if !ok1 || !ok2 {
				return "", false
			}
			if !strings.HasPrefix(fn, "arn:") {
				fn = fmt.Sprintf("arn:%s:lambda:%s:%s:function:%s", t.Partition, t.Region, t.Account, fn)
			}
			return fn + ":" + n, true
		},
	})
}

// lambdaFn returns the function's ARN from key, which may be a name or an
// ARN, or, if qualifierKey is set, the qualified ARN.
func lambdaFn(key, qualifierKey string) func(ctx) ([]string, error) {
	return func(c ctx) ([]string, error) {
		fn, err := c.need(key)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(fn, "arn:") {
			parts := strings.Split(fn, ":")
			if len(parts) < 7 || parts[1] != c.t.Partition || parts[2] != "lambda" || parts[5] != "function" {
				return nil, fmt.Errorf("%q is %q, which isn't a Lambda function ARN", key, fn)
			}
			fn = strings.Join(parts[:7], ":") // without a qualifier
		} else if strings.Contains(fn, ":") {
			return nil, fmt.Errorf("%q is %q; use the function's name or full ARN", key, fn)
		} else {
			fn = fmt.Sprintf("arn:%s:lambda:%s:%s:function:%s", c.t.Partition, c.t.Region, c.t.Account, fn)
		}
		// With a qualifier, only the alias or version is allowed.
		if qualifierKey != "" {
			if q := c.optional(qualifierKey, ""); q != "" {
				if err := policySafe(qualifierKey, q); err != nil {
					return nil, err
				}
				return []string{fn + ":" + q}, nil
			}
		}
		return []string{fn}, nil
	}
}

func functionURLGrant(c ctx) ([]Grant, error) {
	fns, err := lambdaFn("function_name", "qualifier")(c)
	if err != nil {
		return nil, err
	}
	act := map[tfplan.Op]string{tfplan.OpCreate: "lambda:CreateFunctionUrlConfig", tfplan.OpUpdate: "lambda:UpdateFunctionUrlConfig", tfplan.OpDelete: "lambda:DeleteFunctionUrlConfig"}[c.op]
	g := Grant{Actions: []string{act}, Resources: fns}
	if c.op != tfplan.OpDelete {
		auth, err := c.need("authorization_type")
		if err != nil {
			return nil, err
		}
		g.Condition = map[string]map[string][]string{"StringEquals": {"lambda:FunctionUrlAuthType": {auth}}}
	}
	return []Grant{g}, nil
}

// layerFromS3 allows reading the layer's zip from S3, if it comes from there:
// Lambda reads it with the caller's permissions.
func layerFromS3(c ctx) ([]Grant, error) {
	if c.op != tfplan.OpCreate {
		return nil, nil
	}
	if v, set := c.rc.Change.After["s3_bucket"]; (!set || v == nil || v == "") && c.rc.Change.AfterUnknown["s3_bucket"] != true {
		return nil, nil
	}
	b, err := c.need("s3_bucket")
	if err != nil {
		return nil, err
	}
	k, err := c.needRaw("s3_key") // keys may contain * and ?: escaped below
	if err != nil {
		return nil, err
	}
	return []Grant{{
		Actions:   []string{"s3:GetObject", "s3:GetObjectVersion"},
		Resources: []string{fmt.Sprintf("arn:%s:s3:::%s/%s", c.t.Partition, b, escapeIAM.Replace(strings.TrimPrefix(k, "/")))},
	}}, nil
}
