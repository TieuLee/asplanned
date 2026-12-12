// Package awsmap maps planned changes to the AWS API actions and resource ARNs
// that applying them needs.
package awsmap

import (
	"fmt"
	"sort"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// Target is where the plan applies.
type Target struct {
	Partition string // usually "aws"
	Region    string
	Account   string
}

// Grant is a set of actions allowed on a set of resources, optionally with an
// IAM condition block.
type Grant struct {
	Actions   []string
	Resources []string
	Condition map[string]map[string][]string
}

// Tier says how tightly a resource's permissions are limited.
type Tier string

const (
	// TierExact: actions limited to the resource ARNs in the plan.
	TierExact Tier = "exact"
	// TierActions: actions limited to the ones the resource type needs, on
	// any resource. Action data comes from pike.
	TierActions Tier = "actions-only"
)

// Result is the outcome of mapping one plan.
type Result struct {
	Grants   []Grant
	Reads    []string        // extra read actions needed by actions-only resources
	Tiers    map[string]Tier // resource address -> tier
	Notes    []Problem       // actions left out of actions-only resources
	Problems []Problem
}

// Problem is a change asplanned can't scope. Any problem stops the run.
type Problem struct {
	Address string
	Reason  string
}

func (p Problem) String() string { return p.Address + ": " + p.Reason }

// mapper describes one resource type.
type mapper struct {
	create, update, delete []string
	// arns returns the resource ARNs for an operation, or an error if the
	// name isn't known at plan time. Returning no ARNs means all grants come
	// from extra.
	arns func(c ctx) ([]string, error)
	// extra returns grants on other resources or with conditions, such as
	// iam:PassRole on the role a Lambda function uses. Optional.
	extra func(c ctx) ([]Grant, error)
}

// ctx is what an ARN builder needs to know about one change.
type ctx struct {
	p  *tfplan.Plan
	rc tfplan.ResourceChange
	op tfplan.Op
	t  Target
}

// IsAWS reports whether a provider address is the AWS provider.
func IsAWS(providerName string) bool {
	return strings.HasSuffix(providerName, "/hashicorp/aws")
}

// Supported lists the resource types asplanned knows.
func Supported() []string {
	var s []string
	for k := range mappers {
		s = append(s, k)
	}
	sort.Strings(s)
	return s
}

// Map works out the grants for a plan. Changes to non-AWS providers need no
// AWS permissions and are skipped. Resource types asplanned maps itself are
// limited to exact ARNs; other types in pike's data get their actions on any
// resource; anything else, and names that aren't known until apply, are
// problems.
func Map(p *tfplan.Plan, t Target) Result {
	res := Result{Tiers: map[string]Tier{}}
	reads := map[string]bool{}
	for _, rc := range p.ResourceChanges {
		if !rc.IsManaged() || !IsAWS(rc.ProviderName) {
			continue
		}
		ops := rc.Change.Ops()
		if len(ops) == 0 {
			continue
		}
		m, exact := mappers[rc.Type]
		for _, op := range ops {
			if !exact {
				acts, ok := pikeActions(rc, op)
				if !ok {
					res.Problems = append(res.Problems, Problem{rc.Address, fmt.Sprintf("resource type %s is not supported yet", rc.Type)})
					break
				}
				var writes []string
				passRole := false
				for _, a := range acts {
					switch {
					case IsRead(a):
						reads[a] = true
					case a == "iam:PassRole":
						passRole = true
					case guarded(a, rc.Type):
						res.Notes = append(res.Notes, Problem{rc.Address, "left out " + a + " (only allowed for resources of that service)"})
					default:
						writes = append(writes, a)
					}
				}
				if len(writes) > 0 {
					res.Grants = append(res.Grants, Grant{Actions: writes, Resources: []string{"*"}})
				}
				if passRole && op != tfplan.OpDelete {
					roles := ctx{p, rc, op, t}.roleARNs()
					if len(roles) == 0 {
						res.Notes = append(res.Notes, Problem{rc.Address, "left out iam:PassRole (no role ARN found in the plan for this resource)"})
					} else {
						res.Grants = append(res.Grants, Grant{Actions: []string{"iam:PassRole"}, Resources: roles})
					}
				}
				res.Tiers[rc.Address] = TierActions
				continue
			}
			c := ctx{p, rc, op, t}
			arns, err := m.arns(c)
			if err != nil {
				res.Problems = append(res.Problems, Problem{rc.Address, err.Error()})
				continue
			}
			var actions []string
			switch op {
			case tfplan.OpCreate:
				actions = m.create
			case tfplan.OpUpdate:
				actions = m.update
			case tfplan.OpDelete:
				actions = m.delete
			}
			if len(arns) > 0 {
				res.Grants = append(res.Grants, Grant{Actions: actions, Resources: arns})
			}
			if m.extra != nil {
				more, err := m.extra(c)
				if err != nil {
					res.Problems = append(res.Problems, Problem{rc.Address, err.Error()})
					continue
				}
				res.Grants = append(res.Grants, more...)
			}
			res.Tiers[rc.Address] = TierExact
		}
	}
	for a := range reads {
		res.Reads = append(res.Reads, a)
	}
	sort.Strings(res.Reads)
	return res
}

// guardedServices are services whose write actions are only allowed on
// actions-only resources of the same service. Granting them on any resource
// for another service's resource could let a provider escalate privileges
// (for example attaching a role to any instance profile) or turn off audit
// logging. The resource type prefixes say which resources may use them.
var guardedServices = map[string][]string{
	"iam":           {"aws_iam_"},
	"sts":           {},
	"organizations": {"aws_organizations_"},
	"cloudtrail":    {"aws_cloudtrail"},
	"guardduty":     {"aws_guardduty_"},
	"config":        {"aws_config_"},
}

func guarded(action, resourceType string) bool {
	if action == "iam:CreateServiceLinkedRole" {
		return false
	}
	svc, _, _ := strings.Cut(action, ":")
	prefixes, ok := guardedServices[svc]
	if !ok {
		return false
	}
	for _, p := range prefixes {
		if strings.HasPrefix(resourceType, p) {
			return false
		}
	}
	return true
}

// roleARNs finds the IAM role ARNs an actions-only resource names, such as
// role_arn or node_role_arn, following references to roles in the same plan.
func (c ctx) roleARNs() []string {
	seen := map[string]bool{}
	keys := map[string]bool{}
	for k := range c.rc.Change.After {
		keys[k] = true
	}
	for k := range c.rc.Change.AfterUnknown {
		keys[k] = true
	}
	for k := range keys {
		if !strings.Contains(k, "role") {
			continue
		}
		if v, ok := c.p.Resolve(c.rc, c.op, k, c.derive); ok && strings.HasPrefix(v, "arn:") && strings.Contains(v, ":role/") {
			seen[v] = true
		}
	}
	var out []string
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// SupportedActionsOnly lists the resource types covered by the actions-only
// tier (pike's data), excluding types asplanned maps exactly.
func SupportedActionsOnly() []string {
	var s []string
	for k := range pikeTable() {
		if _, ok := mappers[k]; !ok {
			s = append(s, k)
		}
	}
	sort.Strings(s)
	return s
}

// need returns a known value for key, following references to other
// resources created in the same plan.
func (c ctx) need(key string) (string, error) {
	v, ok := c.p.Resolve(c.rc, c.op, key, c.derive)
	if !ok {
		return "", fmt.Errorf("%q is not known until apply, so asplanned can't scope it; set it to a fixed value, or apply the resources it depends on first", key)
	}
	return v, nil
}

// optional returns key's value for this change, or def if it isn't set.
func (c ctx) optional(key, def string) string {
	if v, ok := c.rc.Value(c.op, key); ok {
		return v
	}
	return def
}

// idAttrs says which attribute holds the id of types whose id is their name.
var idAttrs = map[string]string{
	"aws_s3_bucket":               "bucket",
	"aws_iam_role":                "name",
	"aws_cloudwatch_log_group":    "name",
	"aws_dynamodb_table":          "name",
	"aws_lambda_function":         "function_name",
	"aws_ecr_repository":          "name",
	"aws_ssm_parameter":           "name",
	"aws_cloudwatch_metric_alarm": "alarm_name",
}

// derive works out attributes of a resource created in the same plan, so
// references like aws_s3_bucket.b.id or aws_iam_role.r.arn can be followed.
func (c ctx) derive(m tfplan.ResourceChange, attr string) (string, bool) {
	if v, ok := m.Value(tfplan.OpCreate, attr); ok {
		return v, true
	}
	switch attr {
	case "id":
		if m.Type == "aws_sqs_queue" { // an SQS queue's id is its URL
			if n, ok := m.Value(tfplan.OpCreate, "name"); ok {
				return fmt.Sprintf("https://sqs.%s.amazonaws.com/%s/%s", c.t.Region, c.t.Account, n), true
			}
		}
		if a, ok := idAttrs[m.Type]; ok {
			return m.Value(tfplan.OpCreate, a)
		}
	case "arn":
		if b, ok := arnBuilders[m.Type]; ok {
			return b(m, c.t)
		}
	}
	return "", false
}

// arnBuilders build a planned resource's ARN from its known name, for
// following references to .arn.
var arnBuilders = map[string]func(m tfplan.ResourceChange, t Target) (string, bool){
	"aws_iam_role":             func(m tfplan.ResourceChange, t Target) (string, bool) { return iamARN(m, t, "role") },
	"aws_iam_policy":           func(m tfplan.ResourceChange, t Target) (string, bool) { return iamARN(m, t, "policy") },
	"aws_sqs_queue":            named("name", "arn:%s:sqs:%s:%s:%s"),
	"aws_sns_topic":            named("name", "arn:%s:sns:%s:%s:%s"),
	"aws_dynamodb_table":       named("name", "arn:%s:dynamodb:%s:%s:table/%s"),
	"aws_lambda_function":      named("function_name", "arn:%s:lambda:%s:%s:function:%s"),
	"aws_ecr_repository":       named("name", "arn:%s:ecr:%s:%s:repository/%s"),
	"aws_cloudwatch_log_group": named("name", "arn:%s:logs:%s:%s:log-group:%s"),
	"aws_s3_bucket": func(m tfplan.ResourceChange, t Target) (string, bool) {
		b, ok := m.Value(tfplan.OpCreate, "bucket")
		return fmt.Sprintf("arn:%s:s3:::%s", t.Partition, b), ok
	},
}

func named(key, format string) func(tfplan.ResourceChange, Target) (string, bool) {
	return func(m tfplan.ResourceChange, t Target) (string, bool) {
		n, ok := m.Value(tfplan.OpCreate, key)
		return fmt.Sprintf(format, t.Partition, t.Region, t.Account, n), ok
	}
}

func iamARN(m tfplan.ResourceChange, t Target, kind string) (string, bool) {
	n, ok := m.Value(tfplan.OpCreate, "name")
	if !ok {
		return "", false
	}
	path := "/"
	if p, ok := m.Value(tfplan.OpCreate, "path"); ok {
		path = p
	}
	return fmt.Sprintf("arn:%s:iam::%s:%s%s%s", t.Partition, t.Account, kind, path, n), true
}

// regional builds arn:PARTITION:SERVICE:REGION:ACCOUNT:<resourcePart><value of key>.
func regional(service, resourcePart, key string) func(ctx) ([]string, error) {
	return func(c ctx) ([]string, error) {
		name, err := c.need(key)
		if err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("arn:%s:%s:%s:%s:%s%s", c.t.Partition, service, c.t.Region, c.t.Account, resourcePart, name)}, nil
	}
}

func bucketARNs(objects bool) func(ctx) ([]string, error) {
	return func(c ctx) ([]string, error) {
		b, err := c.need("bucket")
		if err != nil {
			return nil, err
		}
		arns := []string{fmt.Sprintf("arn:%s:s3:::%s", c.t.Partition, b)}
		if objects {
			arns = append(arns, arns[0]+"/*")
		}
		return arns, nil
	}
}

func (c ctx) roleARN(nameKey string) (string, error) {
	name, err := c.need(nameKey)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("arn:%s:iam::%s:role%s%s", c.t.Partition, c.t.Account, c.optional("path", "/"), name), nil
}

// bucketSetting is a resource that changes one setting on an existing bucket.
func bucketSetting(put, del string) mapper {
	return mapper{create: []string{put}, update: []string{put}, delete: []string{del}, arns: bucketARNs(false)}
}

// mappers is the action table. Actions come from CloudTrail and provider debug
// logs of real applies; reads are covered separately by a broad read statement.
var mappers = map[string]mapper{
	"aws_s3_bucket": {
		create: []string{"s3:CreateBucket", "s3:PutBucketTagging", "s3:PutBucketOwnershipControls"},
		update: []string{"s3:PutBucketTagging"},
		// force_destroy empties the bucket first, so delete needs object deletes.
		delete: []string{"s3:DeleteBucket", "s3:DeleteObject", "s3:DeleteObjectVersion"},
		arns:   bucketARNs(true),
	},
	// Destroying a versioning resource suspends versioning, and deleting most
	// other bucket settings uses the same permission as setting them.
	"aws_s3_bucket_versioning":                           bucketSetting("s3:PutBucketVersioning", "s3:PutBucketVersioning"),
	"aws_s3_bucket_policy":                               bucketSetting("s3:PutBucketPolicy", "s3:DeleteBucketPolicy"),
	"aws_s3_bucket_public_access_block":                  bucketSetting("s3:PutBucketPublicAccessBlock", "s3:PutBucketPublicAccessBlock"),
	"aws_s3_bucket_server_side_encryption_configuration": bucketSetting("s3:PutEncryptionConfiguration", "s3:PutEncryptionConfiguration"),
	"aws_s3_bucket_lifecycle_configuration":              bucketSetting("s3:PutLifecycleConfiguration", "s3:PutLifecycleConfiguration"),
	"aws_s3_bucket_ownership_controls":                   bucketSetting("s3:PutBucketOwnershipControls", "s3:PutBucketOwnershipControls"),

	"aws_sqs_queue": {
		create: []string{"sqs:CreateQueue", "sqs:SetQueueAttributes", "sqs:TagQueue"},
		update: []string{"sqs:SetQueueAttributes", "sqs:TagQueue", "sqs:UntagQueue"},
		delete: []string{"sqs:DeleteQueue"},
		arns:   regional("sqs", "", "name"),
	},
	"aws_sqs_queue_policy": {
		create: []string{"sqs:SetQueueAttributes"},
		update: []string{"sqs:SetQueueAttributes"},
		delete: []string{"sqs:SetQueueAttributes"},
		arns: func(c ctx) ([]string, error) {
			u, err := c.need("queue_url")
			if err != nil {
				return nil, err
			}
			name := u[strings.LastIndex(u, "/")+1:]
			return []string{fmt.Sprintf("arn:%s:sqs:%s:%s:%s", c.t.Partition, c.t.Region, c.t.Account, name)}, nil
		},
	},
	"aws_sns_topic": {
		create: []string{"sns:CreateTopic", "sns:SetTopicAttributes", "sns:TagResource"},
		update: []string{"sns:SetTopicAttributes", "sns:TagResource", "sns:UntagResource"},
		delete: []string{"sns:DeleteTopic"},
		arns:   regional("sns", "", "name"),
	},
	"aws_cloudwatch_log_group": {
		create: []string{"logs:CreateLogGroup", "logs:PutRetentionPolicy", "logs:TagResource", "logs:TagLogGroup"},
		update: []string{"logs:PutRetentionPolicy", "logs:DeleteRetentionPolicy", "logs:TagResource", "logs:UntagResource", "logs:TagLogGroup", "logs:UntagLogGroup"},
		delete: []string{"logs:DeleteLogGroup"},
		arns: func(c ctx) ([]string, error) {
			name, err := c.need("name")
			if err != nil {
				return nil, err
			}
			base := fmt.Sprintf("arn:%s:logs:%s:%s:log-group:%s", c.t.Partition, c.t.Region, c.t.Account, name)
			return []string{base, base + ":*"}, nil
		},
	},
	"aws_cloudwatch_metric_alarm": {
		create: []string{"cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"},
		update: []string{"cloudwatch:PutMetricAlarm", "cloudwatch:TagResource", "cloudwatch:UntagResource"},
		delete: []string{"cloudwatch:DeleteAlarms"},
		arns:   regional("cloudwatch", "alarm:", "alarm_name"),
	},
	"aws_dynamodb_table": {
		create: []string{"dynamodb:CreateTable", "dynamodb:TagResource", "dynamodb:UpdateTimeToLive", "dynamodb:UpdateContinuousBackups"},
		update: []string{"dynamodb:UpdateTable", "dynamodb:TagResource", "dynamodb:UntagResource", "dynamodb:UpdateTimeToLive", "dynamodb:UpdateContinuousBackups"},
		delete: []string{"dynamodb:DeleteTable"},
		arns:   regional("dynamodb", "table/", "name"),
	},
	"aws_lambda_function": {
		create: []string{"lambda:CreateFunction", "lambda:TagResource", "lambda:PublishVersion", "lambda:PutFunctionConcurrency"},
		update: []string{"lambda:UpdateFunctionCode", "lambda:UpdateFunctionConfiguration", "lambda:TagResource", "lambda:UntagResource", "lambda:PublishVersion", "lambda:PutFunctionConcurrency", "lambda:DeleteFunctionConcurrency"},
		delete: []string{"lambda:DeleteFunction"},
		arns:   regional("lambda", "function:", "function_name"),
		// Creating or updating a function passes its execution role to Lambda.
		// Allow passing only that role, and only to Lambda.
		extra: func(c ctx) ([]Grant, error) {
			if c.op == tfplan.OpDelete {
				return nil, nil
			}
			role, err := c.need("role")
			if err != nil {
				return nil, err
			}
			return []Grant{{
				Actions:   []string{"iam:PassRole"},
				Resources: []string{role},
				Condition: map[string]map[string][]string{"StringEquals": {"iam:PassedToService": {"lambda.amazonaws.com"}}},
			}}, nil
		},
	},
	"aws_ecr_repository": {
		create: []string{"ecr:CreateRepository", "ecr:TagResource", "ecr:PutImageScanningConfiguration", "ecr:PutImageTagMutability"},
		update: []string{"ecr:PutImageScanningConfiguration", "ecr:PutImageTagMutability", "ecr:TagResource", "ecr:UntagResource"},
		delete: []string{"ecr:DeleteRepository"},
		arns:   regional("ecr", "repository/", "name"),
	},
	"aws_ecr_lifecycle_policy": {
		create: []string{"ecr:PutLifecyclePolicy"},
		update: []string{"ecr:PutLifecyclePolicy"},
		delete: []string{"ecr:DeleteLifecyclePolicy"},
		arns:   regional("ecr", "repository/", "repository"),
	},
	"aws_ssm_parameter": {
		create: []string{"ssm:PutParameter", "ssm:AddTagsToResource"},
		update: []string{"ssm:PutParameter", "ssm:AddTagsToResource", "ssm:RemoveTagsFromResource"},
		delete: []string{"ssm:DeleteParameter"},
		arns: func(c ctx) ([]string, error) {
			name, err := c.need("name")
			if err != nil {
				return nil, err
			}
			// Parameter ARNs have one slash before the name, whether or not
			// the name starts with one.
			return []string{fmt.Sprintf("arn:%s:ssm:%s:%s:parameter/%s", c.t.Partition, c.t.Region, c.t.Account, strings.TrimPrefix(name, "/"))}, nil
		},
	},
	"aws_secretsmanager_secret": {
		create: []string{"secretsmanager:CreateSecret", "secretsmanager:TagResource"},
		update: []string{"secretsmanager:UpdateSecret", "secretsmanager:TagResource", "secretsmanager:UntagResource"},
		delete: []string{"secretsmanager:DeleteSecret"},
		arns: func(c ctx) ([]string, error) {
			name, err := c.need("name")
			if err != nil {
				return nil, err
			}
			// Secrets Manager adds a random 6-character suffix to the ARN.
			return []string{fmt.Sprintf("arn:%s:secretsmanager:%s:%s:secret:%s-??????", c.t.Partition, c.t.Region, c.t.Account, name)}, nil
		},
	},
	"aws_iam_role": {
		create: []string{"iam:CreateRole", "iam:TagRole"},
		update: []string{"iam:UpdateRole", "iam:UpdateAssumeRolePolicy", "iam:TagRole", "iam:UntagRole"},
		delete: []string{"iam:DeleteRole"},
		arns: func(c ctx) ([]string, error) {
			a, err := c.roleARN("name")
			return []string{a}, err
		},
	},
	"aws_iam_role_policy": {
		create: []string{"iam:PutRolePolicy"},
		update: []string{"iam:PutRolePolicy"},
		delete: []string{"iam:DeleteRolePolicy"},
		arns: func(c ctx) ([]string, error) {
			// The "role" attribute is the role's name. Inline policies on roles
			// with a non-default path aren't handled yet.
			a, err := c.roleARN("role")
			return []string{a}, err
		},
	},
	"aws_iam_policy": {
		create: []string{"iam:CreatePolicy", "iam:TagPolicy"},
		update: []string{"iam:CreatePolicyVersion", "iam:DeletePolicyVersion", "iam:TagPolicy", "iam:UntagPolicy"},
		delete: []string{"iam:DeletePolicy", "iam:DeletePolicyVersion"},
		arns: func(c ctx) ([]string, error) {
			name, err := c.need("name")
			if err != nil {
				return nil, err
			}
			return []string{fmt.Sprintf("arn:%s:iam::%s:policy%s%s", c.t.Partition, c.t.Account, c.optional("path", "/"), name)}, nil
		},
	},
	// Attaching a policy is limited to the role and the exact policy in the
	// plan, so a provider can't attach AdministratorAccess instead.
	"aws_iam_role_policy_attachment": {
		arns: func(c ctx) ([]string, error) { return nil, nil }, // all grants come from extra
		extra: func(c ctx) ([]Grant, error) {
			role, err := c.roleARN("role")
			if err != nil {
				return nil, err
			}
			policyARN, err := c.need("policy_arn")
			if err != nil {
				return nil, err
			}
			act := "iam:AttachRolePolicy"
			if c.op == tfplan.OpDelete {
				act = "iam:DetachRolePolicy"
			}
			return []Grant{{
				Actions:   []string{act},
				Resources: []string{role},
				Condition: map[string]map[string][]string{"ArnEquals": {"iam:PolicyARN": {policyARN}}},
			}}, nil
		},
	},
}
