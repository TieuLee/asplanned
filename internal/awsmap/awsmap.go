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

// Grant is a set of write actions allowed on a set of resources.
type Grant struct {
	Actions   []string
	Resources []string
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
	// name isn't known at plan time.
	arns func(c ctx) ([]string, error)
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

// Map works out the write grants for a plan. Changes to non-AWS providers need
// no AWS permissions and are skipped. Unknown AWS resource types and names that
// aren't known until apply are returned as problems.
func Map(p *tfplan.Plan, t Target) ([]Grant, []Problem) {
	var grants []Grant
	var problems []Problem
	for _, rc := range p.ResourceChanges {
		if !rc.IsManaged() || !IsAWS(rc.ProviderName) {
			continue
		}
		ops := rc.Change.Ops()
		if len(ops) == 0 {
			continue
		}
		m, ok := mappers[rc.Type]
		if !ok {
			problems = append(problems, Problem{rc.Address, fmt.Sprintf("resource type %s is not supported yet", rc.Type)})
			continue
		}
		for _, op := range ops {
			arns, err := m.arns(ctx{p, rc, op, t})
			if err != nil {
				problems = append(problems, Problem{rc.Address, err.Error()})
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
			grants = append(grants, Grant{Actions: actions, Resources: arns})
		}
	}
	return grants, problems
}

// ctx is what an ARN builder needs to know about one change.
type ctx struct {
	p  *tfplan.Plan
	rc tfplan.ResourceChange
	op tfplan.Op
	t  Target
}

// idAttrs says which attribute holds the id of types whose id is their name,
// so references like aws_s3_bucket.b.id can be followed.
var idAttrs = map[string]string{
	"aws_s3_bucket":            "bucket",
	"aws_iam_role":             "name",
	"aws_cloudwatch_log_group": "name",
}

func need(c ctx, key string) (string, error) {
	v, ok := c.p.Resolve(c.rc, c.op, key, idAttrs)
	if !ok {
		return "", fmt.Errorf("%q is not known until apply, so asplanned can't scope it; set it to a fixed value, or apply the resources it depends on first", key)
	}
	return v, nil
}

func regional(service, resourcePart string) func(ctx) ([]string, error) {
	return func(c ctx) ([]string, error) {
		name, err := need(c, "name")
		if err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("arn:%s:%s:%s:%s:%s%s", c.t.Partition, service, c.t.Region, c.t.Account, resourcePart, name)}, nil
	}
}

func bucketARNs(key string, objects bool) func(ctx) ([]string, error) {
	return func(c ctx) ([]string, error) {
		b, err := need(c, key)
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

func roleARN(c ctx, nameKey string) (string, error) {
	name, err := need(c, nameKey)
	if err != nil {
		return "", err
	}
	path := "/"
	if p, ok := c.rc.Value(c.op, "path"); ok {
		path = p
	}
	return fmt.Sprintf("arn:%s:iam::%s:role%s%s", c.t.Partition, c.t.Account, path, name), nil
}

// mappers is the action table. Actions come from CloudTrail and provider debug
// logs of real applies; reads are covered separately by a broad read statement.
var mappers = map[string]mapper{
	"aws_s3_bucket": {
		create: []string{"s3:CreateBucket", "s3:PutBucketTagging", "s3:PutBucketOwnershipControls"},
		update: []string{"s3:PutBucketTagging"},
		// force_destroy empties the bucket first, so delete needs object deletes.
		delete: []string{"s3:DeleteBucket", "s3:DeleteObject", "s3:DeleteObjectVersion"},
		arns:   bucketARNs("bucket", true),
	},
	"aws_s3_bucket_versioning": {
		create: []string{"s3:PutBucketVersioning"},
		update: []string{"s3:PutBucketVersioning"},
		delete: []string{"s3:PutBucketVersioning"}, // destroy suspends versioning
		arns:   bucketARNs("bucket", false),
	},
	"aws_sqs_queue": {
		create: []string{"sqs:CreateQueue", "sqs:SetQueueAttributes", "sqs:TagQueue"},
		update: []string{"sqs:SetQueueAttributes", "sqs:TagQueue", "sqs:UntagQueue"},
		delete: []string{"sqs:DeleteQueue"},
		arns:   regional("sqs", ""),
	},
	"aws_sns_topic": {
		create: []string{"sns:CreateTopic", "sns:SetTopicAttributes", "sns:TagResource"},
		update: []string{"sns:SetTopicAttributes", "sns:TagResource", "sns:UntagResource"},
		delete: []string{"sns:DeleteTopic"},
		arns:   regional("sns", ""),
	},
	"aws_cloudwatch_log_group": {
		create: []string{"logs:CreateLogGroup", "logs:PutRetentionPolicy", "logs:TagResource", "logs:TagLogGroup"},
		update: []string{"logs:PutRetentionPolicy", "logs:DeleteRetentionPolicy", "logs:TagResource", "logs:UntagResource", "logs:TagLogGroup", "logs:UntagLogGroup"},
		delete: []string{"logs:DeleteLogGroup"},
		arns: func(c ctx) ([]string, error) {
			name, err := need(c, "name")
			if err != nil {
				return nil, err
			}
			base := fmt.Sprintf("arn:%s:logs:%s:%s:log-group:%s", c.t.Partition, c.t.Region, c.t.Account, name)
			return []string{base, base + ":*"}, nil
		},
	},
	"aws_iam_role": {
		create: []string{"iam:CreateRole", "iam:TagRole"},
		update: []string{"iam:UpdateRole", "iam:UpdateAssumeRolePolicy", "iam:TagRole", "iam:UntagRole"},
		delete: []string{"iam:DeleteRole"},
		arns: func(c ctx) ([]string, error) {
			a, err := roleARN(c, "name")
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
			a, err := roleARN(c, "role")
			return []string{a}, err
		},
	},
}
