package awsmap

import (
	"fmt"
	"strings"
)

// safeBucketSetting is bucketSetting with the bucket name checked by safe.
func safeBucketSetting(put, del string) mapper {
	m := bucketSetting(put, del)
	m.arns = safeARNs(m.arns)
	m.extra = reads
	return m
}

// iamEscape escapes characters IAM would read as wildcards or variables in
// a resource ARN, for S3 keys, which may contain them.
var iamEscape = strings.NewReplacer("$", "${$}", "*", "${*}", "?", "${?}")

// S3 bucket settings and DynamoDB resource policies. Each is limited to the
// bucket or table the plan names.
func init() {
	replication := safeBucketSetting("s3:PutReplicationConfiguration", "s3:PutReplicationConfiguration")
	// Replication passes its role to S3. Allow passing only that role, and
	// only to S3. S3 checks the destination with the role, not the caller.
	replication.extra = extras(passRoleSafe("role", "s3.amazonaws.com"), reads)

	register(map[string]mapper{
		// Removing these settings uses the same permission as setting them
		// (for example DeleteBucketReplication needs PutReplicationConfiguration).
		"aws_s3_bucket_replication_configuration":         replication,
		"aws_s3_bucket_accelerate_configuration":          safeBucketSetting("s3:PutAccelerateConfiguration", "s3:PutAccelerateConfiguration"),
		"aws_s3_bucket_object_lock_configuration":         safeBucketSetting("s3:PutBucketObjectLockConfiguration", "s3:PutBucketObjectLockConfiguration"),
		"aws_s3_bucket_intelligent_tiering_configuration": safeBucketSetting("s3:PutIntelligentTieringConfiguration", "s3:PutIntelligentTieringConfiguration"),
		"aws_s3_bucket_inventory":                         safeBucketSetting("s3:PutInventoryConfiguration", "s3:PutInventoryConfiguration"),
		"aws_s3_bucket_analytics_configuration":           safeBucketSetting("s3:PutAnalyticsConfiguration", "s3:PutAnalyticsConfiguration"),
		"aws_s3_bucket_metric":                            safeBucketSetting("s3:PutMetricsConfiguration", "s3:PutMetricsConfiguration"),
		// aws_s3_bucket_object is the deprecated name of aws_s3_object. Keys
		// may contain * and ?, so they're escaped rather than refused.
		"aws_s3_bucket_object": {
			create: mappers["aws_s3_object"].create,
			update: mappers["aws_s3_object"].update,
			delete: mappers["aws_s3_object"].delete,
			arns: func(c ctx) ([]string, error) {
				b, err := c.needSafe("bucket")
				if err != nil {
					return nil, err
				}
				k, err := c.need("key")
				if err != nil {
					return nil, err
				}
				return []string{fmt.Sprintf("arn:%s:s3:::%s/%s", c.t.Partition, b, iamEscape.Replace(strings.TrimPrefix(k, "/")))}, nil
			},
		},

		"aws_dynamodb_resource_policy": {
			create: []string{"dynamodb:PutResourcePolicy"},
			update: []string{"dynamodb:PutResourcePolicy"},
			delete: []string{"dynamodb:DeleteResourcePolicy"},
			// resource_arn is a table or stream ARN.
			arns: func(c ctx) ([]string, error) {
				a, err := c.arnOf("resource_arn", "dynamodb")
				return []string{a}, err
			},
			extra: reads,
		},
	})
}
