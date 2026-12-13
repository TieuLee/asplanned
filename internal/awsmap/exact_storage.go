package awsmap

// settingWithReads is bucketSetting plus pike's configuration reads.
func settingWithReads(put, del string) mapper {
	m := bucketSetting(put, del)
	m.extra = reads
	return m
}

// S3 bucket settings and DynamoDB resource policies. Each is limited to the
// bucket or table the plan names.
func init() {
	replication := settingWithReads("s3:PutReplicationConfiguration", "s3:PutReplicationConfiguration")
	// Replication passes its role to S3. Allow passing only that role, and
	// only to S3. S3 checks the destination with the role, not the caller.
	replication.extra = extras(passRoleSafe("role", "s3.amazonaws.com"), reads)

	register(map[string]mapper{
		// Removing these settings uses the same permission as setting them
		// (for example DeleteBucketReplication needs PutReplicationConfiguration).
		"aws_s3_bucket_replication_configuration":         replication,
		"aws_s3_bucket_accelerate_configuration":          settingWithReads("s3:PutAccelerateConfiguration", "s3:PutAccelerateConfiguration"),
		"aws_s3_bucket_object_lock_configuration":         settingWithReads("s3:PutBucketObjectLockConfiguration", "s3:PutBucketObjectLockConfiguration"),
		"aws_s3_bucket_intelligent_tiering_configuration": settingWithReads("s3:PutIntelligentTieringConfiguration", "s3:PutIntelligentTieringConfiguration"),
		"aws_s3_bucket_inventory":                         settingWithReads("s3:PutInventoryConfiguration", "s3:PutInventoryConfiguration"),
		"aws_s3_bucket_analytics_configuration":           settingWithReads("s3:PutAnalyticsConfiguration", "s3:PutAnalyticsConfiguration"),
		"aws_s3_bucket_metric":                            settingWithReads("s3:PutMetricsConfiguration", "s3:PutMetricsConfiguration"),
		// aws_s3_bucket_object is the deprecated name of aws_s3_object.
		"aws_s3_bucket_object": mappers["aws_s3_object"],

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
