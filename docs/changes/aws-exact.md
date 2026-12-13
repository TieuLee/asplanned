# aws-exact: 41 more AWS resource types limited to exact ARNs

For the README's "How tightly each resource is limited" section.

**Exact (79 types, up from 38).** New:

- **S3 bucket settings:** replication (and passing only its role to S3), transfer acceleration, Object Lock, Intelligent-Tiering, inventory, analytics and metrics configurations; `aws_s3_bucket_object` (the old name of `aws_s3_object`).
- **Databases:** RDS DB subnet, parameter, cluster parameter and option groups; ElastiCache subnet and parameter groups; Redshift subnet and parameter groups. Names from `name_prefix` are matched as the prefix plus the 26 characters Terraform adds.
- **Route 53 records:** limited to the hosted zone, and with Route 53's condition keys to the record's own name and type, so a provider can't change the zone's other records (such as its NS records). The zone's id must be known at plan time (an existing zone). If the zone is in the same configuration, the name is exact. If it's read with a data source, names under the record's name are also allowed, for example `x.api` for `api`. Weighted and latency records that share a name and type can't be told apart.
- **Lambda:** aliases, async invoke configs, function URLs (also limited to the planned `authorization_type`, so a provider can't make the function public), recursion configs, provisioned concurrency, and layer versions.
- **Secrets Manager:** secret versions (reading the value back is allowed on that secret only), resource policies, and rotation (invoking only the rotation function).
- **CloudWatch and EventBridge:** log streams, subscription filters (passing only their role to Logs), dashboards, event buses, archives, schedule groups and schedules (passing only the target's role to Scheduler). A KMS key used by an event bus, archive or schedule must be given as a key ARN, and is usable only through that service.
- **SNS and SQS:** subscriptions, limited with SNS's condition keys to the planned protocol and endpoint, so a provider can't send the topic's messages anywhere else; SQS redrive and redrive-allow policies.
- **Others:** DynamoDB resource policies, ECS services and cluster capacity providers, EC2 key pairs and placement groups.

Values that would act as wildcards or policy variables in an ARN (`*`, `?`, `${`) are refused. S3 object keys are escaped instead.

Tested with Terraform 1.9 and AWS provider 6.74 in three stacks: created, updated and destroyed through `exec`. In the same runs, 22 unplanned changes were refused with the plan's credentials. They included:

- subscribing an email address or another queue to the planned topic;
- creating a public (`NONE`) URL for the planned function;
- changing other records, the NS record, or another type in the planned hosted zone;
- creating another key pair, ECS service or DB subnet group;
- reading another secret.

Not exact (still by tag or actions only), because AWS can't limit them to one resource: CloudWatch composite alarms (`PutCompositeAlarm` is checked on `alarm:*`), CloudFront functions and ECR pull-through cache rules (create takes no resource), MemoryDB groups (same), EventBridge bus permissions, ECS task definitions (deregistering takes no resource), and types whose ARN has an ID AWS chooses (VPC resources, load balancers, target groups, Auto Scaling groups, launch templates, ACM certificates, hosted zones, EFS, API Gateway).
