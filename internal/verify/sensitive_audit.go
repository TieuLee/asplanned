package verify

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/configservice"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"

	"github.com/geek0ps/asplanned/internal/awsmap"
)

// checkAudit compares trails, the GuardDuty detector and Config with the
// plan's known settings. UpdateTrail, UpdateDetector and the Config Put calls
// can change any setting, so this is where a provider that redirected or
// turned off logging is caught.
func checkAudit(ctx context.Context, c Clients, e awsmap.Sensitive, before *Snapshot, r *Result) error {
	for _, a := range e.Audit {
		var got map[string]string
		var err error
		switch a.Kind {
		case "trail":
			got, err = trailSettings(ctx, c.CloudTrail, a.Name)
		case "detector":
			got, err = detectorSettings(ctx, c.GuardDuty, a.Name)
		case "recorder":
			got, err = recorderSettings(ctx, c.Config, a.Name)
		case "channel":
			got, err = channelSettings(ctx, c.Config, a.Name)
		default:
			return fmt.Errorf("unknown audit kind %q", a.Kind)
		}
		if err != nil {
			return fmt.Errorf("reading %s: %w", a.Address, err)
		}
		if got == nil {
			continue // not created (the apply may have stopped early)
		}
		keys := make([]string, 0, len(a.Want))
		for k := range a.Want {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			g, ok := got[k]
			if !ok {
				continue // not something this check reads
			}
			if w := a.Want[k]; !sameSetting(k, w, g, e.Account) {
				r.mismatch("%s: %s is %q in AWS, plan says %q", a.Address, k, g, w)
			}
		}
		// Settings not known at plan time are checked by shape.
		for _, k := range a.Unknown {
			if g, ok := got[k]; ok && !safeShape(k, g, e) {
				r.mismatch("%s: %s wasn't known at plan time and is %q in AWS, which is outside this account and Region or turns logging off; check it now", a.Address, k, g)
			}
		}
		// A protection that was on before the apply must still be on,
		// unless the plan turns it off.
		for _, k := range sortedNames(before.audit[a.Address]) {
			if !strings.HasPrefix(k, "feature.") || before.audit[a.Address][k] != "ENABLED" || got[k] == "ENABLED" {
				continue
			}
			if ds, ok := featureDatasource[strings.TrimPrefix(k, "feature.")]; ok && a.Want[ds] == "false" {
				continue
			}
			r.mismatch("%s: GuardDuty %s was on before the apply and is %q now, which isn't in the plan", a.Address, strings.TrimPrefix(k, "feature."), got[k])
		}
		r.Checked++
	}
	return nil
}

// sameSetting allows the forms AWS and Terraform write differently.
func sameSetting(key, plan, aws, account string) bool {
	if plan == aws {
		return true
	}
	switch key {
	case "cloud_watch_logs_group_arn":
		return strings.TrimSuffix(plan, ":*") == strings.TrimSuffix(aws, ":*")
	case "sns_topic_name":
		// The plan may give a name or an ARN; AWS returns the ARN. A name
		// must be a topic in this account and Region (the trail's).
		parts := strings.Split(aws, ":")
		return !strings.Contains(plan, ":") && len(parts) == 6 && parts[5] == plan && parts[4] == account
	case "kms_key_id":
		// The plan may give a key ID or ARN; AWS returns the key ARN.
		return !strings.Contains(plan, ":") && strings.HasSuffix(aws, ":key/"+plan)
	}
	return false
}

func trailSettings(ctx context.Context, c CloudTrailAPI, name string) (map[string]string, error) {
	out, err := c.GetTrail(ctx, &cloudtrail.GetTrailInput{Name: aws.String(name)})
	if apiCode(err) == "TrailNotFoundException" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t := out.Trail
	st, err := c.GetTrailStatus(ctx, &cloudtrail.GetTrailStatusInput{Name: aws.String(name)})
	if err != nil {
		return nil, err
	}
	sel, err := c.GetEventSelectors(ctx, &cloudtrail.GetEventSelectorsInput{TrailName: aws.String(name)})
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"management_events":             fmt.Sprint(logsManagementEvents(sel)),
		"s3_bucket_name":                aws.ToString(t.S3BucketName),
		"s3_key_prefix":                 aws.ToString(t.S3KeyPrefix),
		"kms_key_id":                    aws.ToString(t.KmsKeyId),
		"cloud_watch_logs_group_arn":    aws.ToString(t.CloudWatchLogsLogGroupArn),
		"cloud_watch_logs_role_arn":     aws.ToString(t.CloudWatchLogsRoleArn),
		"sns_topic_name":                aws.ToString(t.SnsTopicARN),
		"is_multi_region_trail":         fmt.Sprint(aws.ToBool(t.IsMultiRegionTrail)),
		"include_global_service_events": fmt.Sprint(aws.ToBool(t.IncludeGlobalServiceEvents)),
		"enable_log_file_validation":    fmt.Sprint(aws.ToBool(t.LogFileValidationEnabled)),
		"enable_logging":                fmt.Sprint(aws.ToBool(st.IsLogging)),
	}, nil
}

// detectorSettings reads the detector with this ID, or the Region's only
// detector when the ID wasn't known at plan time.
func detectorSettings(ctx context.Context, c GuardDutyAPI, id string) (map[string]string, error) {
	if id == "" {
		out, err := c.ListDetectors(ctx, &guardduty.ListDetectorsInput{})
		if err != nil {
			return nil, err
		}
		if len(out.DetectorIds) == 0 {
			return nil, nil
		}
		id = out.DetectorIds[0]
	}
	d, err := c.GetDetector(ctx, &guardduty.GetDetectorInput{DetectorId: aws.String(id)})
	if apiCode(err) == "BadRequestException" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	got := map[string]string{
		"enable":                       fmt.Sprint(d.Status == "ENABLED"),
		"finding_publishing_frequency": string(d.FindingPublishingFrequency),
	}
	if ds := d.DataSources; ds != nil {
		if ds.S3Logs != nil {
			got["datasources.s3_logs.enable"] = fmt.Sprint(ds.S3Logs.Status == "ENABLED")
		}
		if ds.Kubernetes != nil && ds.Kubernetes.AuditLogs != nil {
			got["datasources.kubernetes.audit_logs.enable"] = fmt.Sprint(ds.Kubernetes.AuditLogs.Status == "ENABLED")
		}
		if m := ds.MalwareProtection; m != nil && m.ScanEc2InstanceWithFindings != nil && m.ScanEc2InstanceWithFindings.EbsVolumes != nil {
			got["datasources.malware_protection.scan_ec2_instance_with_findings.ebs_volumes.enable"] = fmt.Sprint(m.ScanEc2InstanceWithFindings.EbsVolumes.Status == "ENABLED")
		}
	}
	for _, f := range d.Features {
		got["feature."+string(f.Name)] = string(f.Status)
	}
	return got, nil
}

// featureDatasource is the plan setting that turns a GuardDuty feature off.
var featureDatasource = map[string]string{
	"S3_DATA_EVENTS":         "datasources.s3_logs.enable",
	"EKS_AUDIT_LOGS":         "datasources.kubernetes.audit_logs.enable",
	"EBS_MALWARE_PROTECTION": "datasources.malware_protection.scan_ec2_instance_with_findings.ebs_volumes.enable",
}

// safeShape checks a setting the plan didn't know: logging must be on, and an
// ARN must be in the plan's account (and Region, except IAM roles).
func safeShape(key, v string, e awsmap.Sensitive) bool {
	switch key {
	case "enable_logging", "include_global_service_events", "management_events", "enable", "is_enabled":
		return v == "true"
	case "cloud_watch_logs_role_arn", "role_arn":
		return v == "" || strings.HasPrefix(v, fmt.Sprintf("arn:%s:iam::%s:role/", e.Partition, e.Account))
	case "kms_key_id", "s3_kms_key_arn":
		return v == "" || strings.HasPrefix(v, fmt.Sprintf("arn:%s:kms:%s:%s:key/", e.Partition, e.Region, e.Account))
	case "cloud_watch_logs_group_arn":
		return v == "" || strings.HasPrefix(v, fmt.Sprintf("arn:%s:logs:%s:%s:log-group:", e.Partition, e.Region, e.Account))
	case "sns_topic_name", "sns_topic_arn":
		return v == "" || strings.HasPrefix(v, fmt.Sprintf("arn:%s:sns:%s:%s:", e.Partition, e.Region, e.Account))
	}
	return true
}

func recorderSettings(ctx context.Context, c ConfigAPI, name string) (map[string]string, error) {
	out, err := c.DescribeConfigurationRecorders(ctx, &configservice.DescribeConfigurationRecordersInput{ConfigurationRecorderNames: []string{name}})
	if apiCode(err) == "NoSuchConfigurationRecorderException" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(out.ConfigurationRecorders) == 0 {
		return nil, nil
	}
	rec := out.ConfigurationRecorders[0]
	got := map[string]string{"role_arn": aws.ToString(rec.RoleARN)}
	if g := rec.RecordingGroup; g != nil {
		got["recording_group.all_supported"] = fmt.Sprint(g.AllSupported)
		got["recording_group.include_global_resource_types"] = fmt.Sprint(g.IncludeGlobalResourceTypes)
		got["recording_group.resource_types"] = joinSorted(g.ResourceTypes)
		if g.ExclusionByResourceTypes != nil {
			got["recording_group.exclusion_by_resource_types.resource_types"] = joinSorted(g.ExclusionByResourceTypes.ResourceTypes)
		} else {
			got["recording_group.exclusion_by_resource_types.resource_types"] = ""
		}
		if g.RecordingStrategy != nil {
			got["recording_group.recording_strategy.use_only"] = string(g.RecordingStrategy.UseOnly)
		}
	}
	if m := rec.RecordingMode; m != nil {
		got["recording_mode.recording_frequency"] = string(m.RecordingFrequency)
	} else {
		got["recording_mode.recording_frequency"] = "CONTINUOUS"
	}
	st, err := c.DescribeConfigurationRecorderStatus(ctx, &configservice.DescribeConfigurationRecorderStatusInput{ConfigurationRecorderNames: []string{name}})
	if err != nil {
		return nil, err
	}
	if len(st.ConfigurationRecordersStatus) > 0 {
		got["is_enabled"] = fmt.Sprint(st.ConfigurationRecordersStatus[0].Recording)
	}
	return got, nil
}

func channelSettings(ctx context.Context, c ConfigAPI, name string) (map[string]string, error) {
	out, err := c.DescribeDeliveryChannels(ctx, &configservice.DescribeDeliveryChannelsInput{DeliveryChannelNames: []string{name}})
	if apiCode(err) == "NoSuchDeliveryChannelException" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(out.DeliveryChannels) == 0 {
		return nil, nil
	}
	d := out.DeliveryChannels[0]
	return map[string]string{
		"s3_bucket_name": aws.ToString(d.S3BucketName),
		"s3_key_prefix":  aws.ToString(d.S3KeyPrefix),
		"s3_kms_key_arn": aws.ToString(d.S3KmsKeyArn),
		"sns_topic_arn":  aws.ToString(d.SnsTopicARN),
	}, nil
}

// logsManagementEvents reports whether a trail's selectors log management
// events (reads and writes): with advanced selectors one must select the
// Management category without limiting readOnly; with basic ones, one must
// include them for All.
func logsManagementEvents(o *cloudtrail.GetEventSelectorsOutput) bool {
	if len(o.AdvancedEventSelectors) > 0 {
		for _, s := range o.AdvancedEventSelectors {
			mgmt, limited := false, false
			for _, f := range s.FieldSelectors {
				switch aws.ToString(f.Field) {
				case "eventCategory":
					mgmt = len(f.Equals) == 1 && f.Equals[0] == "Management"
				case "readOnly", "eventSource":
					limited = true
				}
			}
			if mgmt && !limited {
				return true
			}
		}
		return false
	}
	for _, s := range o.EventSelectors {
		if aws.ToBool(s.IncludeManagementEvents) && s.ReadWriteType == "All" && len(s.ExcludeManagementEventSources) == 0 {
			return true
		}
	}
	return false
}

func joinSorted[T ~string](v []T) string {
	s := make([]string, len(v))
	for i, x := range v {
		s[i] = string(x)
	}
	sort.Strings(s)
	return strings.Join(s, ",")
}
