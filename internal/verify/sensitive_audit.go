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
func checkAudit(ctx context.Context, c Clients, e awsmap.Sensitive, _ *Snapshot, r *Report) error {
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
	return map[string]string{
		"enable":                       fmt.Sprint(d.Status == "ENABLED"),
		"finding_publishing_frequency": string(d.FindingPublishingFrequency),
	}, nil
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
	got := map[string]string{"role_arn": aws.ToString(out.ConfigurationRecorders[0].RoleARN)}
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
