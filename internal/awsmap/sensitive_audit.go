package awsmap

// Audit logging: CloudTrail trails, GuardDuty detectors and AWS Config.
//
// Creating and updating them is limited to the exact trail, detector or
// recorder. A plan that stops logging, deletes a trail or detector, stops the
// Config recorder or deletes its delivery channel is refused unless the user
// allows it for that resource with --allow-audit-off (AllowAuditOff), and the
// actions that stop logging are only granted then. So is a plan that narrows
// what GuardDuty monitors or what the Config recorder records. An update gets
// only the actions for the settings it changes; those calls (UpdateTrail,
// UpdateDetector, PutConfigurationRecorder) can still change any setting, so
// the settings are compared with the plan after the apply.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

var (
	cloudtrailReads = []string{"cloudtrail:DescribeTrails", "cloudtrail:GetTrail", "cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors", "cloudtrail:GetInsightSelectors", "cloudtrail:ListTags"}
	guarddutyReads  = []string{"guardduty:GetDetector", "guardduty:ListDetectors", "guardduty:ListTagsForResource"}
	configReads     = []string{"config:DescribeConfigurationRecorders", "config:DescribeConfigurationRecorderStatus", "config:DescribeDeliveryChannels", "config:DescribeDeliveryChannelStatus", "config:ListTagsForResource"}
)

func init() {
	registerType("aws_cloudtrail", mapper{
		create: []string{"cloudtrail:CreateTrail", "cloudtrail:AddTags"},
		delete: []string{"cloudtrail:DeleteTrail"},
		arns: func(c ctx) ([]string, error) {
			name, err := c.need("name")
			if err != nil {
				return nil, err
			}
			if strings.HasPrefix(name, "arn:") || strings.ContainsAny(name, "*?/") {
				return nil, fmt.Errorf("trail name %q must be a plain name", name)
			}
			if org, ok := boolAttr(c.rc, c.op, "is_organization_trail", false); !ok || org {
				return nil, fmt.Errorf("organization trails aren't supported yet (they need AWS Organizations permissions)")
			}
			if err := c.checkTrailAudit(); err != nil {
				return nil, err
			}
			if c.op != tfplan.OpDelete {
				// Where the logs go must be known, so the check after the
				// apply can compare it.
				if _, err := c.need("s3_bucket_name"); err != nil {
					return nil, err
				}
			}
			if c.op == tfplan.OpUpdate {
				return nil, nil // see extra
			}
			return []string{fmt.Sprintf("arn:%s:cloudtrail:%s:%s:trail/%s", c.t.Partition, c.t.Region, c.t.Account, name)}, nil
		},
		extra: func(c ctx) ([]Grant, error) {
			gs := []Grant{readGrant(cloudtrailReads...)}
			name, err := c.need("name")
			if err != nil {
				return nil, err
			}
			trail := []string{fmt.Sprintf("arn:%s:cloudtrail:%s:%s:trail/%s", c.t.Partition, c.t.Region, c.t.Account, name)}
			// Selectors decide what is logged: only when the plan sets them.
			for k, act := range map[string]string{"event_selector": "cloudtrail:PutEventSelectors", "advanced_event_selector": "cloudtrail:PutEventSelectors", "insight_selector": "cloudtrail:PutInsightSelectors"} {
				if c.op == tfplan.OpDelete {
					break
				}
				changed := fmt.Sprint(c.rc.Change.Before[k]) != fmt.Sprint(c.rc.Change.After[k]) || c.rc.Change.AfterUnknown[k] == true
				if (c.op == tfplan.OpCreate && isSet(c.rc.Change.After[k])) || (c.op == tfplan.OpUpdate && changed) {
					gs = append(gs, Grant{Actions: []string{act}, Resources: trail})
				}
			}
			tg, err := c.tagChangeGrants("cloudtrail:AddTags", "cloudtrail:RemoveTags", trail)
			if err != nil {
				return nil, err
			}
			gs = append(gs, tg...)
			on, _ := boolAttr(c.rc, c.op, "enable_logging", true)
			wasOn := c.op == tfplan.OpUpdate && beforeBool(c.rc, "enable_logging", true)
			var acts []string
			if c.op == tfplan.OpUpdate && c.changed(trailSettings...) {
				acts = append(acts, "cloudtrail:UpdateTrail")
			}
			switch {
			case c.op == tfplan.OpDelete:
			case on && !wasOn:
				acts = append(acts, "cloudtrail:StartLogging")
			case !on && wasOn:
				// checkTrailAudit has required --allow-audit-off.
				acts = append(acts, "cloudtrail:StopLogging")
			}
			if len(acts) > 0 {
				gs = append(gs, Grant{Actions: acts, Resources: trail})
			}
			more, err := passRoleIfSet("cloud_watch_logs_role_arn", "cloudtrail.amazonaws.com")(c)
			return append(gs, more...), err
		},
	})

	registerType("aws_guardduty_detector", mapper{
		delete: []string{"guardduty:DeleteDetector"},
		arns: func(c ctx) ([]string, error) {
			switch c.op {
			case tfplan.OpCreate:
				return nil, c.checkDatasources()
			case tfplan.OpDelete:
				if err := c.requireAuditOff("deletes a GuardDuty detector"); err != nil {
					return nil, err
				}
			case tfplan.OpUpdate:
				if on, ok := boolAttr(c.rc, c.op, "enable", true); !ok || (!on && beforeBool(c.rc, "enable", true)) {
					if err := c.requireAuditOff("turns off a GuardDuty detector"); err != nil {
						return nil, err
					}
				}
				return nil, c.checkDatasources() // see extra
			}
			a, err := c.need("arn")
			if err != nil {
				return nil, err
			}
			return []string{a}, nil
		},
		extra: func(c ctx) ([]Grant, error) {
			gs := []Grant{readGrant(guarddutyReads...)}
			if c.op == tfplan.OpUpdate {
				a, err := c.need("arn")
				if err != nil {
					return nil, err
				}
				if c.changed("enable", "finding_publishing_frequency", "datasources") {
					gs = append(gs, Grant{Actions: []string{"guardduty:UpdateDetector"}, Resources: []string{a}})
				}
				tg, err := c.tagChangeGrants("guardduty:TagResource", "guardduty:UntagResource", []string{a})
				return append(gs, tg...), err
			}
			if c.op != tfplan.OpCreate {
				return gs, nil
			}
			// There is one detector per account and Region, so CreateDetector
			// and tagging detectors in this Region are as exact as IAM allows.
			tags, ok := knownTags(c.rc, c.op)
			if !ok {
				return nil, fmt.Errorf("the detector's tags must be known at plan time")
			}
			cond, err := requestTags(tags)
			if err != nil {
				return nil, err
			}
			if len(tags) == 0 {
				cond = map[string]map[string][]string{"Null": {"aws:TagKeys": {"true"}}}
			}
			gs = append(gs, Grant{Actions: []string{"guardduty:CreateDetector"}, Resources: []string{"*"}, Condition: cond})
			if len(tags) > 0 {
				gs = append(gs, Grant{Actions: []string{"guardduty:TagResource"}, Resources: []string{fmt.Sprintf("arn:%s:guardduty:%s:%s:detector/*", c.t.Partition, c.t.Region, c.t.Account)}, Condition: cond})
			}
			for _, svc := range []string{"guardduty.amazonaws.com", "malware-protection.guardduty.amazonaws.com"} {
				gs = append(gs, Grant{
					Actions:   []string{"iam:CreateServiceLinkedRole"},
					Resources: []string{fmt.Sprintf("arn:%s:iam::%s:role/aws-service-role/%s/*", c.t.Partition, c.t.Account, svc)},
					Condition: map[string]map[string][]string{"StringEquals": {"iam:AWSServiceName": {svc}}},
				})
			}
			return gs, nil
		},
	})

	registerType("aws_config_configuration_recorder", mapper{
		create: []string{"config:PutConfigurationRecorder"},
		delete: []string{"config:DeleteConfigurationRecorder"},
		arns: func(c ctx) ([]string, error) {
			switch c.op {
			case tfplan.OpDelete:
				if err := c.requireAuditOff("deletes the AWS Config recorder"); err != nil {
					return nil, err
				}
			default:
				for _, k := range recorderScope {
					if unknownAttr(c.rc, k) && configured(c.p, c.rc, k) {
						return nil, fmt.Errorf("%q is not known until apply, so asplanned can't check what the recorder records", k)
					}
				}
				if c.op == tfplan.OpUpdate && c.changed(recorderScope...) {
					if err := c.requireAuditOff("changes what the AWS Config recorder records"); err != nil {
						return nil, err
					}
				}
			}
			arns, err := c.recorderARNs("name")
			if c.op == tfplan.OpUpdate {
				return nil, err // see extra
			}
			return arns, err
		},
		extra: func(c ctx) ([]Grant, error) {
			gs := []Grant{readGrant(configReads...)}
			if c.op == tfplan.OpUpdate && c.changed(append([]string{"role_arn"}, recorderScope...)...) {
				arns, err := c.recorderARNs("name")
				if err != nil {
					return nil, err
				}
				gs = append(gs, Grant{Actions: []string{"config:PutConfigurationRecorder"}, Resources: arns})
			}
			more, err := passRoleIfSet("role_arn", "config.amazonaws.com")(c)
			return append(gs, more...), err
		},
	})

	registerType("aws_config_configuration_recorder_status", mapper{
		arns: func(c ctx) ([]string, error) { return nil, nil },
		extra: func(c ctx) ([]Grant, error) {
			arns, err := c.recorderARNs("name")
			if err != nil {
				return nil, err
			}
			gs := []Grant{readGrant(configReads...)}
			on, ok := boolAttr(c.rc, c.op, "is_enabled", false)
			if !ok {
				return nil, fmt.Errorf("%q is not known until apply, so asplanned can't scope it", "is_enabled")
			}
			switch {
			case c.op == tfplan.OpDelete, !on && (c.op == tfplan.OpCreate || beforeBool(c.rc, "is_enabled", false)):
				// Deleting this resource stops the recorder too.
				if err := c.requireAuditOff("stops the AWS Config recorder"); err != nil {
					return nil, err
				}
				gs = append(gs, Grant{Actions: []string{"config:StopConfigurationRecorder"}, Resources: arns})
			case on:
				gs = append(gs, Grant{Actions: []string{"config:StartConfigurationRecorder"}, Resources: arns})
			}
			return gs, nil
		},
	})

	// The delivery channel has no ARN; there is one per account and Region.
	registerType("aws_config_delivery_channel", mapper{
		create: []string{"config:PutDeliveryChannel"},
		delete: []string{"config:DeleteDeliveryChannel"},
		arns: func(c ctx) ([]string, error) {
			switch c.op {
			case tfplan.OpDelete:
				if err := c.requireAuditOff("deletes the AWS Config delivery channel"); err != nil {
					return nil, err
				}
			case tfplan.OpUpdate:
				return nil, nil // see extra
			default:
				if _, err := c.need("s3_bucket_name"); err != nil {
					return nil, err
				}
			}
			return []string{"*"}, nil
		},
		extra: func(c ctx) ([]Grant, error) {
			gs := []Grant{readGrant(configReads...)}
			if c.op == tfplan.OpUpdate {
				if _, err := c.need("s3_bucket_name"); err != nil {
					return nil, err
				}
				if c.changed("s3_bucket_name", "s3_key_prefix", "s3_kms_key_arn", "sns_topic_arn", "snapshot_delivery_properties") {
					gs = append(gs, Grant{Actions: []string{"config:PutDeliveryChannel"}, Resources: []string{"*"}})
				}
			}
			return gs, nil
		},
	})
}

// recorderARNs: a recorder's ARN ends in a random ID after its name.
func (c ctx) recorderARNs(key string) ([]string, error) {
	name, err := c.need(key)
	if err != nil {
		return nil, err
	}
	if strings.ContainsAny(name, "*?/") {
		return nil, fmt.Errorf("recorder name %q must be a plain name", name)
	}
	return []string{fmt.Sprintf("arn:%s:config:%s:%s:configuration-recorder/%s/*", c.t.Partition, c.t.Region, c.t.Account, name)}, nil
}

// checkTrailAudit refuses trail changes that reduce what is logged unless the
// user allowed them.
func (c ctx) checkTrailAudit() error {
	switch c.op {
	case tfplan.OpDelete:
		return c.requireAuditOff("deletes a CloudTrail trail")
	case tfplan.OpCreate:
		return nil
	}
	for _, k := range []string{"enable_logging", "is_multi_region_trail", "include_global_service_events"} {
		def := k != "is_multi_region_trail"
		after, ok := boolAttr(c.rc, c.op, k, def)
		if !ok || (!after && beforeBool(c.rc, k, def)) {
			return c.requireAuditOff("sets " + k + " to false on a CloudTrail trail")
		}
	}
	if managementEvents(c.rc.Change.Before) && !managementEvents(c.rc.Change.After) {
		return c.requireAuditOff("stops a CloudTrail trail logging management events")
	}
	return nil
}

// managementEvents reports whether a trail's settings log all management
// events: with no selectors they do; with basic selectors one must include
// them for All with no excluded sources; with advanced selectors one must
// select the Management category without limiting readOnly or eventSource.
func managementEvents(v map[string]any) bool {
	basic, _ := v["event_selector"].([]any)
	adv, _ := v["advanced_event_selector"].([]any)
	if len(adv) > 0 {
		for _, s := range adv {
			sm, _ := s.(map[string]any)
			fs, _ := sm["field_selector"].([]any)
			mgmt, limited := false, false
			for _, f := range fs {
				fm, _ := f.(map[string]any)
				eq, _ := fm["equals"].([]any)
				switch fm["field"] {
				case "eventCategory":
					mgmt = len(eq) == 1 && eq[0] == "Management"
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
	if len(basic) == 0 {
		return true
	}
	for _, s := range basic {
		sm, _ := s.(map[string]any)
		rw, _ := sm["read_write_type"].(string)
		ex, _ := sm["exclude_management_event_sources"].([]any)
		if sm["include_management_events"] == true && (rw == "" || rw == "All") && len(ex) == 0 {
			return true
		}
	}
	return false
}

// trailSettings are the trail attributes UpdateTrail sets.
var trailSettings = []string{"s3_bucket_name", "s3_key_prefix", "sns_topic_name", "include_global_service_events",
	"is_multi_region_trail", "enable_log_file_validation", "cloud_watch_logs_group_arn", "cloud_watch_logs_role_arn",
	"kms_key_id", "is_organization_trail"}

// recorderScope are the recorder attributes that decide what it records.
var recorderScope = []string{"recording_group", "recording_mode"}

// checkDatasources: what a detector monitors must be known, and an update
// that turns a protection off needs --allow-audit-off.
func (c ctx) checkDatasources() error {
	if unknownAttr(c.rc, "datasources") && configured(c.p, c.rc, "datasources") {
		return fmt.Errorf("%q is not known until apply, so asplanned can't check what GuardDuty monitors", "datasources")
	}
	if c.op != tfplan.OpUpdate {
		return nil
	}
	before, after := Flatten(c.rc.Change.Before["datasources"]), Flatten(c.rc.Change.After["datasources"])
	for _, k := range sortedKeys(before) {
		if before[k] == "true" && after[k] != "true" {
			return c.requireAuditOff("turns off GuardDuty " + k)
		}
	}
	return nil
}

// Flatten turns nested Terraform blocks into "a.b.c" = value, leaving out
// list indexes, for comparing them with what AWS returns.
func Flatten(v any) map[string]string {
	out := map[string]string{}
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch x := v.(type) {
		case []any:
			var scalars []string
			for _, e := range x {
				switch e.(type) {
				case []any, map[string]any:
					walk(prefix, e)
				default:
					scalars = append(scalars, fmt.Sprint(e))
				}
			}
			if len(scalars) > 0 || len(x) == 0 {
				sort.Strings(scalars)
				out[prefix] = strings.Join(scalars, ",")
			}
		case map[string]any:
			for k, e := range x {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				walk(p, e)
			}
		case nil:
		default:
			out[prefix] = fmt.Sprint(x)
		}
	}
	walk("", v)
	return out
}
