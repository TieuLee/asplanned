package awsmap

import (
	"fmt"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// CloudWatch, CloudWatch Logs, EventBridge and EventBridge Scheduler types.
func init() {
	register(map[string]mapper{
		"aws_cloudwatch_log_stream": {
			create: []string{"logs:CreateLogStream"},
			update: []string{"logs:CreateLogStream"},
			delete: []string{"logs:DeleteLogStream"},
			arns: func(c ctx) ([]string, error) {
				if c.op == tfplan.OpUpdate {
					return nil, nil // every change replaces it
				}
				g, err := c.need("log_group_name")
				if err != nil {
					return nil, err
				}
				n, err := c.need("name")
				if err != nil {
					return nil, err
				}
				return []string{fmt.Sprintf("arn:%s:logs:%s:%s:log-group:%s:log-stream:%s", c.t.Partition, c.t.Region, c.t.Account, g, n)}, nil
			},
			extra: reads,
		},
		// The filter is on the log group, and also checked against the
		// destination when that's a CloudWatch Logs destination. Kinesis and
		// Firehose destinations are reached with role_arn, passed to Logs.
		"aws_cloudwatch_log_subscription_filter": {
			create: []string{"logs:PutSubscriptionFilter"},
			update: []string{"logs:PutSubscriptionFilter"},
			delete: []string{"logs:DeleteSubscriptionFilter"},
			arns: func(c ctx) ([]string, error) {
				g, err := c.need("log_group_name")
				if err != nil {
					return nil, err
				}
				base := fmt.Sprintf("arn:%s:logs:%s:%s:log-group:%s", c.t.Partition, c.t.Region, c.t.Account, g)
				arns := []string{base, base + ":*"}
				if c.op != tfplan.OpDelete {
					d, err := c.need("destination_arn")
					if err != nil {
						return nil, err
					}
					if strings.HasPrefix(d, "arn:"+c.t.Partition+":logs:") && strings.Contains(d, ":destination:") {
						arns = append(arns, d)
					}
				}
				return arns, nil
			},
			extra: extras(passRoleSafe("role_arn", "logs.amazonaws.com"), reads),
		},
		// Dashboards are global: their ARN has no region.
		"aws_cloudwatch_dashboard": {
			create: []string{"cloudwatch:PutDashboard"},
			update: []string{"cloudwatch:PutDashboard"},
			delete: []string{"cloudwatch:DeleteDashboards"},
			arns: func(c ctx) ([]string, error) {
				n, err := c.need("dashboard_name")
				if err != nil {
					return nil, err
				}
				return []string{fmt.Sprintf("arn:%s:cloudwatch::%s:dashboard/%s", c.t.Partition, c.t.Account, n)}, nil
			},
			extra: reads,
		},

		"aws_cloudwatch_event_bus": {
			create: []string{"events:CreateEventBus", "events:TagResource"},
			update: []string{"events:UpdateEventBus", "events:TagResource", "events:UntagResource"},
			delete: []string{"events:DeleteEventBus"},
			arns:   regionalName("events", "event-bus/", "name", ""),
			extra:  extras(kmsIfSet("kms_key_identifier", "events"), reads),
		},
		// Creating an archive also acts on the event bus it archives.
		"aws_cloudwatch_event_archive": {
			create: []string{"events:CreateArchive"},
			update: []string{"events:UpdateArchive"},
			delete: []string{"events:DeleteArchive"},
			arns: func(c ctx) ([]string, error) {
				n, err := c.need("name")
				if err != nil {
					return nil, err
				}
				arns := []string{fmt.Sprintf("arn:%s:events:%s:%s:archive/%s", c.t.Partition, c.t.Region, c.t.Account, n)}
				if c.op == tfplan.OpCreate {
					bus, err := c.arnOf("event_source_arn", "events")
					if err != nil {
						return nil, err
					}
					arns = append(arns, bus)
				}
				return arns, nil
			},
			extra: extras(kmsIfSet("kms_key_identifier", "events"), reads),
		},

		"aws_scheduler_schedule_group": {
			create: []string{"scheduler:CreateScheduleGroup", "scheduler:TagResource"},
			update: []string{"scheduler:TagResource", "scheduler:UntagResource"},
			delete: []string{"scheduler:DeleteScheduleGroup"},
			arns:   regionalName("scheduler", "schedule-group/", "name", "name_prefix"),
			// Deleting a group deletes the schedules in it, which AWS checks
			// as DeleteSchedule on schedule/GROUP/*: only this group's.
			extra: extras(func(c ctx) ([]Grant, error) {
				if c.op != tfplan.OpDelete {
					return nil, nil
				}
				n, err := c.need("name")
				if err != nil {
					return nil, err
				}
				return []Grant{{Actions: []string{"scheduler:DeleteSchedule"}, Resources: []string{fmt.Sprintf("arn:%s:scheduler:%s:%s:schedule/%s/*", c.t.Partition, c.t.Region, c.t.Account, n)}}}, nil
			}, reads),
		},
		// A schedule runs its target with target.role_arn: allow passing only
		// that role, and only to Scheduler.
		"aws_scheduler_schedule": {
			create: []string{"scheduler:CreateSchedule"},
			update: []string{"scheduler:UpdateSchedule"},
			delete: []string{"scheduler:DeleteSchedule"},
			arns:   scheduleARN,
			// GetSchedule returns the target's input, so it's only allowed
			// on this schedule.
			extra: extras(passRoleNestedIfSet("target", "role_arn", "scheduler.amazonaws.com"), kmsIfSet("kms_key_arn", "scheduler"), reads, func(c ctx) ([]Grant, error) {
				arns, err := scheduleARN(c)
				if err != nil {
					return nil, err
				}
				return []Grant{{Actions: []string{"scheduler:GetSchedule"}, Resources: arns}}, nil
			}),
		},
	})
	registerIDs(map[string]string{
		"aws_cloudwatch_event_bus":     "name",
		"aws_scheduler_schedule_group": "name",
		"aws_cloudwatch_dashboard":     "dashboard_name",
	})
	registerARNs(map[string]func(m tfplan.ResourceChange, t Target) (string, bool){
		"aws_cloudwatch_event_bus":     named("name", "arn:%s:events:%s:%s:event-bus/%s"),
		"aws_scheduler_schedule_group": named("name", "arn:%s:scheduler:%s:%s:schedule-group/%s"),
	})
}

func scheduleARN(c ctx) ([]string, error) {
	// group_name is computed: unset, it's "default".
	group := "default"
	if _, ok := c.rc.Value(c.op, "group_name"); ok || c.configured("group_name") {
		g, err := c.need("group_name")
		if err != nil {
			return nil, err
		}
		group = g
	}
	n, err := c.nameOrPrefix("name", "name_prefix")
	if err != nil {
		return nil, err
	}
	return []string{fmt.Sprintf("arn:%s:scheduler:%s:%s:schedule/%s/%s", c.t.Partition, c.t.Region, c.t.Account, group, n)}, nil
}
