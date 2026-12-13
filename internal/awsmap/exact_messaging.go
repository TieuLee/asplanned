package awsmap

import (
	"fmt"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// SNS subscriptions and SQS redrive policies.
func init() {
	queue := safeARNs(mappers["aws_sqs_queue_policy"].arns)
	register(map[string]mapper{
		// Subscribing is limited to the planned protocol and endpoint with
		// SNS's condition keys, so the provider can't send the topic's
		// messages anywhere else.
		"aws_sns_topic_subscription": {
			create: []string{"sns:Subscribe"},
			update: []string{"sns:SetSubscriptionAttributes"},
			delete: []string{"sns:Unsubscribe"},
			arns:   func(c ctx) ([]string, error) { return nil, nil }, // all grants come from extra
			extra:  extras(subscriptionGrants, passRoleSafe("subscription_role_arn", "sns.amazonaws.com"), reads),
		},
		"aws_sqs_queue_redrive_policy": {
			create: []string{"sqs:SetQueueAttributes"},
			update: []string{"sqs:SetQueueAttributes"},
			delete: []string{"sqs:SetQueueAttributes"},
			arns:   queue,
			extra:  reads,
		},
		"aws_sqs_queue_redrive_allow_policy": {
			create: []string{"sqs:SetQueueAttributes"},
			update: []string{"sqs:SetQueueAttributes"},
			delete: []string{"sqs:SetQueueAttributes"},
			arns:   queue,
			extra:  reads,
		},
	})
}

func subscriptionGrants(c ctx) ([]Grant, error) {
	topic, err := c.arnOf("topic_arn", "sns")
	if err != nil {
		return nil, err
	}
	switch c.op {
	case tfplan.OpDelete:
		return []Grant{{Actions: []string{"sns:Unsubscribe"}, Resources: []string{topic}}}, nil
	case tfplan.OpUpdate:
		// SNS can only limit this to the topic, not one subscription.
		return []Grant{{Actions: []string{"sns:SetSubscriptionAttributes"}, Resources: []string{topic}}}, nil
	}
	protocol, err := c.needSafe("protocol")
	if err != nil {
		return nil, err
	}
	// StringEquals has no wildcards, so only policy variables are refused.
	endpoint, err := c.need("endpoint")
	if err != nil {
		return nil, err
	}
	if strings.Contains(endpoint, "${") {
		return nil, fmt.Errorf("endpoint %q contains a policy variable, so asplanned won't put it in a policy", endpoint)
	}
	return []Grant{
		{
			Actions:   []string{"sns:Subscribe"},
			Resources: []string{topic},
			Condition: map[string]map[string][]string{"StringEquals": {"sns:Protocol": {protocol}, "sns:Endpoint": {endpoint}}},
		},
	}, nil
}
