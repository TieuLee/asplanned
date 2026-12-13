package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// decodedMessage is the part of a decoded AWS authorization message we use.
type decodedMessage struct {
	Allowed      bool `json:"allowed"`
	ExplicitDeny bool `json:"explicitDeny"`
	Context      struct {
		Action   string `json:"action"`
		Resource string `json:"resource"`
	} `json:"context"`
}

// decodeAWS fills in the action and scope of findings that only had an
// encoded authorization message (EC2 and a few other services). It needs
// sts:DecodeAuthorizationMessage. The decoded message can name other
// resources and conditions; only the action, resource and deny type are kept.
func decodeAWS(ctx context.Context, fs []Finding) error {
	var c *sts.Client
	var errs []error
	for i := range fs {
		if fs[i].encoded == "" {
			continue
		}
		if c == nil {
			cfg, err := config.LoadDefaultConfig(ctx)
			if err != nil {
				return err
			}
			c = sts.NewFromConfig(cfg)
		}
		out, err := c.DecodeAuthorizationMessage(ctx, &sts.DecodeAuthorizationMessageInput{EncodedMessage: aws.String(fs[i].encoded)})
		if err != nil {
			errs = append(errs, err)
			if len(errs) >= 3 {
				break // probably no permission; don't call once per finding
			}
			continue
		}
		var d decodedMessage
		if err := json.Unmarshal([]byte(aws.ToString(out.DecodedMessage)), &d); err != nil {
			errs = append(errs, err)
			continue
		}
		applyDecoded(&fs[i], d)
	}
	return errors.Join(errs...)
}

func applyDecoded(f *Finding, d decodedMessage) {
	// The decoded action can lack the service prefix (CreateTags); keep the
	// one from the message then.
	if a := d.Context.Action; a != "" && (strings.Contains(a, ":") || f.Action == "") {
		f.Action = a
	}
	if d.Context.Resource != "" {
		f.Scope = Redact(d.Context.Resource)
	}
	switch {
	case d.ExplicitDeny:
		f.Cause = "explicit deny"
	case !d.Allowed:
		f.Cause = "no policy allows (decoded)"
	}
	f.Decoded = true
}
