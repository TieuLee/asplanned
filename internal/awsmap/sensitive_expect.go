package awsmap

import (
	"fmt"
	"sort"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// Sensitive is what the plan says sensitive resources will look like after the
// apply, for what IAM can't limit: policy documents, which users are in a
// group, a new KMS key's policy, and audit settings. internal/verify takes a
// snapshot before the apply and compares AWS with this afterwards.
type Sensitive struct {
	Users         map[string]*UserExpect  // by user name
	Groups        map[string]*GroupExpect // by group name
	UserPolicies  []NamedPolicyExpect
	GroupPolicies []NamedPolicyExpect
	OIDC          []OIDCExpect
	Keys          []KeyExpect
	Aliases       []AliasExpect
	Audit         []AuditExpect
	// Account and Partition build the default key policy; settings not
	// known at plan time must be in Account and Region.
	Account, Partition, Region string
}

// Empty reports whether there's nothing to check.
func (s Sensitive) Empty() bool {
	return len(s.Users)+len(s.Groups)+len(s.UserPolicies)+len(s.GroupPolicies)+len(s.OIDC)+len(s.Keys)+len(s.Aliases)+len(s.Audit) == 0
}

// UserExpect is an IAM user the plan creates or gives access to.
type UserExpect struct {
	Address string // the aws_iam_user, if the plan has one
	Name    string
	// OldName is the user's name before the apply, when the plan renames it.
	OldName string
	// Created users must have exactly what the plan gives them and no
	// credentials. For other users, what the plan adds is allowed on top of
	// what they had before the apply.
	Created               bool
	Boundary              string
	BoundaryKnown         bool
	InlineNames, Attached []string
	Groups                []string
	Tags                  map[string]string // with TagsKnown, exactly these
	TagsKnown             bool
}

// GroupExpect is an IAM group the plan creates or changes.
type GroupExpect struct {
	Address               string
	Name                  string
	OldName               string // before a rename
	Created               bool
	InlineNames, Attached []string
	Members               []string // users the plan adds
	// RequireBoundary: with --boundary, every member must have it.
	RequireBoundary string
}

// NamedPolicyExpect is an inline policy on a user or group.
type NamedPolicyExpect struct {
	Address, Owner, Name, Document string
	Known                          bool
}

// OIDCExpect is an OIDC identity provider the plan creates or changes.
type OIDCExpect struct {
	Address string
	// ARN is exact, or for an EKS cluster in the same plan, empty with
	// EKSCluster set: the provider's URL must be that cluster's issuer.
	ARN, EKSCluster string
	ClientIDs       []string
	ClientIDsKnown  bool
	// Thumbprints are compared when the configuration sets them.
	Thumbprints      []string
	ThumbprintsKnown bool
	Created          bool
}

// KeyExpect is a KMS key the plan creates (found after the apply by its tags)
// or updates (by ARN).
type KeyExpect struct {
	Address     string
	ARN         string // updates only
	Created     bool
	Tags        map[string]string
	Policy      string // "" with PolicyKnown means the default key policy
	PolicyKnown bool
}

// AliasExpect is a KMS alias the plan creates or changes. Its key must be
// TargetARN, or a key this plan creates (TargetAddress).
type AliasExpect struct {
	Address, Name, TargetARN, TargetAddress string
}

// AuditExpect is a trail, detector, recorder or delivery channel. Want holds
// the known settings from the plan, by name.
type AuditExpect struct {
	Kind    string // "trail", "detector", "recorder", "channel"
	Address string
	Name    string // trail, recorder or channel name; detector ID if known
	Want    map[string]string
	// Unknown settings weren't known at plan time. They are checked by
	// shape: an ARN must be in the account, and logging must be on.
	Unknown []string
}

// ExpectSensitive works out Sensitive for a plan that Map accepted.
func ExpectSensitive(p *tfplan.Plan, t Target) Sensitive {
	s := Sensitive{Users: map[string]*UserExpect{}, Groups: map[string]*GroupExpect{}, Account: t.Account, Partition: t.Partition, Region: t.Region}
	user := func(name string) *UserExpect {
		if s.Users[name] == nil {
			s.Users[name] = &UserExpect{Name: name, InlineNames: []string{}, Attached: []string{}, Groups: []string{}}
		}
		return s.Users[name]
	}
	group := func(name string) *GroupExpect {
		if s.Groups[name] == nil {
			s.Groups[name] = &GroupExpect{Name: name, InlineNames: []string{}, Attached: []string{}, Members: []string{}}
		}
		g := s.Groups[name]
		g.RequireBoundary = t.Boundary
		return g
	}
	for _, rc := range p.ResourceChanges {
		if !rc.IsManaged() || !IsAWS(rc.ProviderName) {
			continue
		}
		for _, op := range rc.Change.Ops() {
			if op == tfplan.OpDelete {
				continue
			}
			c := ctx{p, rc, op, t}
			created := op == tfplan.OpCreate
			str := func(k string) string { v, _ := c.need(k); return v }
			switch rc.Type {
			case "aws_iam_user":
				u := user(str("name"))
				u.Address, u.Created = rc.Address, created
				if op == tfplan.OpUpdate && c.renamed() {
					u.OldName, _ = rc.Change.Before["name"].(string)
				}
				u.Tags, u.TagsKnown = knownTags(rc, op)
				u.Boundary, u.BoundaryKnown = rc.Value(op, "permissions_boundary")
				if !u.BoundaryKnown && rc.Change.AfterUnknown["permissions_boundary"] != true {
					u.BoundaryKnown = true
				}
			case "aws_iam_group":
				g := group(str("name"))
				g.Address, g.Created = rc.Address, created
				if op == tfplan.OpUpdate && c.renamed() {
					g.OldName, _ = rc.Change.Before["name"].(string)
				}
			case "aws_iam_user_policy":
				u := user(str("user"))
				u.InlineNames = append(u.InlineNames, str("name"))
				doc, ok := rc.Value(op, "policy")
				s.UserPolicies = append(s.UserPolicies, NamedPolicyExpect{rc.Address, u.Name, str("name"), doc, ok})
			case "aws_iam_group_policy":
				g := group(str("group"))
				g.InlineNames = append(g.InlineNames, str("name"))
				doc, ok := rc.Value(op, "policy")
				s.GroupPolicies = append(s.GroupPolicies, NamedPolicyExpect{rc.Address, g.Name, str("name"), doc, ok})
			case "aws_iam_user_policy_attachment":
				u := user(str("user"))
				u.Attached = append(u.Attached, str("policy_arn"))
			case "aws_iam_group_policy_attachment":
				g := group(str("group"))
				g.Attached = append(g.Attached, str("policy_arn"))
			case "aws_iam_user_group_membership":
				u := user(str("user"))
				groups, _ := stringList(rc, op, "groups")
				for _, name := range groups {
					u.Groups = append(u.Groups, name)
					g := group(name)
					g.Members = append(g.Members, u.Name)
				}
			case "aws_iam_group_membership":
				g := group(str("group"))
				users, _ := stringList(rc, op, "users")
				for _, name := range users {
					g.Members = append(g.Members, name)
					u := user(name)
					u.Groups = append(u.Groups, g.Name)
				}
			case "aws_iam_openid_connect_provider":
				o := OIDCExpect{Address: rc.Address, Created: created}
				if arns, err := oidcARNs(c); err == nil && len(arns) == 1 {
					if strings.HasSuffix(arns[0], "/*") {
						if cl, ok := c.refTarget("url", "aws_eks_cluster"); ok {
							o.EKSCluster, _ = cl.Value(tfplan.OpCreate, "name")
						}
					} else {
						o.ARN = arns[0]
					}
				}
				o.ClientIDs, o.ClientIDsKnown = stringList(rc, op, "client_id_list")
				if configured(p, rc, "thumbprint_list") {
					o.Thumbprints, o.ThumbprintsKnown = stringList(rc, op, "thumbprint_list")
				}
				s.OIDC = append(s.OIDC, o)
			case "aws_kms_key":
				k := KeyExpect{Address: rc.Address, Created: created}
				if !created {
					k.ARN = str("arn")
				}
				k.Tags, _ = knownTags(rc, op)
				k.Policy, k.PolicyKnown = rc.Value(op, "policy")
				if !k.PolicyKnown && rc.Change.AfterUnknown["policy"] != true {
					k.PolicyKnown = true // no policy: KMS sets the default one
				}
				s.Keys = append(s.Keys, k)
			case "aws_kms_alias":
				a := AliasExpect{Address: rc.Address, Name: str("name")}
				if id, ok := rc.Value(op, "target_key_id"); ok {
					a.TargetARN = id
					if !strings.HasPrefix(id, "arn:") {
						a.TargetARN = fmt.Sprintf("arn:%s:kms:%s:%s:key/%s", t.Partition, t.Region, t.Account, id)
					}
				} else if k, ok := c.refTarget("target_key_id", "aws_kms_key"); ok {
					a.TargetAddress = k.Address
				}
				s.Aliases = append(s.Aliases, a)
			case "aws_cloudtrail":
				want, unknown := known(rc, op, map[string]string{
					"s3_key_prefix": "", "kms_key_id": "", "cloud_watch_logs_group_arn": "",
					"cloud_watch_logs_role_arn": "", "sns_topic_name": "", "is_multi_region_trail": "false",
					"include_global_service_events": "true", "enable_log_file_validation": "false", "enable_logging": "true",
				})
				want["s3_bucket_name"] = str("s3_bucket_name") // Map refuses the trail if this isn't known
				if !unknownAttr(rc, "event_selector") && !unknownAttr(rc, "advanced_event_selector") {
					want["management_events"] = fmt.Sprint(managementEvents(rc.Change.After))
				} else {
					unknown = append(unknown, "management_events")
				}
				s.Audit = append(s.Audit, AuditExpect{Kind: "trail", Address: rc.Address, Name: str("name"), Want: want, Unknown: unknown})
			case "aws_guardduty_detector":
				id, _ := rc.Value(op, "id")
				want, unknown := known(rc, op, map[string]string{"enable": "true", "finding_publishing_frequency": ""})
				if !unknownAttr(rc, "datasources") {
					for k, v := range Flatten(rc.Change.After["datasources"]) {
						want["datasources."+k] = v
					}
				}
				s.Audit = append(s.Audit, AuditExpect{Kind: "detector", Address: rc.Address, Name: id, Want: want, Unknown: unknown})
			case "aws_config_configuration_recorder":
				want, unknown := known(rc, op, map[string]string{"role_arn": ""})
				for _, k := range recorderScope {
					if !unknownAttr(rc, k) {
						for f, v := range Flatten(rc.Change.After[k]) {
							want[k+"."+f] = v
						}
					}
				}
				if unknownAttr(rc, "recording_group") || len(Flatten(rc.Change.After["recording_group"])) == 0 {
					want["recording_group.all_supported"] = "true" // AWS's default when it isn't set
				}
				if unknownAttr(rc, "recording_mode") || len(Flatten(rc.Change.After["recording_mode"])) == 0 {
					want["recording_mode.recording_frequency"] = "CONTINUOUS"
				}
				s.Audit = append(s.Audit, AuditExpect{Kind: "recorder", Address: rc.Address, Name: str("name"), Want: want, Unknown: unknown})
			case "aws_config_configuration_recorder_status":
				want, unknown := known(rc, op, map[string]string{"is_enabled": "false"})
				s.Audit = append(s.Audit, AuditExpect{Kind: "recorder", Address: rc.Address, Name: str("name"), Want: want, Unknown: unknown})
			case "aws_config_delivery_channel":
				want, unknown := known(rc, op, map[string]string{"s3_key_prefix": "", "s3_kms_key_arn": "", "sns_topic_arn": ""})
				if b, err := c.need("s3_bucket_name"); err == nil {
					want["s3_bucket_name"] = b
				}
				s.Audit = append(s.Audit, AuditExpect{Kind: "channel", Address: rc.Address, Name: str("name"), Want: want, Unknown: unknown})
			}
		}
	}
	for _, u := range s.Users {
		sort.Strings(u.Groups)
	}
	for _, g := range s.Groups {
		sort.Strings(g.Members)
	}
	return s
}

// known returns the plan's values for keys that are known, with a default for
// ones that aren't set at all, and the keys that are unknown until apply.
func known(rc tfplan.ResourceChange, op tfplan.Op, defaults map[string]string) (map[string]string, []string) {
	out := map[string]string{}
	var unknown []string
	for _, k := range sortedKeys(defaults) {
		if unknownAttr(rc, k) {
			unknown = append(unknown, k)
			continue
		}
		switch v := rc.Change.After[k].(type) {
		case nil:
			out[k] = defaults[k]
		case string:
			out[k] = v
		case bool:
			out[k] = fmt.Sprint(v)
		default:
			unknown = append(unknown, k)
		}
	}
	return out, unknown
}
