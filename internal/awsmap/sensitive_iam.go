package awsmap

// IAM identities other than roles: OIDC identity providers, service-linked
// roles, users, groups, their policies and group memberships.
//
// IAM can limit these writes to the exact user, group or provider, and an
// attachment to the exact policy ARN, but not what an inline policy says or
// which user is added to a group. Those are checked after the apply (see
// Sensitive). iam:CreateAccessKey, iam:CreateLoginProfile and the other
// credential actions are never granted: the types that need them
// (aws_iam_access_key, aws_iam_user_login_profile, ...) still fail closed.

import (
	"fmt"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

func init() {
	registerType("aws_iam_openid_connect_provider", mapper{
		create: []string{"iam:CreateOpenIDConnectProvider"},
		delete: []string{"iam:DeleteOpenIDConnectProvider"},
		arns: func(c ctx) ([]string, error) {
			arns, err := oidcARNs(c)
			if c.op == tfplan.OpUpdate {
				return nil, err // see extra
			}
			return arns, err
		},
		extra: func(c ctx) ([]Grant, error) {
			arns, err := oidcARNs(c)
			if err != nil {
				return nil, err
			}
			switch c.op {
			case tfplan.OpCreate:
				return c.createTagGrant("iam:TagOpenIDConnectProvider", arns)
			case tfplan.OpUpdate:
				// Only what the plan changes: the audiences or the thumbprints.
				var acts []string
				if c.changed("client_id_list") {
					before, _ := stringList(c.rc, tfplan.OpDelete, "client_id_list")
					after, ok := stringList(c.rc, c.op, "client_id_list")
					if !ok {
						return nil, fmt.Errorf("%q is not known until apply, so asplanned can't scope it", "client_id_list")
					}
					if len(minus(after, before)) > 0 {
						acts = append(acts, "iam:AddClientIDToOpenIDConnectProvider")
					}
					if len(minus(before, after)) > 0 {
						acts = append(acts, "iam:RemoveClientIDFromOpenIDConnectProvider")
					}
				}
				if c.changed("thumbprint_list") {
					acts = append(acts, "iam:UpdateOpenIDConnectProviderThumbprint")
				}
				gs, err := c.tagChangeGrants("iam:TagOpenIDConnectProvider", "iam:UntagOpenIDConnectProvider", arns)
				if len(acts) > 0 {
					gs = append(gs, Grant{Actions: acts, Resources: arns})
				}
				return gs, err
			}
			return nil, nil
		},
	})

	// A service-linked role's trust and permissions are fixed by AWS. Creating
	// one is limited to the service the plan names.
	registerType("aws_iam_service_linked_role", mapper{
		update: []string{"iam:UpdateRole"},
		delete: []string{"iam:DeleteServiceLinkedRole"},
		arns: func(c ctx) ([]string, error) {
			if c.op == tfplan.OpCreate {
				return nil, nil // from extra, with the service condition
			}
			a, err := c.need("arn")
			if err != nil {
				return nil, err
			}
			if !strings.Contains(a, ":role/aws-service-role/") {
				return nil, fmt.Errorf("%q is not a service-linked role", a)
			}
			return []string{a}, nil
		},
		extra: func(c ctx) ([]Grant, error) {
			if c.op == tfplan.OpUpdate {
				a, err := c.need("arn")
				if err != nil {
					return nil, err
				}
				return c.tagChangeGrants("iam:TagRole", "iam:UntagRole", []string{a})
			}
			if c.op != tfplan.OpCreate {
				return nil, nil
			}
			svc, err := c.need("aws_service_name")
			if err != nil {
				return nil, err
			}
			if !strings.HasSuffix(svc, ".amazonaws.com") || strings.ContainsAny(svc, "*?/") {
				return nil, fmt.Errorf("aws_service_name %q is not an AWS service principal", svc)
			}
			arn := fmt.Sprintf("arn:%s:iam::%s:role/aws-service-role/%s/*", c.t.Partition, c.t.Account, svc)
			gs := []Grant{{
				Actions:   []string{"iam:CreateServiceLinkedRole"},
				Resources: []string{arn},
				Condition: map[string]map[string][]string{"StringEquals": {"iam:AWSServiceName": {svc}}},
			}}
			// Tags are added after the role is created: only these tags, on
			// this service's roles.
			tg, err := c.createTagGrant("iam:TagRole", []string{arn})
			if err != nil {
				return nil, err
			}
			gs = append(gs, tg...)
			return gs, nil
		},
	})

	registerType("aws_iam_user", mapper{
		create: []string{"iam:CreateUser"},
		delete: []string{"iam:DeleteUser"},
		arns: func(c ctx) ([]string, error) {
			arns, err := c.userOrGroupARNs("user")
			if err != nil {
				return nil, err
			}
			if c.t.Boundary != "" && c.op != tfplan.OpDelete {
				if b, ok := c.rc.Value(c.op, "permissions_boundary"); !ok || b != c.t.Boundary {
					return nil, fmt.Errorf("--boundary is set, so this user must set permissions_boundary = %q", c.t.Boundary)
				}
			}
			if c.op == tfplan.OpUpdate {
				return nil, nil // see extra
			}
			return arns, nil
		},
		extra: func(c ctx) ([]Grant, error) {
			arns, err := c.userOrGroupARNs("user")
			if err != nil {
				return nil, err
			}
			var acts []string
			switch c.op {
			case tfplan.OpUpdate:
				if c.renamed() {
					acts = append(acts, "iam:UpdateUser")
				}
				before, _ := c.rc.Change.Before["permissions_boundary"].(string)
				after, known := c.rc.Value(c.op, "permissions_boundary")
				switch {
				case !known && c.rc.Change.AfterUnknown["permissions_boundary"] == true:
					return nil, fmt.Errorf("%q is not known until apply, so asplanned can't scope it", "permissions_boundary")
				case after != before && after != "":
					acts = append(acts, "iam:PutUserPermissionsBoundary")
				case after != before:
					acts = append(acts, "iam:DeleteUserPermissionsBoundary")
				}
			case tfplan.OpDelete:
				if beforeBool(c.rc, "force_destroy", false) {
					// Removing everything the user has, so it can be deleted.
					// Virtual MFA devices aren't covered: deleting them needs
					// access to any device, so such users fail closed.
					acts = append(acts, "iam:DeleteUserPolicy", "iam:DetachUserPolicy", "iam:DeleteAccessKey",
						"iam:DeleteSSHPublicKey", "iam:DeactivateMFADevice", "iam:DeleteLoginProfile",
						"iam:DeleteSigningCertificate", "iam:DeleteServiceSpecificCredential")
				}
			}
			gs, err := c.tagChangeGrants("iam:TagUser", "iam:UntagUser", arns)
			if c.op == tfplan.OpCreate {
				gs, err = c.createTagGrant("iam:TagUser", arns)
			}
			if len(acts) > 0 {
				gs = append(gs, Grant{Actions: acts, Resources: arns})
			}
			return gs, err
		},
	})

	registerType("aws_iam_group", mapper{
		create: []string{"iam:CreateGroup"},
		update: []string{"iam:UpdateGroup"},
		delete: []string{"iam:DeleteGroup"},
		arns:   func(c ctx) ([]string, error) { return c.userOrGroupARNs("group") },
	})

	registerType("aws_iam_user_policy", mapper{
		create: []string{"iam:PutUserPolicy"},
		update: []string{"iam:PutUserPolicy"},
		delete: []string{"iam:DeleteUserPolicy"},
		arns: func(c ctx) ([]string, error) {
			if _, err := c.need("name"); err != nil {
				return nil, err
			}
			user, arns, err := c.iamEntityARNs("user", "user")
			if err != nil {
				return nil, err
			}
			return arns, c.checkKnownDocument("aws_iam_user", user)
		},
	})
	registerType("aws_iam_group_policy", mapper{
		create: []string{"iam:PutGroupPolicy"},
		update: []string{"iam:PutGroupPolicy"},
		delete: []string{"iam:DeleteGroupPolicy"},
		arns: func(c ctx) ([]string, error) {
			if _, err := c.need("name"); err != nil {
				return nil, err
			}
			group, arns, err := c.iamEntityARNs("group", "group")
			if err != nil {
				return nil, err
			}
			if err := c.checkKnownDocument("aws_iam_group", group); err != nil {
				return nil, err
			}
			return arns, c.checkGroupBoundary(group)
		},
	})

	// Attaching a policy is limited to the exact policy in the plan, so the
	// provider can't attach AdministratorAccess instead.
	registerType("aws_iam_user_policy_attachment", attachment("user", "iam:AttachUserPolicy", "iam:DetachUserPolicy"))
	registerType("aws_iam_group_policy_attachment", attachment("group", "iam:AttachGroupPolicy", "iam:DetachGroupPolicy"))

	// IAM can't limit which user is added to a group, only the group. The
	// post-apply check compares group members with the plan.
	registerType("aws_iam_user_group_membership", mapper{
		arns: func(c ctx) ([]string, error) { return nil, nil },
		extra: func(c ctx) ([]Grant, error) {
			user, err := c.need("user")
			if err != nil {
				return nil, err
			}
			if err := c.checkMemberBoundary(user); err != nil {
				return nil, err
			}
			before, _ := stringList(c.rc, tfplan.OpDelete, "groups")
			after, ok := stringList(c.rc, c.op, "groups")
			if !ok {
				return nil, fmt.Errorf("%q is not known until apply, so asplanned can't scope it", "groups")
			}
			var gs []Grant
			add := func(act string, groups []string) error {
				var arns []string
				for _, g := range groups {
					if strings.ContainsAny(g, "*?/:") {
						return fmt.Errorf("group %q is not a group name", g)
					}
					arns = append(arns, c.iamNameARNs("group", g, c.plannedPath("aws_iam_group", g))...)
				}
				if len(arns) > 0 {
					gs = append(gs, Grant{Actions: []string{act}, Resources: arns})
				}
				return nil
			}
			switch c.op {
			case tfplan.OpCreate:
				err = add("iam:AddUserToGroup", after)
			case tfplan.OpUpdate:
				if err = add("iam:AddUserToGroup", minus(after, before)); err == nil {
					err = add("iam:RemoveUserFromGroup", minus(before, after))
				}
			case tfplan.OpDelete:
				err = add("iam:RemoveUserFromGroup", before)
			}
			return gs, err
		},
	})
	// The users are added or removed one by one; only the action for the
	// planned direction is granted.
	registerType("aws_iam_group_membership", mapper{
		arns: func(c ctx) ([]string, error) { return nil, nil },
		extra: func(c ctx) ([]Grant, error) {
			_, arns, err := c.iamEntityARNs("group", "group")
			if err != nil {
				return nil, err
			}
			before, _ := stringList(c.rc, tfplan.OpDelete, "users")
			after, ok := stringList(c.rc, c.op, "users")
			if !ok {
				return nil, fmt.Errorf("%q is not known until apply, so asplanned can't scope it", "users")
			}
			var add, remove []string
			switch c.op {
			case tfplan.OpCreate:
				add = after
			case tfplan.OpUpdate:
				add, remove = minus(after, before), minus(before, after)
			case tfplan.OpDelete:
				remove = before
			}
			for _, u := range add {
				if err := c.checkMemberBoundary(u); err != nil {
					return nil, err
				}
			}
			var acts []string
			if len(add) > 0 {
				acts = append(acts, "iam:AddUserToGroup")
			}
			if len(remove) > 0 {
				acts = append(acts, "iam:RemoveUserFromGroup")
			}
			if len(acts) == 0 {
				return nil, nil
			}
			return []Grant{{Actions: acts, Resources: arns}}, nil
		},
	})
}

// attachment maps a managed policy attachment to a user or group.
func attachment(kind, attach, detach string) mapper {
	return mapper{
		arns: func(c ctx) ([]string, error) { return nil, nil },
		extra: func(c ctx) ([]Grant, error) {
			name, arns, err := c.iamEntityARNs(kind, kind)
			if err != nil {
				return nil, err
			}
			if kind == "group" {
				if err := c.checkGroupBoundary(name); err != nil {
					return nil, err
				}
			}
			policyARN, err := c.need("policy_arn")
			if err != nil {
				return nil, err
			}
			if strings.ContainsAny(policyARN, "*?") {
				return nil, fmt.Errorf("policy_arn %q has a wildcard", policyARN)
			}
			act := attach
			if c.op == tfplan.OpDelete {
				act = detach
			}
			return []Grant{{
				Actions:   []string{act},
				Resources: arns,
				Condition: map[string]map[string][]string{"ArnEquals": {"iam:PolicyARN": {policyARN}}},
			}}, nil
		},
	}
}

// userOrGroupARNs returns the ARN of an aws_iam_user or aws_iam_group, and on
// a rename the new ARN as well.
func (c ctx) userOrGroupARNs(kind string) ([]string, error) {
	name, err := c.need("name")
	if err != nil {
		return nil, err
	}
	path, err := c.optionalSafe("path", "/")
	if err != nil {
		return nil, err
	}
	arns := c.iamNameARNs(kind, name, path)
	if c.op == tfplan.OpUpdate && c.renamed() {
		oldName, _ := c.rc.Change.Before["name"].(string)
		oldPath, _ := c.rc.Change.Before["path"].(string)
		if oldName == "" || policySafe("name", oldName+oldPath) != nil {
			return nil, fmt.Errorf("can't tell the %s's current name", kind)
		}
		if oldPath == "" {
			oldPath = "/"
		}
		arns = append(arns, c.iamNameARNs(kind, oldName, oldPath)...)
	}
	return arns, nil
}

func (c ctx) renamed() bool {
	return c.rc.Change.Before["name"] != c.rc.Change.After["name"] || c.rc.Change.Before["path"] != c.rc.Change.After["path"]
}

// createdHere reports whether the plan creates a resource of this type and
// name. With --boundary, users it creates must have the boundary.
func (c ctx) createdHere(typ, name string) bool {
	for _, m := range c.p.ResourceChanges {
		if m.Type != typ || !m.IsManaged() {
			continue
		}
		created := false
		for _, op := range m.Change.Ops() {
			created = created || op == tfplan.OpCreate
		}
		if n, ok := m.Value(tfplan.OpCreate, "name"); ok && n == name && created {
			return true
		}
	}
	return false
}

// checkMemberBoundary: with --boundary, a user may only be added to a group
// if this plan creates it, because only then is its boundary known.
func (c ctx) checkMemberBoundary(user string) error {
	if c.t.Boundary == "" || c.op == tfplan.OpDelete || c.createdHere("aws_iam_user", user) {
		return nil
	}
	return fmt.Errorf("--boundary is set and user %q isn't created by this plan, so asplanned can't tell whether it has the boundary; adding it to a group could give it permissions outside the boundary", user)
}

// checkGroupBoundary: with --boundary, a group may only be given permissions
// if this plan creates it and every member it adds is a user the plan creates
// (with the boundary). An existing group could have members without it.
func (c ctx) checkGroupBoundary(group string) error {
	if c.t.Boundary == "" || c.op == tfplan.OpDelete {
		return nil
	}
	if !c.createdHere("aws_iam_group", group) {
		return fmt.Errorf("--boundary is set and group %q isn't created by this plan; its members may not have the boundary, so giving it permissions isn't allowed", group)
	}
	return nil
}

// checkKnownDocument: an inline policy whose document isn't known at plan
// time can't be checked after the apply. That is only allowed on a user or
// group this plan creates (like a new role's trust policy, with a warning);
// on an existing one it could give its access away unnoticed.
func (c ctx) checkKnownDocument(typ, name string) error {
	if c.op == tfplan.OpDelete {
		return nil
	}
	if _, ok := c.rc.Value(c.op, "policy"); ok || c.createdHere(typ, name) {
		return nil
	}
	return fmt.Errorf("the policy document is not known until apply, so asplanned can't check it on existing %s %q; make it known at plan time", strings.TrimPrefix(typ, "aws_iam_"), name)
}

func minus(a, b []string) []string {
	skip := map[string]bool{}
	for _, x := range b {
		skip[x] = true
	}
	var out []string
	for _, x := range a {
		if !skip[x] {
			out = append(out, x)
		}
	}
	return out
}

// oidcARNs is the ARN of an OIDC identity provider: oidc-provider/ followed
// by the issuer URL without https://.
func oidcARNs(c ctx) ([]string, error) {
	if c.op != tfplan.OpCreate {
		a, err := c.need("arn")
		if err != nil {
			return nil, err
		}
		return []string{a}, nil
	}
	if u, ok := c.rc.Value(c.op, "url"); ok {
		host, err := oidcHost(u)
		if err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("arn:%s:iam::%s:oidc-provider/%s", c.t.Partition, c.t.Account, host)}, nil
	}
	// An EKS cluster created in the same plan: its issuer has a random ID.
	// Allow only EKS issuers in this region; the check after the apply makes
	// sure the provider created is the cluster's.
	if _, ok := c.refTarget("url", "aws_eks_cluster"); ok {
		return []string{fmt.Sprintf("arn:%s:iam::%s:oidc-provider/oidc.eks.%s.amazonaws.com/id/*", c.t.Partition, c.t.Account, c.t.Region)}, nil
	}
	return nil, fmt.Errorf("%q is not known until apply, so asplanned can't scope it; set it to a fixed value, or apply the resources it depends on first", "url")
}

func oidcHost(u string) (string, error) {
	host := strings.TrimSuffix(strings.TrimPrefix(u, "https://"), "/")
	if host == "" || strings.ContainsAny(host, "*? ") || strings.Contains(host, "://") {
		return "", fmt.Errorf("url %q is not an https issuer URL", u)
	}
	return host, nil
}
