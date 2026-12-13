package verify

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/iam"

	"github.com/geek0ps/asplanned/internal/awsmap"
)

// userAccess lists what a user has, or nil if it doesn't exist.
func userAccess(ctx context.Context, c SensitiveIAM, name string) (*entity, error) {
	if _, err := c.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(name)}); notFound(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	e := &entity{}
	n := aws.String(name)
	var marker *string
	for {
		out, err := c.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: n, Marker: marker})
		if err != nil {
			return nil, err
		}
		e.inline = append(e.inline, out.PolicyNames...)
		if marker = out.Marker; !out.IsTruncated {
			break
		}
	}
	e.docs = map[string]string{}
	for _, p := range e.inline {
		out, err := c.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: n, PolicyName: aws.String(p)})
		if err != nil && !notFound(err) {
			return nil, err
		}
		if err == nil {
			e.docs[p] = aws.ToString(out.PolicyDocument)
		}
	}
	for marker = nil; ; {
		out, err := c.ListAttachedUserPolicies(ctx, &iam.ListAttachedUserPoliciesInput{UserName: n, Marker: marker})
		if err != nil {
			return nil, err
		}
		for _, p := range out.AttachedPolicies {
			e.attached = append(e.attached, aws.ToString(p.PolicyArn))
		}
		if marker = out.Marker; !out.IsTruncated {
			break
		}
	}
	for marker = nil; ; {
		out, err := c.ListGroupsForUser(ctx, &iam.ListGroupsForUserInput{UserName: n, Marker: marker})
		if err != nil {
			return nil, err
		}
		for _, g := range out.Groups {
			e.groups = append(e.groups, aws.ToString(g.GroupName))
		}
		if marker = out.Marker; !out.IsTruncated {
			break
		}
	}
	return e, nil
}

// groupAccess lists a group's policies and members, or nil if it doesn't exist.
func groupAccess(ctx context.Context, c SensitiveIAM, name string) (*entity, error) {
	e := &entity{}
	n := aws.String(name)
	var marker *string
	for {
		out, err := c.GetGroup(ctx, &iam.GetGroupInput{GroupName: n, Marker: marker})
		if notFound(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for _, u := range out.Users {
			e.members = append(e.members, aws.ToString(u.UserName))
		}
		if marker = out.Marker; !out.IsTruncated {
			break
		}
	}
	for marker = nil; ; {
		out, err := c.ListGroupPolicies(ctx, &iam.ListGroupPoliciesInput{GroupName: n, Marker: marker})
		if err != nil {
			return nil, err
		}
		e.inline = append(e.inline, out.PolicyNames...)
		if marker = out.Marker; !out.IsTruncated {
			break
		}
	}
	e.docs = map[string]string{}
	for _, p := range e.inline {
		out, err := c.GetGroupPolicy(ctx, &iam.GetGroupPolicyInput{GroupName: n, PolicyName: aws.String(p)})
		if err != nil && !notFound(err) {
			return nil, err
		}
		if err == nil {
			e.docs[p] = aws.ToString(out.PolicyDocument)
		}
	}
	for marker = nil; ; {
		out, err := c.ListAttachedGroupPolicies(ctx, &iam.ListAttachedGroupPoliciesInput{GroupName: n, Marker: marker})
		if err != nil {
			return nil, err
		}
		for _, p := range out.AttachedPolicies {
			e.attached = append(e.attached, aws.ToString(p.PolicyArn))
		}
		if marker = out.Marker; !out.IsTruncated {
			break
		}
	}
	return e, nil
}

// checkUsers: a user the plan creates must have exactly what the plan gives
// it and no credentials; an existing user may only gain what the plan adds.
func checkUsers(ctx context.Context, c Clients, e awsmap.Sensitive, before *Snapshot, r *Result) error {
	for _, name := range sortedNames(e.Users) {
		want := e.Users[name]
		got, err := userAccess(ctx, c.IAM, name)
		if err != nil {
			return err
		}
		if got == nil {
			continue // not created (the apply may have stopped early)
		}
		old := before.users[name]
		base := &entity{}
		if old != nil {
			base = old
		} else if !want.Created {
			r.mismatch("user %s exists now but didn't before the apply, and the plan doesn't create it; check it now", name)
		}
		for _, p := range extra(got.inline, union(base.inline, want.InlineNames)) {
			r.mismatch("user %s has inline policy %q, which isn't in the plan", name, p)
			r.restore("user "+name+" inline policy "+p, "", "aws iam delete-user-policy --user-name %s --policy-name %s", name, p)
		}
		for _, p := range extra(got.attached, union(base.attached, want.Attached)) {
			r.mismatch("user %s has policy %s attached, which isn't in the plan", name, p)
			r.restore("user "+name+" attached "+p, "", "aws iam detach-user-policy --user-name %s --policy-arn %s", name, p)
		}
		sameDocs(r, "user", name, base.docs, got.docs, want.InlineNames)
		for _, g := range extra(got.groups, union(base.groups, want.Groups)) {
			r.mismatch("user %s is in group %s, which isn't in the plan", name, g)
			r.restore("user "+name+" in group "+g, "", "aws iam remove-user-from-group --user-name %s --group-name %s", name, g)
		}
		if old == nil {
			if err := checkNoCredentials(ctx, c.IAM, name, r); err != nil {
				return err
			}
		}
		if want.Address != "" && (want.BoundaryKnown || want.TagsKnown) {
			out, err := c.IAM.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(name)})
			if err != nil {
				return err
			}
			b := ""
			if out.User.PermissionsBoundary != nil {
				b = aws.ToString(out.User.PermissionsBoundary.PermissionsBoundaryArn)
			}
			if want.BoundaryKnown && b != want.Boundary {
				r.mismatch("%s: permissions boundary is %q, plan says %q", want.Address, b, want.Boundary)
			}
			tags := map[string]string{}
			for _, t := range out.User.Tags {
				tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
			}
			if want.TagsKnown && !maps.Equal(tags, want.Tags) {
				// Tags can give access through tag-based policies.
				r.mismatch("%s: tags are %v, plan says %v", want.Address, tags, want.Tags)
			}
		}
		r.Checked++
	}
	return nil
}

// sameDocs: inline policies the plan doesn't write must be unchanged.
func sameDocs(r *Result, kind, name string, before, after map[string]string, planned []string) {
	skip := map[string]bool{}
	for _, p := range planned {
		skip[p] = true
	}
	for _, p := range sortedNames(before) {
		if skip[p] {
			continue
		}
		old := before[p]
		if dec, err := url.QueryUnescape(old); err == nil {
			old = dec // IAM returns documents URL-encoded
		}
		if a, ok := after[p]; ok && !samePolicy(old, a) {
			r.mismatch("%s %s: inline policy %q changed during the apply, which isn't in the plan; check it now", kind, name, p)
			r.restore(kind+" "+name+" inline policy "+p, old,
				"aws iam put-"+kind+"-policy --"+kind+"-name %s --policy-name %s --policy-document file://{doc}", name, p)
		}
	}
}

// checkNoCredentials: the plan never creates credentials (asplanned doesn't
// grant the actions), so a new user must have none.
func checkNoCredentials(ctx context.Context, c SensitiveIAM, name string, r *Result) error {
	n := aws.String(name)
	keys, err := c.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: n})
	if err != nil {
		return err
	}
	for _, k := range keys.AccessKeyMetadata {
		id := aws.ToString(k.AccessKeyId)
		r.mismatch("user %s has access key %s, which isn't in the plan; delete it now", name, id)
		r.restore("user "+name+" access key "+id, "", "aws iam delete-access-key --user-name %s --access-key-id %s", name, id)
	}
	if _, err := c.GetLoginProfile(ctx, &iam.GetLoginProfileInput{UserName: n}); err == nil {
		r.mismatch("user %s has a console password, which isn't in the plan; delete it now", name)
		r.restore("user "+name+" console password", "", "aws iam delete-login-profile --user-name %s", name)
	} else if !notFound(err) {
		return err
	}
	ssh, err := c.ListSSHPublicKeys(ctx, &iam.ListSSHPublicKeysInput{UserName: n})
	if err != nil {
		return err
	}
	if len(ssh.SSHPublicKeys) > 0 {
		r.mismatch("user %s has %d SSH public keys, which aren't in the plan", name, len(ssh.SSHPublicKeys))
	}
	certs, err := c.ListSigningCertificates(ctx, &iam.ListSigningCertificatesInput{UserName: n})
	if err != nil {
		return err
	}
	if len(certs.Certificates) > 0 {
		r.mismatch("user %s has %d signing certificates, which aren't in the plan", name, len(certs.Certificates))
	}
	creds, err := c.ListServiceSpecificCredentials(ctx, &iam.ListServiceSpecificCredentialsInput{UserName: n})
	if err != nil {
		return err
	}
	if len(creds.ServiceSpecificCredentials) > 0 {
		r.mismatch("user %s has %d service-specific credentials, which aren't in the plan", name, len(creds.ServiceSpecificCredentials))
	}
	mfa, err := c.ListMFADevices(ctx, &iam.ListMFADevicesInput{UserName: n})
	if err != nil {
		return err
	}
	if len(mfa.MFADevices) > 0 {
		r.mismatch("user %s has %d MFA devices, which aren't in the plan", name, len(mfa.MFADevices))
	}
	return nil
}

// checkGroups: a new group must have only the planned members and policies;
// an existing group may only gain what the plan adds. With --boundary, every
// member of a new group must have the boundary.
func checkGroups(ctx context.Context, c Clients, e awsmap.Sensitive, before *Snapshot, r *Result) error {
	for _, name := range sortedNames(e.Groups) {
		want := e.Groups[name]
		got, err := groupAccess(ctx, c.IAM, name)
		if err != nil {
			return err
		}
		if got == nil {
			continue
		}
		old := before.groups[name]
		base := &entity{}
		if old != nil {
			base = old
		} else if !want.Created {
			r.mismatch("group %s exists now but didn't before the apply, and the plan doesn't create it; check it now", name)
		}
		for _, u := range extra(got.members, union(base.members, want.Members)) {
			r.mismatch("group %s has member %s, which isn't in the plan; remove it now", name, u)
			r.restore("group "+name+" member "+u, "", "aws iam remove-user-from-group --user-name %s --group-name %s", u, name)
		}
		for _, p := range extra(got.inline, union(base.inline, want.InlineNames)) {
			r.mismatch("group %s has inline policy %q, which isn't in the plan", name, p)
			r.restore("group "+name+" inline policy "+p, "", "aws iam delete-group-policy --group-name %s --policy-name %s", name, p)
		}
		for _, p := range extra(got.attached, union(base.attached, want.Attached)) {
			r.mismatch("group %s has policy %s attached, which isn't in the plan", name, p)
			r.restore("group "+name+" attached "+p, "", "aws iam detach-group-policy --group-name %s --policy-arn %s", name, p)
		}
		sameDocs(r, "group", name, base.docs, got.docs, want.InlineNames)
		if want.Created && want.RequireBoundary != "" {
			for _, u := range got.members {
				out, err := c.IAM.GetUser(ctx, &iam.GetUserInput{UserName: aws.String(u)})
				if err != nil {
					return err
				}
				if out.User.PermissionsBoundary == nil || aws.ToString(out.User.PermissionsBoundary.PermissionsBoundaryArn) != want.RequireBoundary {
					r.mismatch("group %s has member %s without the permissions boundary %s", name, u, want.RequireBoundary)
				}
			}
		}
		r.Checked++
	}
	return nil
}

// checkNamedPolicies compares inline user and group policies with the plan.
func checkNamedPolicies(ctx context.Context, c Clients, e awsmap.Sensitive, _ *Snapshot, r *Result) error {
	for _, want := range e.UserPolicies {
		out, err := c.IAM.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: aws.String(want.Owner), PolicyName: aws.String(want.Name)})
		if notFound(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !want.Known {
			r.Unchecked = append(r.Unchecked, want.Address+": policy")
			continue
		}
		if !r.same(want.Address+": policy", want.Document, aws.ToString(out.PolicyDocument)) {
			r.restore(want.Address, want.Document, "aws iam put-user-policy --user-name %s --policy-name %s --policy-document file://{doc}", want.Owner, want.Name)
		}
		r.Checked++
	}
	for _, want := range e.GroupPolicies {
		out, err := c.IAM.GetGroupPolicy(ctx, &iam.GetGroupPolicyInput{GroupName: aws.String(want.Owner), PolicyName: aws.String(want.Name)})
		if notFound(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !want.Known {
			r.Unchecked = append(r.Unchecked, want.Address+": policy")
			continue
		}
		if !r.same(want.Address+": policy", want.Document, aws.ToString(out.PolicyDocument)) {
			r.restore(want.Address, want.Document, "aws iam put-group-policy --group-name %s --policy-name %s --policy-document file://{doc}", want.Owner, want.Name)
		}
		r.Checked++
	}
	return nil
}

func oidcARNs(ctx context.Context, c SensitiveIAM) (map[string]bool, error) {
	out, err := c.ListOpenIDConnectProviders(ctx, &iam.ListOpenIDConnectProvidersInput{})
	if err != nil {
		return nil, err
	}
	m := map[string]bool{}
	for _, p := range out.OpenIDConnectProviderList {
		m[aws.ToString(p.Arn)] = true
	}
	return m, nil
}

// checkOIDC: every provider created during the apply must be in the plan,
// and planned providers must have the planned audiences (client IDs).
func checkOIDC(ctx context.Context, c Clients, e awsmap.Sensitive, before *Snapshot, r *Result) error {
	if len(e.OIDC) == 0 {
		return nil
	}
	after, err := oidcARNs(ctx, c.IAM)
	if err != nil {
		return err
	}
	planned := map[string]awsmap.OIDCExpect{}
	var fromEKS []awsmap.OIDCExpect
	for _, o := range e.OIDC {
		if o.ARN != "" {
			planned[o.ARN] = o
		} else if o.EKSCluster != "" {
			fromEKS = append(fromEKS, o)
		}
	}
	// An EKS cluster's provider: its URL must be the cluster's issuer.
	for _, o := range fromEKS {
		out, err := c.EKS.DescribeCluster(ctx, &eks.DescribeClusterInput{Name: aws.String(o.EKSCluster)})
		if apiCode(err) == "ResourceNotFoundException" {
			continue // no cluster: no provider for it is expected
		}
		if err != nil {
			return fmt.Errorf("reading EKS cluster %s: %w", o.EKSCluster, err)
		}
		issuer := ""
		if out.Cluster != nil && out.Cluster.Identity != nil && out.Cluster.Identity.Oidc != nil {
			issuer = aws.ToString(out.Cluster.Identity.Oidc.Issuer)
		}
		host := strings.TrimSuffix(strings.TrimPrefix(issuer, "https://"), "/")
		if host == "" {
			continue
		}
		planned[fmt.Sprintf("arn:%s:iam::%s:oidc-provider/%s", e.Partition, e.Account, host)] = o
	}
	for _, a := range sortedNames(after) {
		if before.oidc[a] {
			continue
		}
		if _, ok := planned[a]; !ok {
			r.mismatch("OIDC identity provider %s was created during the apply and isn't in the plan; delete it now", a)
			r.restore("OIDC identity provider "+a, "", "aws iam delete-open-id-connect-provider --open-id-connect-provider-arn %s", a)
		}
	}
	for _, a := range sortedNames(planned) {
		want := planned[a]
		if !after[a] || (!want.ClientIDsKnown && !want.ThumbprintsKnown) {
			continue
		}
		out, err := c.IAM.GetOpenIDConnectProvider(ctx, &iam.GetOpenIDConnectProviderInput{OpenIDConnectProviderArn: aws.String(a)})
		if err != nil {
			return err
		}
		got := out.ClientIDList
		if x, y := extra(got, want.ClientIDs), extra(want.ClientIDs, got); want.ClientIDsKnown && len(x)+len(y) > 0 {
			r.mismatch("%s: client IDs are %v, plan says %v", want.Address, got, want.ClientIDs)
		}
		tp := out.ThumbprintList
		if x, y := extra(tp, want.Thumbprints), extra(want.Thumbprints, tp); want.ThumbprintsKnown && len(x)+len(y) > 0 {
			r.mismatch("%s: thumbprints are %v, plan says %v", want.Address, tp, want.Thumbprints)
		}
		r.Checked++
	}
	return nil
}
