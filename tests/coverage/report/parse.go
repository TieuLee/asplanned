package main

import (
	"bufio"
	"encoding/json"
	"io"
	"regexp"
	"strings"
)

// Finding is one thing that stopped a stage: a permission the scoped
// credentials didn't have, a resource type asplanned refused, or another
// error.
type Finding struct {
	Cloud        string `json:"cloud"`
	Scenario     string `json:"scenario"`
	Stage        string `json:"stage"`
	Address      string `json:"address,omitempty"`
	ResourceType string `json:"resource_type,omitempty"`
	Operation    string `json:"operation,omitempty"` // create, update, delete, read, replace
	// Kind is one of the Kind* constants.
	Kind   string `json:"kind"`
	Action string `json:"action,omitempty"` // missing action, such as ec2:CreateTags
	Scope  string `json:"scope,omitempty"`  // resource ARN or Azure scope, redacted
	Cause  string `json:"cause,omitempty"`  // why AWS refused, such as "no session policy allows"
	// Decoded is true when the action and scope came from an AWS encoded
	// authorization message.
	Decoded bool   `json:"decoded,omitempty"`
	Message string `json:"message,omitempty"` // redacted, shortened
	// encoded is the AWS encoded authorization message, kept only in memory
	// for decoding and never written out.
	encoded string
}

// Finding kinds.
const (
	KindAccessDenied        = "access_denied"               // AWS AccessDenied / UnauthorizedOperation
	KindAuthorizationFailed = "authorization_failed"        // Azure AuthorizationFailed
	KindLinkedAuthorization = "linked_authorization_failed" // Azure LinkedAuthorizationFailed
	KindRefused             = "refused"                     // asplanned: can't scope this plan
	KindError               = "error"                       // anything else
)

var (
	awsAction  = regexp.MustCompile(`not authorized to perform:?\s*([A-Za-z0-9-]+:[A-Za-z0-9*]+)`)
	awsRes     = regexp.MustCompile(`on resource:?\s*"?([^"\s,]+?)"?(?:[\s,]|$)`)
	awsCause   = regexp.MustCompile(`because ((?:no|an?) [^.]*?(?:allows|deny)[^.]*?)(?: the [A-Za-z0-9-]+:[A-Za-z0-9*]+ action)?(?:\.|$|\s+Encoded|,)`)
	awsEncoded = regexp.MustCompile(`[Ee]ncoded authorization failure message:\s*([A-Za-z0-9_\-+/=]+)`)
	awsDenied  = regexp.MustCompile(`\b(AccessDenied(?:Exception)?|UnauthorizedOperation|AuthorizationError|AuthorizationErrorException|UnauthorizedException|Client\.UnauthorizedOperation)\b|StatusCode: 403`)

	azAuthFailed = regexp.MustCompile(`does not have authorization to perform action '([^']+)' over scope '([^']+)'`)
	azLinked     = regexp.MustCompile(`does not have permission to perform action\(s\) '([^']+)' on the linked scope\(s\) '([^']+)'`)
)

// tfLine is the part of a `terraform apply -json` line we read.
type tfLine struct {
	Type string `json:"type"`
	Hook struct {
		Resource struct {
			Addr         string `json:"addr"`
			ResourceType string `json:"resource_type"`
		} `json:"resource"`
		Action string `json:"action"`
	} `json:"hook"`
	Diagnostic *struct {
		Severity string `json:"severity"`
		Summary  string `json:"summary"`
		Detail   string `json:"detail"`
		Address  string `json:"address"`
		Snippet  *struct {
			Context string `json:"context"`
		} `json:"snippet"`
	} `json:"diagnostic"`
}

// snippetType gets the resource type from a snippet context such as
// `resource "aws_vpc" "this"`.
var snippetType = regexp.MustCompile(`resource "([a-z0-9_]+)" "`)

// ParseTerraformJSON reads the machine-readable output of `terraform apply
// -json` and returns a finding per error diagnostic.
func ParseTerraformJSON(r io.Reader) []Finding {
	ops := map[string]string{} // address -> action from apply_start/apply_errored
	types := map[string]string{}
	var errored []string
	var out []Finding
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var l tfLine
		if json.Unmarshal(sc.Bytes(), &l) != nil {
			continue
		}
		switch l.Type {
		case "apply_start", "apply_errored":
			a := l.Hook.Resource.Addr
			ops[a] = l.Hook.Action
			types[a] = l.Hook.Resource.ResourceType
			if l.Type == "apply_errored" {
				errored = append(errored, a)
			}
		case "diagnostic":
			d := l.Diagnostic
			if d == nil || d.Severity != "error" {
				continue
			}
			f := classify(d.Summary + ": " + d.Detail)
			f.Address = d.Address
			if f.Address == "" && len(errored) == 1 {
				f.Address = errored[0]
			}
			if f.Address != "" {
				f.ResourceType = types[f.Address]
				f.Operation = ops[f.Address]
				if f.ResourceType == "" {
					f.ResourceType = typeFromAddress(f.Address)
				}
			}
			if f.ResourceType == "" && d.Snippet != nil {
				if m := snippetType.FindStringSubmatch(d.Snippet.Context); m != nil {
					f.ResourceType = m[1]
				}
			}
			out = append(out, f)
		}
	}
	return out
}

// typeFromAddress returns aws_vpc for module.vpc.aws_vpc.this[0].
func typeFromAddress(addr string) string {
	parts := strings.Split(addr, ".")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "module" {
			i++
			continue
		}
		if parts[i] == "data" {
			if i+1 < len(parts) {
				return parts[i+1]
			}
			return ""
		}
		return parts[i]
	}
	return ""
}

// classify turns an error message into a finding with kind, action and scope.
func classify(msg string) Finding {
	f := Finding{Kind: KindError, Message: shorten(Redact(msg), 600)}
	if m := azLinked.FindStringSubmatch(msg); m != nil {
		f.Kind, f.Action, f.Scope = KindLinkedAuthorization, m[1], Redact(m[2])
		return f
	}
	if m := azAuthFailed.FindStringSubmatch(msg); m != nil {
		f.Kind, f.Action, f.Scope = KindAuthorizationFailed, m[1], Redact(m[2])
		return f
	}
	if m := awsAction.FindStringSubmatch(msg); m != nil {
		f.Kind, f.Action = KindAccessDenied, m[1]
		if r := awsRes.FindStringSubmatch(msg); r != nil {
			f.Scope = Redact(r[1])
		}
		if c := awsCause.FindStringSubmatch(msg); c != nil {
			f.Cause = strings.TrimSpace(c[1])
		}
	} else if awsDenied.MatchString(msg) {
		f.Kind = KindAccessDenied
	}
	if m := awsEncoded.FindStringSubmatch(msg); m != nil {
		f.Kind = KindAccessDenied
		f.encoded = m[1]
	}
	return f
}

// ParseAsplannedStderr finds asplanned's own refusals ("can't scope this
// plan:" followed by "  - ADDRESS: REASON" lines) and its other errors.
func ParseAsplannedStderr(r io.Reader) []Finding {
	var out []Finding
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	inList := false
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "asplanned: can't scope this plan:"):
			inList = true
		case inList && strings.HasPrefix(line, "  - "):
			addr, reason, _ := strings.Cut(strings.TrimPrefix(line, "  - "), ": ")
			out = append(out, Finding{
				Kind:         KindRefused,
				Address:      addr,
				ResourceType: typeFromAddress(addr),
				Message:      shorten(Redact(reason), 300),
			})
		default:
			inList = false
			// Other asplanned failures before Terraform started, such as
			// "asplanned: post-apply IAM check: ..." or AssumeRole errors.
			if strings.HasPrefix(line, "asplanned: ") && !strings.HasPrefix(line, "asplanned: warning") && looksFatal(line) {
				f := classify(strings.TrimPrefix(line, "asplanned: "))
				f.Address = "(asplanned)"
				out = append(out, f)
			}
		}
	}
	return out
}

// looksFatal matches asplanned's error lines (printed by main as
// "asplanned: <err>"), not its progress messages.
func looksFatal(line string) bool {
	for _, p := range []string{"asplanned: running", "asplanned: policy is", "asplanned: deleted", "asplanned: granting",
		"asplanned: waiting", "asplanned: in effect", "asplanned: removed", "asplanned: post-apply IAM check passed",
		"asplanned: removing role assignments: <nil>"} {
		if strings.HasPrefix(line, p) {
			return false
		}
	}
	return !strings.Contains(line, " resources limited to ") && !strings.HasPrefix(line, "asplanned: exit status")
}

func shorten(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

var (
	reGUID     = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reSub      = regexp.MustCompile(`(?i)/subscriptions/[0-9a-f-]{36}`)
	reAccount  = regexp.MustCompile(`\b\d{12}\b`)
	rePrincipl = regexp.MustCompile(`User: arn:[^ ]+ is not`)
	reAKID     = regexp.MustCompile(`\b(AKIA|ASIA)[A-Z0-9]{16}\b`)
	reEncoded  = regexp.MustCompile(`([Ee]ncoded authorization failure message:\s*)[A-Za-z0-9_\-+/=]{20,}`)
	reJWT      = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)
	reBearer   = regexp.MustCompile(`(?i)bearer\s+\S+`)
	reKV       = regexp.MustCompile(`(?i)\b(sig|secret|client_secret|password|token|key|sas)=[^&\s"']+`)
	reLong     = regexp.MustCompile(`[A-Za-z0-9/+=_-]{40,}`)
	reEmail    = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	reRequest  = regexp.MustCompile(`(?i)(RequestID|request id|x-ms-request-id|correlation id|tracking id)[:=]?\s*"?[A-Za-z0-9-]+"?`)
)

// Redact removes account IDs, subscription, tenant and object IDs, access
// key IDs, principals, request IDs and encoded messages, so reports can be
// shared and committed.
func Redact(s string) string {
	s = reEncoded.ReplaceAllString(s, "${1}{encoded}")
	s = reJWT.ReplaceAllString(s, "{jwt}")
	s = reBearer.ReplaceAllString(s, "Bearer {redacted}")
	s = reKV.ReplaceAllString(s, "$1={redacted}")
	s = reEmail.ReplaceAllString(s, "{email}")
	s = rePrincipl.ReplaceAllString(s, "User: {principal} is not")
	s = reSub.ReplaceAllString(s, "/subscriptions/{subscription}")
	s = reGUID.ReplaceAllString(s, "{guid}")
	s = reAccount.ReplaceAllString(s, "{account}")
	s = reAKID.ReplaceAllString(s, "{access-key}")
	s = reRequest.ReplaceAllString(s, "$1 {id}")
	// Long opaque strings (secret keys, session tokens), but not ARNs, IDs
	// or paths, which have separators every few characters.
	s = reLong.ReplaceAllStringFunc(s, func(m string) string {
		if strings.Count(m, "/") > 2 || strings.Count(m, "-") > 3 {
			return m
		}
		return "{redacted}"
	})
	return s
}
