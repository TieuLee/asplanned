// Command report turns the logs of a coverage run (tests/coverage/run.sh)
// into a machine-readable list of gaps: which resource types and operations
// failed under asplanned, and which action was missing on which scope.
//
// Usage: go run ./tests/coverage/report [-decode-aws] [-fail-on-gaps] RUN_DIR
//
// RUN_DIR/results/<cloud>/<scenario>/<stage>.exit holds the exit code of one
// stage; <stage>.jsonl is Terraform's -json output and <stage>.log is stderr
// (asplanned's messages). It writes RUN_DIR/report.json and RUN_DIR/report.md.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Stage is the outcome of one asplanned exec (or plan) in a scenario.
type Stage struct {
	Cloud    string `json:"cloud"`
	Scenario string `json:"scenario"`
	Stage    string `json:"stage"`
	Result   string `json:"result"` // ok, failed, refused
	ExitCode int    `json:"exit_code"`
}

// Report is report.json.
type Report struct {
	Run      map[string]string `json:"run"`
	Stages   []Stage           `json:"stages"`
	Findings []Finding         `json:"findings"`
}

// stageOrder sorts stages in the order run.sh runs them.
var stageOrder = []string{"init", "rg-plan", "rg-apply", "plan-apply", "apply", "plan-update", "update", "plan-destroy", "destroy", "cleanup", "rg-plan-destroy", "rg-destroy", "rg-cleanup"}

func stageRank(s string) int {
	for i, n := range stageOrder {
		if n == s {
			return i
		}
	}
	return len(stageOrder)
}

func main() {
	decode := flag.Bool("decode-aws", false, "decode AWS encoded authorization messages with sts:DecodeAuthorizationMessage (uses the default AWS credentials)")
	failOnGaps := flag.Bool("fail-on-gaps", false, "exit 3 if any stage failed")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: report [-decode-aws] [-fail-on-gaps] RUN_DIR")
		os.Exit(2)
	}
	dir := flag.Arg(0)
	rep, err := Build(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		os.Exit(1)
	}
	if *decode {
		if err := decodeAWS(context.Background(), rep.Findings); err != nil {
			fmt.Fprintln(os.Stderr, "report: warning: decoding AWS authorization messages:", err)
		}
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "report.json"), append(b, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(filepath.Join(dir, "report.md"), []byte(Markdown(rep)), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		os.Exit(1)
	}
	failed := 0
	for _, s := range rep.Stages {
		if s.Result != "ok" {
			failed++
		}
	}
	fmt.Printf("report: %d stages, %d failed, %d findings; wrote %s and %s\n", len(rep.Stages), failed, len(rep.Findings),
		filepath.Join(dir, "report.json"), filepath.Join(dir, "report.md"))
	if *failOnGaps && failed > 0 {
		os.Exit(3)
	}
}

// Build reads a run directory.
func Build(dir string) (*Report, error) {
	rep := &Report{Run: readEnvFile(filepath.Join(dir, "run.env"))}
	exits, err := filepath.Glob(filepath.Join(dir, "results", "*", "*", "*.exit"))
	if err != nil {
		return nil, err
	}
	if len(exits) == 0 {
		return nil, errors.New("no results in " + dir)
	}
	for _, ef := range exits {
		base := strings.TrimSuffix(ef, ".exit")
		scen := filepath.Base(filepath.Dir(ef))
		cloud := filepath.Base(filepath.Dir(filepath.Dir(ef)))
		st := Stage{Cloud: cloud, Scenario: scen, Stage: filepath.Base(base), Result: "ok"}
		b, err := os.ReadFile(ef)
		if err != nil {
			return nil, err
		}
		st.ExitCode, err = strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", ef, err)
		}
		var fs []Finding
		if f, err := os.Open(base + ".log"); err == nil {
			fs = append(fs, ParseAsplannedStderr(f)...)
			f.Close()
		}
		if f, err := os.Open(base + ".jsonl"); err == nil {
			fs = append(fs, ParseTerraformJSON(f)...)
			f.Close()
		}
		if st.ExitCode != 0 {
			st.Result = "failed"
			if len(fs) == 0 {
				fs = append(fs, Finding{Kind: KindError, Message: shorten(Redact(tail(base+".log", 6)), 600)})
			}
		} else {
			// A successful stage may still print error diagnostics (rare);
			// keep only real failures.
			fs = nil
		}
		for i := range fs {
			fs[i].Cloud, fs[i].Scenario, fs[i].Stage = cloud, scen, st.Stage
			if fs[i].Kind == KindRefused {
				st.Result = "refused"
			}
		}
		rep.Stages = append(rep.Stages, st)
		rep.Findings = append(rep.Findings, fs...)
	}
	sort.SliceStable(rep.Stages, func(i, j int) bool {
		a, b := rep.Stages[i], rep.Stages[j]
		if a.Cloud+a.Scenario != b.Cloud+b.Scenario {
			return a.Cloud+"/"+a.Scenario < b.Cloud+"/"+b.Scenario
		}
		return stageRank(a.Stage) < stageRank(b.Stage)
	})
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if a.Cloud+a.Scenario != b.Cloud+b.Scenario {
			return a.Cloud+"/"+a.Scenario < b.Cloud+"/"+b.Scenario
		}
		return stageRank(a.Stage) < stageRank(b.Stage)
	})
	return rep, nil
}

// readEnvFile reads KEY=VALUE lines (run metadata written by run.sh).
func readEnvFile(path string) map[string]string {
	m := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return m
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			m[k] = Redact(v)
		}
	}
	return m
}

func tail(path string, n int) string {
	f, err := os.Open(path)
	if err != nil {
		return "(no log)"
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 8<<20))
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

// Markdown renders the report for people.
func Markdown(r *Report) string {
	var b strings.Builder
	b.WriteString("# asplanned coverage report\n\n")
	keys := make([]string, 0, len(r.Run))
	for k := range r.Run {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "- %s: `%s`\n", k, r.Run[k])
	}
	if len(keys) == 0 {
		fmt.Fprintf(&b, "- generated: %s\n", time.Now().UTC().Format(time.RFC3339))
	}

	b.WriteString("\n## Stages\n\n| Cloud | Scenario | Stage | Result |\n|---|---|---|---|\n")
	for _, s := range r.Stages {
		if strings.HasPrefix(s.Stage, "plan-") || strings.HasPrefix(s.Stage, "rg-plan") {
			if s.Result == "ok" {
				continue // plans are only interesting when they fail
			}
		}
		res := s.Result
		switch s.Result {
		case "ok":
			res = "ok"
		case "refused":
			res = "**refused by asplanned**"
		default:
			res = fmt.Sprintf("**failed** (exit %d)", s.ExitCode)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", s.Cloud, s.Scenario, s.Stage, res)
	}

	// Gaps: permission findings grouped by what's missing.
	type key struct{ cloud, rtype, op, kind, action, scope string }
	groups := map[key][]string{}
	var order []key
	var refused, other []Finding
	for _, f := range r.Findings {
		switch f.Kind {
		case KindRefused:
			refused = append(refused, f)
			continue
		case KindError:
			other = append(other, f)
			continue
		}
		k := key{f.Cloud, f.ResourceType, f.Operation, f.Kind, f.Action, f.Scope}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = appendUnique(groups[k], f.Scenario+"/"+f.Stage)
	}
	b.WriteString("\n## Missing permissions\n\n")
	if len(order) == 0 {
		b.WriteString("None.\n")
	} else {
		b.WriteString("| Cloud | Resource type | Operation | Kind | Missing action | Scope | Seen in |\n|---|---|---|---|---|---|---|\n")
		for _, k := range order {
			act := k.action
			if act == "" {
				act = "(not in the message)"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | `%s` | `%s` | %s |\n", cell(k.cloud), cell(k.rtype), cell(k.op), k.kind, cell(act), cell(k.scope), cell(strings.Join(groups[k], ", ")))
		}
	}
	b.WriteString("\n## Refused by asplanned (not supported yet)\n\n")
	if len(refused) == 0 {
		b.WriteString("None.\n")
	} else {
		seen := map[string]bool{}
		b.WriteString("| Cloud | Resource type | Reason | Seen in |\n|---|---|---|---|\n")
		for _, f := range refused {
			k := f.Cloud + f.ResourceType + f.Message
			if seen[k] {
				continue
			}
			seen[k] = true
			fmt.Fprintf(&b, "| %s | %s | %s | %s/%s |\n", cell(f.Cloud), cell(f.ResourceType), cell(f.Message), cell(f.Scenario), f.Stage)
		}
	}
	b.WriteString("\n## Other errors\n\n")
	if len(other) == 0 {
		b.WriteString("None.\n")
	}
	for _, f := range other {
		fmt.Fprintf(&b, "- %s/%s/%s %s: %s\n", cell(f.Cloud), cell(f.Scenario), f.Stage, cell(f.Address), cell(f.Message))
	}
	return b.String()
}

// cell makes provider-controlled text safe in a Markdown table or list:
// no pipes, HTML, backticks or line breaks.
func cell(s string) string {
	return strings.NewReplacer("|", "\\|", "<", "&lt;", ">", "&gt;", "`", "'", "\n", " ", "\r", " ").Replace(s)
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}
