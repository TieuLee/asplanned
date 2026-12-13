package awsmap

import (
	"flag"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

var updateGolden = flag.Bool("update", false, "rewrite testdata/exact_reads.golden")

// The reads each exact type allows on any resource come from pike's data.
// They're pinned here, so a data refresh that adds a read shows up in review.
func TestExactReadsGolden(t *testing.T) {
	var lines []string
	for typ := range mappers {
		if !strings.HasPrefix(typ, "aws_") {
			continue
		}
		seen := map[string]bool{}
		for _, op := range []tfplan.Op{tfplan.OpCreate, tfplan.OpUpdate, tfplan.OpDelete} {
			c := ctx{p: plan(), rc: rc(typ, "x", nil, map[string]any{}, map[string]any{}), op: op, t: target}
			for _, g := range readsGrant(c) {
				for _, a := range g.Actions {
					seen[a] = true
				}
			}
		}
		if len(seen) == 0 {
			continue
		}
		var acts []string
		for a := range seen {
			acts = append(acts, a)
		}
		sort.Strings(acts)
		lines = append(lines, typ+": "+strings.Join(acts, " "))
	}
	sort.Strings(lines)
	got := strings.Join(lines, "\n") + "\n"
	const path = "testdata/exact_reads.golden"
	if *updateGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("reads on any resource changed; review them, then run go test ./internal/awsmap -run ExactReadsGolden -update\n%s", got)
	}
}
