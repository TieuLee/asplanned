// Command genpike converts pike's AWS resource mappings
// (https://github.com/JamesWoolfenden/pike, Apache-2.0) into the compressed
// table asplanned embeds for its "actions only" tier.
//
// Usage: go run ./tools/genpike -commit SHA <pike checkout>/src/mapping/aws/resource
//
// Changes from the source data: files with the same name are merged; files that
// are malformed, list no apply actions, or grant a whole service (such as
// "s3:*") are left out, so those resource types stay unsupported.
package main

import (
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type entry struct {
	Apply      []string            `json:"apply"`
	Modify     []string            `json:"modify,omitempty"`
	Destroy    []string            `json:"destroy,omitempty"`
	Attributes map[string][]string `json:"attributes,omitempty"`
}

type table struct {
	Source string           `json:"source"`
	Commit string           `json:"commit"`
	Types  map[string]entry `json:"types"`
}

var wholeService = regexp.MustCompile(`^[a-z0-9-]+:\*$`)

func main() {
	commit := flag.String("commit", "", "pike commit the files come from")
	out := flag.String("o", "internal/awsmap/pikedata.json.gz", "output file")
	flag.Parse()
	if flag.NArg() != 1 || *commit == "" {
		log.Fatal("usage: genpike -commit SHA <dir>")
	}
	t := table{Source: "https://github.com/JamesWoolfenden/pike", Commit: *commit, Types: map[string]entry{}}
	skipped := map[string]string{}   // reason, if no usable file
	forbidden := map[string]string{} // grants a whole service: always left out
	err := filepath.WalkDir(flag.Arg(0), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		name := strings.TrimSuffix(d.Name(), ".json")
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var raw []struct {
			Apply      []string            `json:"apply"`
			Modify     []string            `json:"modify"`
			Destroy    []string            `json:"destroy"`
			Attributes map[string][]string `json:"attributes"`
		}
		if json.Unmarshal(b, &raw) != nil || len(raw) != 1 {
			skipped[name] = "malformed"
			return nil
		}
		r := raw[0]
		if len(r.Apply) == 0 {
			skipped[name] = "no apply actions"
			return nil
		}
		all := append(append(append([]string{}, r.Apply...), r.Modify...), r.Destroy...)
		for _, as := range r.Attributes {
			all = append(all, as...)
		}
		for _, a := range all {
			if wholeService.MatchString(a) {
				forbidden[name] = "grants a whole service (" + a + ")"
				return nil
			}
		}
		e := t.Types[name]
		e.Apply = union(e.Apply, r.Apply)
		e.Modify = union(e.Modify, r.Modify)
		e.Destroy = union(e.Destroy, r.Destroy)
		if len(r.Attributes) > 0 && e.Attributes == nil {
			e.Attributes = map[string][]string{}
		}
		for k, as := range r.Attributes {
			e.Attributes[k] = union(e.Attributes[k], as)
		}
		t.Types[name] = e
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
	for name := range skipped {
		if _, ok := t.Types[name]; ok {
			delete(skipped, name) // another file with the same name was usable
		}
	}
	for name, why := range forbidden {
		delete(t.Types, name)
		skipped[name] = why
	}
	f, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	zw, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
	enc := json.NewEncoder(zw)
	if err := enc.Encode(t); err != nil {
		log.Fatal(err)
	}
	zw.Close()
	f.Close()
	names := make([]string, 0, len(skipped))
	for n := range skipped {
		names = append(names, n+" ("+skipped[n]+")")
	}
	sort.Strings(names)
	fmt.Printf("wrote %d resource types to %s; skipped %d:\n  %s\n", len(t.Types), *out, len(skipped), strings.Join(names, "\n  "))
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(a, b...) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
