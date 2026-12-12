// Command gensar converts AWS's machine-readable Service Authorization
// Reference (https://servicereference.us-east-1.amazonaws.com/) into the
// compressed table asplanned embeds. For each write action it records
// whether the action can be limited by tag: aws:RequestTag in the request,
// or aws:ResourceTag on every resource it acts on.
//
// Usage: go run ./tools/gensar
package main

import (
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const index = "https://servicereference.us-east-1.amazonaws.com/"

// Action is one write action: the resource types it acts on (service:name,
// a trailing * means optional), whether aws:RequestTag applies to the whole
// request, and whether it only changes tags.
type action struct {
	Resources  []string `json:"r,omitempty"`
	RequestTag bool     `json:"q,omitempty"`
	Tagging    bool     `json:"g,omitempty"`
}

// resource is one resource type: its ARN formats and which tag condition keys
// it supports.
type resource struct {
	ARNs        []string `json:"a"`
	ResourceTag bool     `json:"t,omitempty"`
	RequestTag  bool     `json:"q,omitempty"`
}

type table struct {
	Source    string              `json:"source"`
	Fetched   string              `json:"fetched"`
	Actions   map[string]action   `json:"actions"`
	Resources map[string]resource `json:"resources"`
}

type service struct {
	Name    string `json:"Name"`
	Actions []struct {
		Name                string   `json:"Name"`
		ActionConditionKeys []string `json:"ActionConditionKeys"`
		Annotations         struct {
			Properties struct {
				IsList, IsTaggingOnly, IsWrite, IsPermissionManagement bool
			}
		}
		Resources []struct{ Name string }
	}
	Resources []struct {
		Name          string
		ARNFormats    []string
		ConditionKeys []string
	}
}

func get(url string, v any) error {
	for i := 0; ; i++ {
		resp, err := http.Get(url)
		if err == nil && resp.StatusCode == 200 {
			defer resp.Body.Close()
			return json.NewDecoder(resp.Body).Decode(v)
		}
		if resp != nil {
			resp.Body.Close()
		}
		if i == 3 {
			return fmt.Errorf("%s: %v", url, err)
		}
		time.Sleep(time.Second)
	}
}

func has(keys []string, k string) bool {
	for _, x := range keys {
		if x == k {
			return true
		}
	}
	return false
}

func main() {
	out := flag.String("o", "internal/awsmap/sardata.json.gz", "output file")
	flag.Parse()
	var idx []struct{ Service, URL string }
	if err := get(index, &idx); err != nil {
		log.Fatal(err)
	}
	t := table{Source: index, Fetched: time.Now().UTC().Format("2006-01-02"), Actions: map[string]action{}, Resources: map[string]resource{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	var failed []string
	for _, s := range idx {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var svc service
			if err := get(s.URL, &svc); err != nil {
				mu.Lock()
				failed = append(failed, s.Service)
				mu.Unlock()
				return
			}
			svcName := strings.ToLower(svc.Name)
			mu.Lock()
			defer mu.Unlock()
			for _, r := range svc.Resources {
				t.Resources[svcName+":"+r.Name] = resource{
					ARNs:        r.ARNFormats,
					ResourceTag: has(r.ConditionKeys, "aws:ResourceTag/${TagKey}"),
					RequestTag:  has(r.ConditionKeys, "aws:RequestTag/${TagKey}"),
				}
			}
			for _, a := range svc.Actions {
				p := a.Annotations.Properties
				if !p.IsWrite && !p.IsTaggingOnly && !p.IsPermissionManagement {
					continue
				}
				x := action{RequestTag: has(a.ActionConditionKeys, "aws:RequestTag/${TagKey}"), Tagging: p.IsTaggingOnly}
				for _, r := range a.Resources {
					x.Resources = append(x.Resources, svcName+":"+r.Name)
				}
				t.Actions[svcName+":"+a.Name] = x
			}
		}()
	}
	wg.Wait()
	if len(failed) > 0 {
		sort.Strings(failed)
		log.Fatalf("could not fetch: %s", strings.Join(failed, ", "))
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
	fmt.Printf("%d services, %d write actions, %d resource types\n", len(idx), len(t.Actions), len(t.Resources))
}
