package azrun

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// A conditional grant gets a role of its own, and its assignment carries
// the condition; one that comes back without it stops the run.
func TestConditionalGrantKeepsItsCondition(t *testing.T) {
	for _, drop := range []bool{false, true} {
		var mu sync.Mutex
		stored := map[string]string{}
		var roles []string
		c := fakeARM(t, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/roleDefinitions/"):
				var rd roleDefinition
				json.NewDecoder(r.Body).Decode(&rd)
				roles = append(roles, strings.Join(rd.Properties.Permissions[0].Actions, ","))
			case r.Method == http.MethodPut:
				var ra roleAssignment
				json.NewDecoder(r.Body).Decode(&ra)
				if drop {
					ra.Properties.Condition = ""
				}
				b, _ := json.Marshal(ra)
				stored[r.URL.Path] = string(b)
			case r.Method == http.MethodGet:
				fmt.Fprint(w, stored[r.URL.Path])
			}
		})
		cond := "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (x))"
		_, err := c.Grant(context.Background(), "run", "p", map[string][]string{"/subscriptions/s/resourceGroups/g": {"*/read"}},
			[]Conditional{{Scope: "/subscriptions/s/resourceGroups/g", Actions: []string{"Microsoft.Authorization/roleAssignments/write"}, Condition: cond}}, time.Now())
		if drop != (err != nil) {
			t.Errorf("drop=%v: err %v", drop, err)
		}
		if len(roles) != 2 || roles[0] != "*/read" || roles[1] != "Microsoft.Authorization/roleAssignments/write" {
			t.Errorf("roles %v", roles)
		}
		if !drop {
			n := 0
			for _, v := range stored {
				if strings.Contains(v, `"conditionVersion":"2.0"`) {
					n++
				}
			}
			if n != 1 {
				t.Errorf("want one conditioned assignment, got %v", stored)
			}
		}
	}
}

func TestWaitGoneCountsNoAccessAsGone(t *testing.T) {
	calls := 0
	c := fakeARM(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		if strings.HasPrefix(r.URL.Path, "/subscriptions/s/resourceGroups/a") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprint(w, `{"value":[{"actions":["*/read"],"notActions":[]}]}`)
	})
	err := WaitGone(context.Background(), c, map[string][]string{
		"/subscriptions/s/resourceGroups/a": {"Microsoft.Storage/storageAccounts/write"},
		"/subscriptions/s/resourceGroups/b": {"Microsoft.Storage/storageAccounts/write"},
	}, time.Second)
	if err != nil {
		t.Errorf("got %v", err)
	}
	err = WaitGone(context.Background(), c, map[string][]string{"/subscriptions/s/resourceGroups/b": {"*/read"}}, 0)
	if err == nil {
		t.Error("an action still in effect was taken as gone")
	}
}
