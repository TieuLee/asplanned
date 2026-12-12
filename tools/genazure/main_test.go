package main

import (
	"reflect"
	"testing"
)

func TestCandidates(t *testing.T) {
	cases := map[string][]string{
		"virtualNetworks": {"virtual_network_id", "network_id"},
		"flexibleServers": {"flexible_server_id", "server_id"},
		"policies":        {"policy_id"},
		"addresses":       {"address_id"},
	}
	for k, want := range cases {
		if got := candidates(k, "_id"); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", k, got, want)
		}
	}
}

func TestFromSource(t *testing.T) {
	src := `
func resourceThingCreate(d *pluginsdk.ResourceData, meta interface{}) error {
	serverId, err := servers.ParseServerID(d.Get("server_id").(string))
	if err != nil {
		return err
	}
	other := thing.NewOtherID(subscriptionId, "x", "y", "z")
	id := thing.NewThingID(serverId.SubscriptionId, serverId.ResourceGroupName, serverId.ServerName, d.Get("name").(string))
	return nil
}
var r = &pluginsdk.Resource{Create: resourceThingCreate,}
`
	got, ok := fromSource(src, 4)
	want := []string{"", "^server_id", "^server_id", "{name}"}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v %v, want %v", got, ok, want)
	}
}

func TestTemplateRejectsNonARM(t *testing.T) {
	b := block{Attributes: map[string]attr{"name": {Type: "string", Required: true}}}
	for _, id := range []string{
		"https://example.vault.azure.net/secrets/x",
		"/subscriptions/s/resourceGroups/g/providers/Microsoft.KeyVault/vaults/v|x",
		"/subscriptions/s/providers/Microsoft.Security/pricings/x",
	} {
		if _, err := template(id, b, ""); err == nil {
			t.Errorf("%s: want an error", id)
		}
	}
}
