// Command genazure builds the azurerm type table asplanned embeds
// (internal/azmap/azdata.json.gz). For each resource type in the
// hashicorp/azurerm provider it records the Azure Resource Manager (ARM)
// resource type, a template for the resource's ID built from planned
// attributes, and, for types asplanned must not scope yet, why.
//
// Inputs, all from real data:
//   - the provider source at a pinned tag (git checkout): the import ID in
//     each resource's documentation gives the ID shape and ARM type, and the
//     resource's Go file shows which API calls it makes;
//   - the provider schema (terraform providers schema -json), for the
//     attributes that hold each part of the ID and which attributes are
//     secrets the provider reads back;
//   - every operation Azure defines (az provider operation list -o json):
//     a type is supported only if Azure defines <type>/write for it.
//
// Usage:
//
//	git clone --depth 1 --branch v4.81.0 --filter=blob:none --sparse \
//	  https://github.com/hashicorp/terraform-provider-azurerm.git azurerm
//	(cd azurerm && git sparse-checkout set website/docs/r internal/services)
//	terraform providers schema -json | gzip > schema.json.gz   # in a stack pinning the same version
//	az provider operation list -o json | gzip > ops.json.gz
//	az provider list --query "[].{ns:namespace, types:resourceTypes[].{t:resourceType, v:apiVersions}}" -o json | gzip > api.json.gz
//	go run ./tools/genazure -src azurerm -schema schema.json.gz -ops ops.json.gz -api api.json.gz
package main

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

const version = "4.81.0"

// Type is one azurerm resource type, as azmap reads it.
type Type struct {
	// ARM is the ARM resource type, as Azure's operation list spells it, such
	// as Microsoft.Network/virtualNetworks/subnets. For an association
	// (Writes), it is the type of the resource the association changes.
	ARM string `json:"a,omitempty"`
	// ID is a template for the resource's ID: {attr} is a planned attribute,
	// {subscription} the target subscription.
	ID string `json:"i,omitempty"`
	// Writes is set for associations: the resource's ID is another
	// resource's, which applying it changes.
	Writes bool `json:"w,omitempty"`
	// Delete is set when Azure defines <ARM>/delete.
	Delete bool `json:"d,omitempty"`
	// No says why the type isn't supported, or fails closed.
	No string `json:"n,omitempty"`
	// Sens says why granting this type's write on a whole resource group or
	// parent is dangerous: asplanned then checks, before granting, that no
	// resource of the type exists there that the plan doesn't name.
	Sens string `json:"s,omitempty"`
	// Code lists attributes that carry code the plan shows only as
	// "(sensitive value)" (custom_data, extension blocks): planning them
	// fails closed.
	Code []string `json:"c,omitempty"`
}

// Table is the embedded data.
type Table struct {
	Source string          `json:"source"`
	Ops    string          `json:"ops"`
	Types  map[string]Type `json:"types"`
	// Joins lists, per ARM type (lower case), the actions that link
	// something to a resource of that type.
	Joins map[string][]string `json:"joins"`
	// Versions is an ARM API version, per ARM type (lower case), for listing
	// resources of the types a check needs.
	Versions map[string]string `json:"versions"`
}

type attr struct {
	Type      any  `json:"type"`
	Required  bool `json:"required"`
	Optional  bool `json:"optional"`
	Computed  bool `json:"computed"`
	Sensitive bool `json:"sensitive"`
}

type block struct {
	Attributes map[string]attr `json:"attributes"`
	BlockTypes map[string]struct {
		Block block `json:"block"`
	} `json:"block_types"`
}

func main() {
	src := flag.String("src", "", "azurerm provider checkout (website/docs/r and internal/services)")
	schemaFile := flag.String("schema", "", "provider schema JSON (gzip)")
	opsFile := flag.String("ops", "", "az provider operation list output (gzip)")
	apiFile := flag.String("api", "", "API versions: az provider list --query \"[].{ns:namespace, types:resourceTypes[].{t:resourceType, v:apiVersions}}\" (gzip)")
	out := flag.String("out", "internal/azmap/azdata.json.gz", "output")
	report := flag.String("report", "", "write a per-type report here (TSV)")
	flag.Parse()
	if *src == "" || *schemaFile == "" || *opsFile == "" || *apiFile == "" {
		log.Fatal("need -src, -schema, -ops and -api")
	}

	var schema struct {
		ProviderSchemas map[string]struct {
			ResourceSchemas map[string]struct {
				Block block `json:"block"`
			} `json:"resource_schemas"`
		} `json:"provider_schemas"`
	}
	readGz(*schemaFile, &schema)
	ps, ok := schema.ProviderSchemas["registry.terraform.io/hashicorp/azurerm"]
	if !ok {
		log.Fatal("schema has no hashicorp/azurerm provider")
	}

	var providers []struct {
		Name       string `json:"name"`
		Operations []op   `json:"operations"`
		Types      []struct {
			Name       string `json:"name"`
			Operations []op   `json:"operations"`
		} `json:"resourceTypes"`
	}
	readGz(*opsFile, &providers)
	ops := map[string]string{} // lower -> canonical
	for _, p := range providers {
		for _, o := range p.Operations {
			if !o.Data {
				ops[strings.ToLower(o.Name)] = o.Name
			}
		}
		for _, t := range p.Types {
			for _, o := range t.Operations {
				if !o.Data {
					ops[strings.ToLower(o.Name)] = o.Name
				}
			}
		}
	}
	if len(ops) < 10000 {
		log.Fatalf("only %d operations; is %s the full operation list?", len(ops), *opsFile)
	}

	files := sourceFiles(filepath.Join(*src, "internal/services"))

	t := Table{
		Source: "hashicorp/terraform-provider-azurerm v" + version,
		Ops:    "az provider operation list, " + time.Now().UTC().Format("2006-01-02"),
		Types:  map[string]Type{},
		Joins:  joins(ops),
	}
	var names []string
	for n := range ps.ResourceSchemas {
		names = append(names, n)
	}
	sort.Strings(names)
	var rep strings.Builder
	for _, name := range names {
		b := ps.ResourceSchemas[name].Block
		ty := derive(name, b, filepath.Join(*src, "website/docs/r", strings.TrimPrefix(name, "azurerm_")+".html.markdown"), files[name], ops)
		t.Types[name] = ty
	}
	refuseShared(t.Types)
	markSensitive(t.Types, ps.ResourceSchemas)
	t.Versions = versions(*apiFile, t.Types, t.Joins)
	for _, name := range names {
		ty := t.Types[name]
		fmt.Fprintf(&rep, "%s\t%s\t%s\t%s\n", name, ty.ARM, ty.ID, ty.No)
	}
	if *report != "" {
		if err := os.WriteFile(*report, []byte(rep.String()), 0o644); err != nil {
			log.Fatal(err)
		}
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
	if err := zw.Close(); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
	ok2, no := 0, 0
	for _, ty := range t.Types {
		if ty.No == "" {
			ok2++
		} else {
			no++
		}
	}
	log.Printf("%d types: %d supported, %d not", len(t.Types), ok2, no)
}

type op struct {
	Name string `json:"name"`
	Data bool   `json:"isDataAction"`
}

func readGz(name string, v any) {
	f, err := os.Open(name)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		log.Fatal(err)
	}
	if err := json.NewDecoder(zr).Decode(v); err != nil {
		log.Fatalf("%s: %v", name, err)
	}
}

// joinSuffixes are the actions asplanned grants on a resource another
// planned resource links to. Others in the join family (joinPerimeter,
// joinViaServiceEndpoint and so on) change what the linked resource trusts,
// so they are left out: an apply that needs one fails.
var joinSuffixes = []string{"/join/action", "/joinipconfiguration/action", "/joinnetworksecurityrule/action"}

func joins(ops map[string]string) map[string][]string {
	out := map[string][]string{}
	for l, canon := range ops {
		for _, s := range joinSuffixes {
			if strings.HasSuffix(l, s) {
				k := strings.TrimSuffix(l, s)
				out[k] = append(out[k], canon)
			}
		}
	}
	for _, v := range out {
		sort.Strings(v)
	}
	return out
}

var (
	typedRe   = regexp.MustCompile(`(?s)\) ResourceType\(\) string \{\s*return "(azurerm_\w+)"`)
	regRe     = regexp.MustCompile(`"(azurerm_\w+)":\s*(\w+)\(\)`)
	funcDefRe = regexp.MustCompile(`(?m)^func (\w+)\(\) \*pluginsdk\.Resource`)
)

// sourceFiles finds the Go file that implements each resource type: for a
// typed resource, the file whose ResourceType() returns the name; otherwise
// the file defining the function SupportedResources() registers it with.
func sourceFiles(dir string) map[string]string {
	out := map[string]string{}
	funcs := map[string]map[string]string{} // package dir -> func -> file
	regs := map[string]map[string]string{}  // package dir -> type -> func
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		s := string(b)
		pd := filepath.Dir(p)
		for _, m := range typedRe.FindAllStringSubmatch(s, -1) {
			out[m[1]] = p
		}
		for _, m := range funcDefRe.FindAllStringSubmatch(s, -1) {
			if funcs[pd] == nil {
				funcs[pd] = map[string]string{}
			}
			funcs[pd][m[1]] = p
		}
		if strings.HasSuffix(p, "registration.go") {
			i := strings.Index(s, ") SupportedResources()")
			if i >= 0 {
				body := s[i:]
				if j := strings.Index(body, "\n}"); j >= 0 {
					body = body[:j]
				}
				for _, m := range regRe.FindAllStringSubmatch(body, -1) {
					if regs[pd] == nil {
						regs[pd] = map[string]string{}
					}
					regs[pd][m[1]] = m[2]
				}
			}
		}
		return nil
	})
	for pd, m := range regs {
		for typ, fn := range m {
			if f, ok := funcs[pd][fn]; ok {
				if _, done := out[typ]; !done {
					out[typ] = f
				}
			}
		}
	}
	return out
}

var importRe = regexp.MustCompile("terraform import (azurerm_\\w+)\\.\\S+\\s+[\"']?([^\"'\\s`]+)")

// importID returns the example import ID from a resource's documentation.
func importID(doc, name string) string {
	f, err := os.Open(doc)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	in := false
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, "## Import") {
			in = true
		}
		if !in {
			continue
		}
		if m := importRe.FindStringSubmatch(l); m != nil && m[1] == name {
			return m[2]
		}
	}
	return ""
}

// accessControl matches ARM types that grant access to something, or run
// code with a resource's identity (VM extensions and run commands):
// asplanned never scopes these yet (phase 2 adds checked support).
var accessControl = regexp.MustCompile(`(?i)(^microsoft\.authorization/|roleassignment|roledefinition|accesspolic|federatedidentitycredential|^microsoft\.keyvault/|^microsoft\.managedidentity/userassignedidentities/.+|^microsoft\.resources/deployments|^microsoft\.resources/deploymentscripts|^microsoft\.resources/templatespecs|privilegedaccess|^microsoft\.aad/|^microsoft\.azureactivedirectory/|^microsoft\.management/|^microsoft\.blueprint/|^microsoft\.security/|^microsoft\.policyinsights/|^microsoft\.managedservices/|lockedresource|/locks$|administrators$|principalassignments$|/users$|^microsoft\.(compute|hybridcompute)/.*/(extensions|runcommands)$|^microsoft\.kubernetesconfiguration/)`)

// accessNames catches the same by Terraform type name, in case an ID
// doesn't say.
var accessNames = regexp.MustCompile(`(role_assignment|role_definition|role_management|access_policy|federated_identity|_pim_|^azurerm_pim|key_vault|managed_hardware_security_module|_lock$|policy_assignment|policy_definition|policy_set_definition|policy_exemption|policy_remediation|lighthouse|management_group|blueprint|security_center|advanced_threat_protection|sentinel|template_deployment|resource_deployment_script|marketplace|role_|principal_assignment|_admin|administrator|_user$|_extension$|run_command)`)

// secretCalls are API calls that read keys, secrets or credentials. They are
// POST actions (Microsoft.X/.../listKeys/action and the like) that give the
// caller secrets, so types that make them fail closed for now.
var secretCalls = regexp.MustCompile(`\.(List\w*Keys?|List\w*Secrets?|List\w*Credentials?|List\w*ConnectionStrings?|ListWithKeys|ListAccountSas|ListServiceSas|Get\w*Keys?|GetSharedKey\w*|Regenerate\w*|Generate\w*Token\w*|List\w*Token\w*|List\w*Password\w*|Get\w*Secrets?|ListAuthorizationRule\w*Keys)\(`)

// dataPlane imports are SDKs for data-plane APIs (DataActions).
var dataPlane = regexp.MustCompile(`"(github\.com/jackofallops/giovanni|github\.com/tombuildsstuff/giovanni|github\.com/tombuildsstuff/kermit|github\.com/hashicorp/go-azure-sdk/data-plane|[^"]*/dataplane[^"]*)`)

// writesAllowed are the associations asplanned supports: each writes the
// resource named in its ID, and was checked by hand. Others whose ID is
// another resource's fail closed: guessing wrongly would grant write on a
// whole resource (a storage account for an inventory policy).
var writesAllowed = map[string]bool{
	"azurerm_subnet_network_security_group_association": true,
	"azurerm_subnet_route_table_association":            true,
	"azurerm_subnet_nat_gateway_association":            true,
}

// overrides correct types whose documented ID doesn't say what they create.
var overrides = map[string]Type{
	// Documented with the storage account's ID; the provider PUTs
	// <account>/inventoryPolicies/default.
	"azurerm_storage_blob_inventory_policy": {ARM: "Microsoft.Storage/storageAccounts/inventoryPolicies", ID: "{storage_account_id}/inventoryPolicies/default"},
}

func derive(name string, b block, doc, file string, ops map[string]string) Type {
	if accessNames.MatchString(name) {
		return Type{No: "changes access control, keys, secrets, policy or subscription settings: not supported until asplanned can check them after the apply"}
	}
	var ty Type
	if o, ok := overrides[name]; ok {
		ty = o
	} else {
		id := importID(doc, name)
		if id == "" {
			return Type{No: "the provider documents no import ID, so asplanned can't tell its Azure resource type"}
		}
		var err error
		if ty, err = template(id, b, file); err != nil {
			return Type{No: err.Error()}
		}
	}
	if ty.Writes && !writesAllowed[name] {
		return Type{ARM: ty.ARM, No: "its ID is another resource's (" + ty.ARM + "), and asplanned only supports associations checked by hand"}
	}
	if err := consistent(ty); err != nil {
		return Type{ARM: ty.ARM, No: err.Error()}
	}
	ty.Code = codeAttrs(b)
	if ty.ARM == "Microsoft.Resources/subscriptions/resourceGroups" && name != "azurerm_resource_group" {
		return Type{No: "its documented ID is a resource group's, so asplanned can't tell what it changes"}
	}
	canon, ok := ops[strings.ToLower(ty.ARM+"/write")]
	if !ok {
		return Type{No: "Azure defines no " + ty.ARM + "/write action, so asplanned can't grant it"}
	}
	ty.ARM = canon[:len(canon)-len("/write")]
	_, ty.Delete = ops[strings.ToLower(ty.ARM+"/delete")]
	if accessControl.MatchString(ty.ARM) {
		return Type{ARM: ty.ARM, No: "changes access control, keys, secrets or security settings (" + ty.ARM + "): not supported until asplanned can check them after the apply"}
	}
	if s := sensitiveComputed(b, ""); s != "" {
		return Type{ARM: ty.ARM, No: "reads back a secret (" + s + "), which needs a list-keys style action: not supported yet"}
	}
	if file == "" {
		return Type{ARM: ty.ARM, No: "asplanned couldn't find the provider code for this type to check which actions it calls"}
	}
	src, err := os.ReadFile(file)
	if err != nil {
		log.Fatal(err)
	}
	if m := secretCalls.FindString(string(src)); m != "" {
		return Type{ARM: ty.ARM, No: "calls " + strings.Trim(m, ".(") + ", an action that returns keys or secrets: not supported yet"}
	}
	if m := dataPlane.FindStringSubmatch(string(src)); m != nil {
		return Type{ARM: ty.ARM, No: "uses a data-plane API (Azure DataActions): not supported yet"}
	}
	return ty
}

// sensitiveComputed names an attribute the provider reads back from Azure
// and marks as secret (computed, not set in the configuration).
func sensitiveComputed(b block, prefix string) string {
	var keys []string
	for k := range b.Attributes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a := b.Attributes[k]
		if a.Sensitive && a.Computed && !a.Optional && !a.Required {
			return prefix + k
		}
	}
	var bks []string
	for k := range b.BlockTypes {
		bks = append(bks, k)
	}
	sort.Strings(bks)
	for _, k := range bks {
		if s := sensitiveComputed(b.BlockTypes[k].Block, prefix+k+"."); s != "" {
			return s
		}
	}
	return ""
}

// template works out the ARM type and an ID template from an example ID.
func template(id string, b block, file string) (Type, error) {
	if strings.Contains(id, "|") || strings.Contains(id, ";") {
		return Type{}, fmt.Errorf("its Terraform ID joins several Azure IDs, so asplanned can't tell which resources it changes")
	}
	if !strings.HasPrefix(id, "/subscriptions/") {
		return Type{}, fmt.Errorf("its ID is not an Azure Resource Manager ID (a data-plane resource)")
	}
	parts := strings.Split(strings.TrimPrefix(id, "/"), "/")
	if len(parts)%2 != 0 {
		return Type{}, fmt.Errorf("its documented ID %q has an odd number of parts", id)
	}
	var pairs []pair
	for i := 0; i < len(parts); i += 2 {
		pairs = append(pairs, pair{parts[i], parts[i+1]})
	}
	// Find the last providers segment: everything before it is the scope.
	last := -1
	nProviders := 0
	for i, p := range pairs {
		if strings.EqualFold(p.k, "providers") {
			last = i
			nProviders++
		}
	}
	if last < 0 {
		if len(pairs) == 2 && strings.EqualFold(pairs[1].k, "resourceGroups") {
			return Type{ARM: "Microsoft.Resources/subscriptions/resourceGroups", ID: "/subscriptions/{subscription}/resourceGroups/{name}"}, nil
		}
		return Type{}, fmt.Errorf("it is a subscription-level resource: not supported yet")
	}
	if nProviders > 1 {
		return Type{}, fmt.Errorf("it is an extension resource on another resource: not supported yet")
	}
	if last != 2 || !strings.EqualFold(pairs[1].k, "resourceGroups") || !strings.EqualFold(pairs[0].k, "subscriptions") {
		return Type{}, fmt.Errorf("it is not inside a resource group: not supported yet")
	}
	ns := pairs[last].v
	res := pairs[last+1:]
	if len(res) == 0 {
		return Type{}, fmt.Errorf("its documented ID %q names no resource", id)
	}
	arm := ns
	for _, p := range res {
		arm += "/" + p.k
	}
	isStr := func(a string) bool {
		at, ok := b.Attributes[a]
		return ok && at.Type == "string" && (at.Required || at.Optional)
	}

	leaf := res[len(res)-1]
	src := ""
	if file != "" {
		b, _ := os.ReadFile(file)
		src = string(b)
	}

	// First choice: the provider's own Create function.
	if out, ok := fromSource(src, 2+len(res)); ok {
		if t, err := fromArgs(out, res, ns, arm, isStr); err == nil {
			return t, nil
		}
	}

	// Associations: the ID is another resource's ID, held in one attribute
	// that the provider parses as an ID.
	if !isStr("name") {
		// Only the full name (subnets -> subnet_id): a shorter one could be a
		// different resource with the same name.
		c := candidates(leaf.k, "_id")[0]
		if isStr(c) && regexp.MustCompile(`\w+, err :=\s*[\w.]+\(d\.Get\("`+c+`"\)`).MatchString(src) {
			return Type{ARM: arm, ID: "{" + c + "}", Writes: true}, nil
		}
	}

	// Otherwise guess from the type names: virtualNetworks is held in
	// virtual_network_name or virtual_network_id.
	segs := make([]string, len(res))
	switch {
	case isStr("name"):
		segs[len(res)-1] = leaf.k + "/{name}"
	case literal(leaf.v, src):
		segs[len(res)-1] = leaf.k + "/" + leaf.v
	default:
		return Type{}, fmt.Errorf("asplanned can't tell which attribute holds its name")
	}
	prefix := ""
	covered := false
	for i := len(res) - 2; i >= 0 && !covered; i-- {
		p := res[i]
		found := false
		for _, c := range candidates(p.k, "_id") {
			if isStr(c) {
				prefix = "{" + c + "}"
				covered = true
				found = true
				break
			}
		}
		if found {
			// Drop the segments above i; the parent ID holds them.
			segs = segs[i+1:]
			break
		}
		for _, c := range candidates(p.k, "_name") {
			if isStr(c) {
				segs[i] = p.k + "/{" + c + "}"
				found = true
				break
			}
		}
		if !found {
			return Type{}, fmt.Errorf("asplanned can't tell which attribute holds its parent %s", p.k)
		}
	}
	if !covered {
		if !isStr("resource_group_name") {
			return Type{}, fmt.Errorf("asplanned can't tell which attribute holds its resource group")
		}
		prefix = "/subscriptions/{subscription}/resourceGroups/{resource_group_name}/providers/" + ns
	}
	return Type{ARM: arm, ID: prefix + "/" + strings.Join(segs, "/")}, nil
}

type pair struct{ k, v string }

// fromArgs turns the segments fromSource found into a template.
func fromArgs(out []string, res []pair, ns, arm string, isStr func(string) bool) (Type, error) {
	key := func(i int) string { return res[i-2].k }
	check := func(seg string) error {
		if a, ok := strings.CutPrefix(seg, "{"); ok {
			if a = strings.TrimSuffix(a, "}"); !isStr(a) {
				return fmt.Errorf("attribute %s is not a string the configuration sets", a)
			}
		}
		return nil
	}
	k := -1
	for i, o := range out {
		if strings.HasPrefix(o, "^") {
			k = i
		}
	}
	var b strings.Builder
	start := 2
	switch {
	case k >= 2:
		a := out[k][1:]
		if !isStr(a) {
			return Type{}, fmt.Errorf("attribute %s is not a string the configuration sets", a)
		}
		b.WriteString("{" + a + "}")
		start = k + 1
	case k == 1:
		a := out[k][1:]
		if !isStr(a) {
			return Type{}, fmt.Errorf("attribute %s is not a string the configuration sets", a)
		}
		b.WriteString("{" + a + "}/providers/" + ns)
	case k < 0:
		if out[1] == "" || !strings.HasPrefix(out[1], "{") {
			return Type{}, fmt.Errorf("no resource group attribute")
		}
		if err := check(out[1]); err != nil {
			return Type{}, err
		}
		b.WriteString("/subscriptions/{subscription}/resourceGroups/" + out[1] + "/providers/" + ns)
	default:
		return Type{}, fmt.Errorf("parent ID holds only the subscription")
	}
	if start >= len(out) {
		return Type{}, fmt.Errorf("the ID is all parent")
	}
	for i := start; i < len(out); i++ {
		if out[i] == "" {
			return Type{}, fmt.Errorf("segment %d has no source", i)
		}
		if err := check(out[i]); err != nil {
			return Type{}, err
		}
		b.WriteString("/" + key(i) + "/" + out[i])
	}
	return Type{ARM: arm, ID: b.String()}, nil
}

// literal reports whether a documented name is a fixed name the provider
// always uses (the source code spells it as a string).
func literal(v, src string) bool {
	if v == "" || strings.ContainsAny(v, "{}") {
		return false
	}
	for _, r := range v {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_' {
			return false
		}
	}
	return strings.Contains(src, `"`+v+`"`)
}

// candidates lists attribute names that could hold a segment of type key k:
// virtualNetworks -> virtual_network_name, network_name; flexibleServers ->
// flexible_server_id, server_id.
func candidates(k, suffix string) []string {
	words := splitWords(singular(k))
	var out []string
	for i := 0; i < len(words); i++ {
		out = append(out, strings.Join(words[i:], "_")+suffix)
	}
	return out
}

func singular(k string) string {
	switch {
	case strings.HasSuffix(k, "ies"):
		return k[:len(k)-3] + "y"
	case strings.HasSuffix(k, "sses"), strings.HasSuffix(k, "xes"), strings.HasSuffix(k, "ches"), strings.HasSuffix(k, "shes"):
		return k[:len(k)-2]
	case strings.HasSuffix(k, "ss"):
		return k
	case strings.HasSuffix(k, "s"):
		return k[:len(k)-1]
	}
	return k
}

func splitWords(s string) []string {
	var words []string
	cur := []rune{}
	rs := []rune(s)
	for i, r := range rs {
		if i > 0 && unicode.IsUpper(r) && (unicode.IsLower(rs[i-1]) || (i+1 < len(rs) && unicode.IsLower(rs[i+1]))) {
			words = append(words, string(cur))
			cur = nil
		}
		cur = append(cur, unicode.ToLower(r))
	}
	if len(cur) > 0 {
		words = append(words, string(cur))
	}
	return words
}

// fromSource reads how the provider builds the resource's ID in its Create
// function: the arguments of the New...ID call give, for each segment of
// the ID, the attribute (or parent ID attribute) it comes from. nSegs is
// the number of named segments in the ID, subscription and resource group
// included. It returns, per segment, "{attr}", a literal, "^attr" for a
// segment taken from the parent ID in attr, or "" for the subscription.
func fromSource(src string, nSegs int) ([]string, bool) {
	body := createBody(src)
	if body == "" {
		return nil, false
	}
	fields := map[string]string{} // model field -> attribute
	for _, m := range tagRe.FindAllStringSubmatch(src, -1) {
		fields[m[1]] = m[2]
	}
	locals := map[string]string{} // local variable -> resolved arg
	parents := map[string]string{}
	for _, m := range parseRe.FindAllStringSubmatch(body, -1) {
		if a := attrOf(m[2], fields, nil); strings.HasPrefix(a, "{") {
			parents[m[1]] = strings.Trim(a, "{}")
		}
	}
	for _, m := range localRe.FindAllStringSubmatch(body, -1) {
		if a := attrOf(m[2], fields, nil); a != "" {
			locals[m[1]] = a
		}
	}
	// Calls that build "id" first: other New...ID calls may build a related
	// resource's ID with as many segments.
	ms := newIDRe.FindAllStringSubmatchIndex(body, -1)
	sort.SliceStable(ms, func(i, j int) bool { return isIDLine(body, ms[i][0]) && !isIDLine(body, ms[j][0]) })
	for _, m := range ms {
		args, ok := callArgs(body[m[1]:])
		if !ok || len(args) != nSegs {
			continue
		}
		out := make([]string, nSegs)
		good := true
		for i, a := range args {
			a = strings.TrimSpace(a)
			v, p, _ := strings.Cut(a, ".")
			switch {
			case i == 0 && (a == "subscriptionId" || strings.HasSuffix(a, ".SubscriptionId") || strings.HasSuffix(a, ".SubscriptionID")):
				out[i] = ""
			case p != "" && parents[v] != "":
				out[i] = "^" + parents[v]
			default:
				r := attrOf(a, fields, locals)
				if r == "" {
					good = false
				}
				out[i] = r
			}
			if !good {
				break
			}
		}
		// Parent-ID segments must be a prefix taken from one attribute.
		parent := ""
		for i, o := range out {
			if strings.HasPrefix(o, "^") {
				if parent != "" && parent != o || i > 0 && out[i-1] != "" && !strings.HasPrefix(out[i-1], "^") {
					good = false
				}
				parent = o
			}
		}
		if good {
			return out, true
		}
	}
	return nil, false
}

func isIDLine(body string, at int) bool {
	l := body[strings.LastIndexByte(body[:at], '\n')+1 : at]
	return strings.Contains(l, "id := ") || strings.Contains(l, "id = ")
}

var (
	tagRe   = regexp.MustCompile("(?m)^\\s*(\\w+)\\s+[^\\n`]*`tfschema:\"(\\w+)\"")
	parseRe = regexp.MustCompile(`(?m)(\w+), err :=\s*[\w.]+\((.*)\)\s*$`)
	localRe = regexp.MustCompile(`(?m)(\w+) :=\s*(d\.Get\("\w+"\)\.\(string\)|\w+\.\w+)\s*$`)
	newIDRe = regexp.MustCompile(`\bNew\w*ID\(`)
	createF = regexp.MustCompile(`Create:\s*(\w+),`)
)

// attrOf resolves one argument expression to "{attr}" or a quoted literal.
func attrOf(e string, fields, locals map[string]string) string {
	e = strings.TrimSpace(e)
	if m := regexp.MustCompile(`^d\.Get\("(\w+)"\)\.\(string\)$`).FindStringSubmatch(e); m != nil {
		return "{" + m[1] + "}"
	}
	if m := regexp.MustCompile(`^"([A-Za-z0-9_-]+)"$`).FindStringSubmatch(e); m != nil {
		return m[1]
	}
	if m := regexp.MustCompile(`^(?:model|config|plan|state|data)\.(\w+)$`).FindStringSubmatch(e); m != nil {
		if a, ok := fields[m[1]]; ok {
			return "{" + a + "}"
		}
	}
	if a, ok := locals[e]; ok {
		return a
	}
	return ""
}

func createBody(src string) string {
	start := strings.Index(src, ") Create() sdk.ResourceFunc {")
	if start < 0 {
		if m := createF.FindStringSubmatch(src); m != nil {
			start = strings.Index(src, "func "+m[1]+"(")
		}
	}
	if start < 0 {
		return ""
	}
	i := strings.Index(src[start:], "{\n")
	if i < 0 {
		return ""
	}
	depth := 0
	for j := start + i; j < len(src); j++ {
		switch src[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return src[start : j+1]
			}
		}
	}
	return ""
}

// callArgs splits the arguments of a call whose opening parenthesis has
// just been read.
func callArgs(s string) ([]string, bool) {
	depth := 1
	var args []string
	cur := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
			if depth == 0 {
				args = append(args, s[cur:i])
				return args, true
			}
		case ',':
			if depth == 1 {
				args = append(args, s[cur:i])
				cur = i + 1
			}
		}
	}
	return nil, false
}

// refuseShared refuses types whose ID ends in an attribute other than name
// when another type has the same ARM type: such a type is usually a setting
// stored on another type's resource (an API's policy, a product's policy),
// and granting write or delete for the ARM type would cover the whole
// resource.
func refuseShared(types map[string]Type) {
	by := map[string][]string{}
	for n, t := range types {
		if t.No == "" && !t.Writes {
			by[strings.ToLower(t.ARM)] = append(by[strings.ToLower(t.ARM)], n)
		}
	}
	// A leaf held in an attribute named for the leaf's own type
	// (apis/{api_name}) is the parent's reference to an existing resource:
	// the type configures that resource rather than creating its own.
	for n, t := range types {
		if t.No != "" || t.Writes {
			continue
		}
		i := strings.LastIndex(t.ID, "/{")
		j := strings.LastIndex(t.ID[:max(i, 0)], "/")
		if i < 0 || j < 0 || !strings.HasSuffix(t.ID, "}") {
			continue
		}
		leafAttr, leafKey := t.ID[i+2:len(t.ID)-1], t.ID[j+1:i]
		for _, c := range append(candidates(leafKey, "_name"), candidates(leafKey, "_id")...) {
			if c == leafAttr {
				types[n] = Type{ARM: t.ARM, No: "its ID is the " + leafKey + " it belongs to, so asplanned can't tell which resource it changes"}
			}
		}
	}
	for _, ns := range by {
		if len(ns) < 2 {
			continue
		}
		for _, n := range ns {
			t := types[n]
			if !strings.HasSuffix(t.ID, "/{name}") && strings.HasSuffix(t.ID, "}") {
				types[n] = Type{ARM: t.ARM, No: "its ID is also another type's (" + t.ARM + "), so asplanned can't tell which resource it changes"}
			}
		}
	}
}

// consistent checks that an ID template names a resource of its ARM type:
// the type segments it spells out are the ARM type's last ones, a parent
// ID attribute isn't followed by another providers segment, and a fixed
// name isn't just the type's name again.
func consistent(ty Type) error {
	if ty.Writes || ty.ARM == "Microsoft.Resources/subscriptions/resourceGroups" {
		return nil
	}
	bad := fmt.Errorf("its ID template %s doesn't fit its Azure type %s", ty.ID, ty.ARM)
	rest := ty.ID
	if strings.HasPrefix(rest, "{") {
		rest = rest[strings.IndexByte(rest, '}')+1:]
		if strings.Contains(strings.ToLower(rest), "/providers/") {
			return bad
		}
	} else {
		i := strings.Index(rest, "/providers/")
		if i < 0 {
			return bad
		}
		rest = rest[i+len("/providers/"):]
		rest = rest[strings.IndexByte(rest, '/'):] // drop the namespace
	}
	parts := strings.Split(strings.TrimPrefix(rest, "/"), "/")
	if len(parts)%2 != 0 || len(parts) == 0 {
		return bad
	}
	armKeys := strings.Split(ty.ARM, "/")[1:]
	if len(parts)/2 > len(armKeys) {
		return bad
	}
	armKeys = armKeys[len(armKeys)-len(parts)/2:]
	for i := 0; i < len(parts); i += 2 {
		if !strings.EqualFold(parts[i], armKeys[i/2]) {
			return bad
		}
		if v := parts[i+1]; !strings.HasPrefix(v, "{") && strings.EqualFold(v, parts[i]) {
			return bad
		}
	}
	return nil
}

// codeAttrs lists attributes that carry code run on a machine, which the
// plan hides as sensitive.
func codeAttrs(b block) []string {
	var out []string
	for _, a := range []string{"custom_data", "user_data"} {
		if _, ok := b.Attributes[a]; ok {
			out = append(out, a)
		}
	}
	for _, k := range []string{"extension", "extensions"} {
		if _, ok := b.BlockTypes[k]; ok {
			out = append(out, k)
		}
	}
	return out
}

// codeChild matches child types that hold code their parent runs with its
// identity: runbooks, pipelines, deployments, pools and so on.
var codeChild = regexp.MustCompile(`(?i)/(runbooks|schedules|jobschedules|webhooks|sourcecontrols|hybridrunbookworkergroups|pipelines|triggers|dataflows|linkedservices|deployments|apps|pools|bigdatapools|sparkpools|computes|notebooks|functions|slots|config|jobs|workflows|tasks|taskruns|scripts|extensions|runcommands|containerapps|jobagents)$`)

// codeTypes run code without an identity block in their schema.
var codeTypes = regexp.MustCompile(`(?i)^(microsoft\.databricks/workspaces|microsoft\.hdinsight/clusters|microsoft\.web/sites|microsoft\.containerservice/managedclusters|microsoft\.containerinstance/containergroups|microsoft\.app/(containerapps|jobs)|microsoft\.batch/batchaccounts|microsoft\.compute/(virtualmachines|virtualmachinescalesets))$`)

// netSecurity matches types that decide what network traffic is allowed or
// where it goes.
var netSecurity = regexp.MustCompile(`(?i)^microsoft\.(network|sql|dbforpostgresql|dbformysql|dbformariadb|cache|synapse|documentdb|servicebus|eventhub|cognitiveservices|search|web)/.*(networksecuritygroups|securityrules|firewallrules|firewallpolicies|rulecollectiongroups|rulecollections|azurefirewalls|virtualnetworks|subnets|routetables|routes|ipgroups|webapplicationfirewallpolicies|outboundfirewallrules|virtualnetworkrules|networkinterfaces|loadbalancers|inboundnatrules|applicationgateways|ipfirewallrules|networkrulesets|privateendpoints|privateendpointconnections|applicationgatewaywebapplicationfirewallpolicies|frontdoorwebapplicationfirewallpolicies)$`)

// markSensitive sets Sens: types that run code or carry a managed identity
// (or are code their parent runs with its identity), and types that are
// network security settings.
func markSensitive(types map[string]Type, schemas map[string]struct {
	Block block `json:"block"`
}) {
	identity := map[string]bool{} // lower ARM type -> carries an identity
	for n, t := range types {
		if t.ARM == "" {
			continue
		}
		if _, ok := schemas[n].Block.BlockTypes["identity"]; ok {
			identity[strings.ToLower(t.ARM)] = true
		}
	}
	for n, t := range types {
		if t.No != "" || t.Writes {
			continue
		}
		l := strings.ToLower(t.ARM)
		switch {
		case identity[l] || len(t.Code) > 0 || codeTypes.MatchString(l):
			t.Sens = "it runs code or carries a managed identity"
		case codeChild.MatchString(l) && ancestorIn(l, identity):
			t.Sens = "it is code that its parent runs with the parent's managed identity"
		case netSecurity.MatchString(l):
			t.Sens = "it decides what network traffic is allowed or where it goes"
		}
		types[n] = t
	}
}

func ancestorIn(t string, set map[string]bool) bool {
	for {
		i := strings.LastIndexByte(t, '/')
		if i < 0 || strings.Count(t[:i], "/") < 1 {
			return false
		}
		t = t[:i]
		if set[t] {
			return true
		}
	}
}

// versions picks an API version for each type a check lists (sensitive
// types and link targets), and for each type above it: the newest stable one Azure offers (the newest preview if
// none is stable), or the nearest parent type's.
func versions(file string, types map[string]Type, joins map[string][]string) map[string]string {
	var provs []struct {
		NS    string `json:"ns"`
		Types []struct {
			T string   `json:"t"`
			V []string `json:"v"`
		} `json:"types"`
	}
	readGz(file, &provs)
	avail := map[string]string{}
	for _, p := range provs {
		for _, t := range p.Types {
			var best string
			for _, v := range t.V {
				if !strings.Contains(v, "preview") && v > best {
					best = v
				}
			}
			if best == "" {
				for _, v := range t.V {
					if v > best {
						best = v
					}
				}
			}
			if best != "" {
				avail[strings.ToLower(p.NS+"/"+t.T)] = best
			}
		}
	}
	if len(avail) < 1000 {
		log.Fatalf("only %d resource types in %s", len(avail), file)
	}
	out := map[string]string{}
	want := []string{}
	for _, t := range types {
		if t.Sens != "" {
			want = append(want, strings.ToLower(t.ARM))
		}
	}
	for j := range joins {
		want = append(want, j)
	}
	for _, l := range want {
		for k := l; strings.Count(k, "/") >= 1; k = k[:strings.LastIndexByte(k, '/')] {
			v := ""
			for p := k; strings.Count(p, "/") >= 1; p = p[:strings.LastIndexByte(p, '/')] {
				if v = avail[p]; v != "" {
					break
				}
			}
			if v != "" {
				out[k] = v
			}
		}
	}
	return out
}
