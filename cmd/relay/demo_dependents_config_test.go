package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The dependents reads of the demonstration's deletes (F-04). Each kind has its own read, named in the Oracle module's profile, and every
// delete target of the exported configuration pins it: a delete of the demonstration cannot proceed on a caller's statement about what
// depends on the object, and the package policies pin the same read so the offline verifier holds the same condition.

// demoDependentsRead is one kind's pinned read: the send-policy operation, the path and query keys, and the element members that carry
// the identifier and the parent.
type demoDependentsRead struct {
	operation, path, scopeKey, parentKey, parentField string
}

// demoDependentsReads are the reads by the name of the delete target document of each kind. A provider that filters private IPs by the
// subnet alone has no compartment in the query (scopeKey ""): the evidence document still names the scope.
var demoDependentsReads = map[string]demoDependentsRead{
	"delete-target.json":          {"list_vcn_subnets", "/20160918/subnets", "compartmentId", "vcnId", "vcnId"},
	"subnet-delete-target.json":   {"list_subnet_private_ips", "/20160918/privateIps", "", "subnetId", "subnetId"},
	"instance-delete-target.json": {"list_instance_volume_attachments", "/20160918/volumeAttachments", "compartmentId", "instanceId", "instanceId"},
}

// demoDependentsPolicyOf maps the package policy file to the delete target document of the same kind.
var demoDependentsPolicyOf = map[string]string{
	"package-policy.json": "delete-target.json", "subnet-package-policy.json": "subnet-delete-target.json", "instance-package-policy.json": "instance-delete-target.json",
}

// demoDependentsDigestPath is the logical path of the observed state that carries the digest of the dependents evidence. It is not the
// path of the legacy caller-supplied observation ("dependents").
const demoDependentsDigestPath = "dependents_evidence"

func (r demoDependentsRead) pins(binding string) map[string]any {
	m := map[string]any{"operation": r.operation, "path": r.path, "scope_query_key": r.scopeKey, "parent_query_key": r.parentKey, "paging_header": "opc-next-page",
		"id_field": "id", "parent_field": r.parentField, "digest_path": demoDependentsDigestPath}
	if binding != "" {
		m["binding_digest"] = binding
	}
	return m
}

func (r demoDependentsRead) sendPolicy() map[string]any {
	keys, bind := []string{r.parentKey}, map[string]any{r.parentKey: "resource_id"}
	if r.scopeKey != "" {
		keys, bind[r.scopeKey] = []string{r.scopeKey, r.parentKey}, "scope"
	}
	return map[string]any{"methods": []string{"GET"}, "path_template": r.path, "query_keys": keys, "retain_response": true, "collection": true, "query_bind": bind}
}

// withDemoDependents returns the exported file with the dependents of the kinds pinned, or the file itself when it is none of the files
// that carry them.
func withDemoDependents(t *testing.T, name string, raw []byte) []byte {
	t.Helper()
	var doc map[string]any
	switch {
	case name == "hostsign.json":
		require.NoError(t, json.Unmarshal(raw, &doc))
		ops := doc["operations"].(map[string]any)
		for _, r := range demoDependentsReads {
			ops[r.operation] = r.sendPolicy()
		}
	case demoDependentsReads[name].operation != "":
		require.NoError(t, json.Unmarshal(raw, &doc))
		doc["dependents"] = demoDependentsReads[name].pins(doc["binding_digest"].(string))
	case demoDependentsPolicyOf[name] != "":
		require.NoError(t, json.Unmarshal(raw, &doc))
		dt := doc["delete_target"].(map[string]any)
		dt["dependents"] = demoDependentsReads[demoDependentsPolicyOf[name]].pins("")
	default:
		return raw
	}
	out, err := json.Marshal(doc)
	require.NoError(t, err)
	return out
}

func TestEveryDemoDeleteTargetPinsItsKindsDependentsRead(t *testing.T) {
	for name, r := range demoDependentsReads {
		doc := string(withDemoDependents(t, name, []byte(`{"binding_digest":"sha256:b","operation":"x"}`)))
		assert.Contains(t, doc, `"digest_path":"`+demoDependentsDigestPath+`"`, name)
		assert.Contains(t, doc, `"operation":"`+r.operation+`"`, name)
		assert.Contains(t, doc, `"binding_digest":"sha256:b"`, name)
	}
	for policy, target := range demoDependentsPolicyOf {
		doc := string(withDemoDependents(t, policy, []byte(`{"delete_target":{"operation":"x"}}`)))
		assert.Contains(t, doc, `"parent_query_key":"`+demoDependentsReads[target].parentKey+`"`, policy)
		assert.False(t, strings.Contains(doc, "binding_digest"), "the policy pins the read, not the host's binding: %s", policy)
	}
	hs := string(withDemoDependents(t, "hostsign.json", []byte(`{"operations":{"list_vcns":{}}}`)))
	for _, r := range demoDependentsReads {
		assert.Contains(t, hs, `"`+r.operation+`"`)
	}
	assert.Contains(t, hs, `"query_keys":["subnetId"]`, "the private IPs are listed by the subnet alone")
	assert.Equal(t, []byte("{}"), withDemoDependents(t, "kinds.json", []byte("{}")))
}
