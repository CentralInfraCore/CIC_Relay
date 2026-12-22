package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostsign"
)

// The dependents read of the delete, end to end over the engine and the substituted transport: the host reads the subnets of the VCN
// itself, keeps the record, and the delete gate judges the evidence again and counts the provider writes.

const depsDigestPath = "dependents_evidence"

// dependentsDoc of the VCN: the subnets listed under the VCN, by compartment and VCN.
func vcnDependentsDoc() map[string]any {
	return map[string]any{"operation": "list_subnets_of_vcn", "path": "/20160918/subnets", "binding_digest": cwBind, "scope_query_key": "compartmentId",
		"parent_query_key": "vcnId", "paging_header": "opc-next-page", "id_field": "id", "parent_field": "vcnId", "digest_path": depsDigestPath}
}

// vcnDependentsPolicy is the delete policy with the read of the subnets of a VCN.
func vcnDependentsPolicy() hostsign.Policy {
	p := vcnDeletePolicy()
	p.Operations["list_subnets_of_vcn"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/subnets", Collection: true,
		QueryKeys: []string{"compartmentId", "vcnId"}, QueryBind: map[string]string{"compartmentId": "scope", "vcnId": "resource_id"}, RetainResponse: true}
	return p
}

// newHermeticDependentsFlow is the hermetic delete flow whose delete target pins the dependents read.
func newHermeticDependentsFlow(t *testing.T) *engineFlow {
	t.Helper()
	d := deleteTargetDocument()
	v := vcnVariant().withUpdate()
	v.policyExtra = map[string]any{
		"delete_target": map[string]any{"operation": d["operation"], "path_template": d["path_template"], "binding_digest": d["binding_digest"], "effects": d["effects"],
			"absence_operation": d["absence_operation"], "min_observations": d["min_observations"], "dependents_path": d["dependents_path"], "adopted": d["adopted"],
			"accepted_statuses": d["accepted_statuses"], "refused_statuses": d["refused_statuses"]},
		"absence_judge": map[string]any{"id_field": d["id_field"], "state_field": d["state_field"], "terminal_states": d["terminal_states"], "progress_states": d["progress_states"]},
		"write_request": map[string]any{"create": map[string]any{"accepted_statuses": []int{200, 201}, "refused_statuses": []int{400, 409}},
			"update": map[string]any{"operation": "update_vcn", "method": "PUT", "path_template": "/20160918/vcns/{resource_id}", "binding_digest": cwBind,
				"accepted_statuses": []int{200}, "refused_statuses": []int{412}}},
		"update_state": map[string]any{"id_field": "id", "projection": map[string]any{"name": "displayName"}}}
	f := newHermeticFlowOf(t, v)
	doc := deleteTargetDocument()
	doc["dependents"] = vcnDependentsDoc()
	f.write("delete-target.json", synthetic.Bytes(t, doc))
	t.Setenv(controlledWriteDeleteTargetEnv, f.dir+"/delete-target.json")
	f.write("request-pins.json", synthetic.Bytes(t, map[string]any{
		"create":       map[string]any{"accepted_statuses": []int{200, 201}, "refused_statuses": []int{400, 409}},
		"update":       map[string]any{"accepted_statuses": []int{200}, "refused_statuses": []int{412}},
		"update_state": map[string]any{"id_field": "id", "projection": map[string]any{"name": "displayName"}}}))
	t.Setenv(controlledWriteRequestPinsEnv, f.dir+"/request-pins.json")
	e := &engineFlow{vcnFlow: f, d: &cwDoer{writeStatus: 0}, sg: &cwSigner{}}
	require.NoError(t, f.useTheEnginePolicy(e.d, e.sg, "oci/controlled-write", true, vcnDependentsPolicy(), "/20160918", vcnCompartment))
	return e
}

// readDependents makes the host's dependents read of the VCN and returns the answer.
func (e *engineFlow) readDependents() (int, map[string]any) {
	return e.post("/v1/controlled-write/dependents", map[string]any{"module_id": e.o.mod.ID(), "scope_id": vcnCompartment, "resource_id": vcnID})
}

// deleteWith is the delete of the bound VCN with the dependents evidence presented (base64; "" presents none).
func (e *engineFlow) deleteWith(t *testing.T, d deleteDocs, evidenceB64 string) (int, map[string]any) {
	t.Helper()
	req := map[string]any{"module_id": e.o.mod.ID(), "decision": json.RawMessage(d.decision), "approval": json.RawMessage(d.approval),
		"observed": json.RawMessage(d.observed), "module_input": hermeticDeleteInput(t, vcnEtagBefore)}
	if evidenceB64 != "" {
		req["dependents_evidence_base64"] = evidenceB64
	}
	return e.post("/v1/controlled-write/delete", req)
}

// boundDocs builds the delete whose observed state binds the evidence digest and carries no list of the caller's.
func (e *engineFlow) boundDocs(t *testing.T, marker, evidenceDigest string, obsMut func(map[string]any)) deleteDocs {
	t.Helper()
	return e.deleteDocumentsWith(t, marker, func(o map[string]any) {
		o[depsDigestPath] = evidenceDigest
		if obsMut != nil {
			obsMut(o)
		}
	}, nil)
}

func deletesSeen(e *engineFlow) int {
	n := 0
	for _, r := range e.d.seen {
		if r.Method == http.MethodDelete {
			n++
		}
	}
	return n
}

func depSubnet(id, vcn string) string { return `{"id":"` + id + `","vcnId":"` + vcn + `"}` }

func TestTheHostReadsTheDependentsAndAProvenEmptyReadAllowsTheDelete(t *testing.T) {
	e := newHermeticDependentsFlow(t)
	marker := e.hermeticCreated(t)
	e.d.writeStatus = 202
	e.d.dependents = `[]`
	code, read := e.readDependents()
	require.Equal(t, http.StatusOK, code, "%v", read)
	assert.Equal(t, []any{}, read["dependents"])
	assert.Equal(t, depsDigestPath, read["digest_path"])
	ev := read["evidence_base64"].(string)
	d := e.boundDocs(t, marker, read["evidence_digest"].(string), nil)
	code, body := e.deleteWith(t, d, ev)
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "REQUESTED", body["state"])
	assert.Equal(t, 1, deletesSeen(e), "one provider write")
	info := body["delete"].(map[string]any)["dependents"].(map[string]any)
	assert.Equal(t, read["evidence_digest"], info["evidence_digest"])
	assert.Empty(t, info["provider_dependents"])
}

func TestASubnetUnderTheVCNOutsideTheLedgerRefusesTheDeleteBeforeAnyWrite(t *testing.T) {
	e := newHermeticDependentsFlow(t)
	marker := e.hermeticCreated(t)
	e.d.writeStatus = 202
	e.d.dependents = `[` + depSubnet("ocid1.subnet.x", vcnID) + `]`
	code, read := e.readDependents()
	require.Equal(t, http.StatusOK, code, "%v", read)
	assert.Equal(t, []any{"ocid1.subnet.x"}, read["dependents"])
	d := e.boundDocs(t, marker, read["evidence_digest"].(string), nil)
	code, body := e.deleteWith(t, d, read["evidence_base64"].(string))
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "DEPENDENTS_PRESENT", errCode(body))
	assert.Equal(t, 0, deletesSeen(e), "no provider write")
	dep := body["dependents"].(map[string]any)
	assert.Equal(t, []any{"ocid1.subnet.x"}, dep["provider_only"], "the refusal carries what the provider showed and the ledger does not know")
	// the same object with the read that shows none is deleted
	e.d.dependents = `[]`
	code, read = e.readDependents()
	require.Equal(t, http.StatusOK, code, "%v", read)
	d = e.boundDocs(t, marker, read["evidence_digest"].(string), nil)
	code, body = e.deleteWith(t, d, read["evidence_base64"].(string))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, 1, deletesSeen(e))
}

func TestAReadThatIsNotWholeOrNotTheHostsOwnNeverAllowsTheDelete(t *testing.T) {
	e := newHermeticDependentsFlow(t)
	marker := e.hermeticCreated(t)
	e.d.writeStatus = 202
	refuse := func(name string, d deleteDocs, ev string, want string) {
		code, body := e.deleteWith(t, d, ev)
		assert.NotEqual(t, http.StatusOK, code, "%s: %v", name, body)
		assert.Equal(t, want, errCode(body), name)
		assert.Equal(t, 0, deletesSeen(e), "%s: no provider write", name)
	}
	// paged: the provider says another page exists
	e.d.dependents, e.d.dependentsNext = `[]`, "page-2"
	code, read := e.readDependents()
	require.Equal(t, http.StatusOK, code, "%v", read)
	assert.Contains(t, read["judge_error"], "not verifiably absent")
	refuse("paged", e.boundDocs(t, marker, read["evidence_digest"].(string), nil), read["evidence_base64"].(string), "DEPENDENTS_NOT_PROVEN")
	// the provider failed the read
	e.d.dependentsNext, e.d.dependentsStatus = "", 500
	code, read = e.readDependents()
	if code == http.StatusOK {
		assert.NotEmpty(t, read["judge_error"])
		refuse("failed read", e.boundDocs(t, marker, read["evidence_digest"].(string), nil), read["evidence_base64"].(string), "DEPENDENTS_NOT_PROVEN")
	}
	// an element that names another parent: the listing is not the parent's
	e.d.dependentsStatus = 0
	e.d.dependents = `[` + depSubnet("ocid1.subnet.y", "ocid1.vcn.other") + `]`
	code, read = e.readDependents()
	require.Equal(t, http.StatusOK, code, "%v", read)
	assert.NotEmpty(t, read["judge_error"])
	refuse("foreign element", e.boundDocs(t, marker, read["evidence_digest"].(string), nil), read["evidence_base64"].(string), "DEPENDENTS_NOT_PROVEN")
	// a good read, then: no evidence, evidence the observed state does not bind, a tampered body, a record the host does not hold, a caller's list
	e.d.dependents = `[]`
	code, read = e.readDependents()
	require.Equal(t, http.StatusOK, code, "%v", read)
	ev, dig := read["evidence_base64"].(string), read["evidence_digest"].(string)
	refuse("no evidence presented", e.boundDocs(t, marker, dig, nil), "", "DEPENDENTS_NOT_PROVEN")
	refuse("another digest bound", e.boundDocs(t, marker, "sha256:"+strings.Repeat("a", 64), nil), ev, "DEPENDENTS_NOT_PROVEN")
	refuse("no digest bound", e.boundDocs(t, marker, dig, func(o map[string]any) { delete(o, depsDigestPath) }), ev, "DEPENDENTS_NOT_PROVEN")
	raw, err := base64.StdEncoding.DecodeString(ev)
	require.NoError(t, err)
	tampered := strings.Replace(string(raw), `"body_b64":"`, `"body_b64":"AA`, 1)
	sum := sha256.Sum256([]byte(tampered))
	refuse("a tampered body, rebound", e.boundDocs(t, marker, "sha256:"+hex.EncodeToString(sum[:]), nil), base64.StdEncoding.EncodeToString([]byte(tampered)), "DEPENDENTS_NOT_PROVEN")
	foreign := strings.Replace(string(raw), `"interaction_id":"`, `"interaction_id":"x`, 1)
	require.NotEqual(t, string(raw), foreign, "the control changes the record")
	fs := sha256.Sum256([]byte(foreign))
	refuse("a record the host does not hold", e.boundDocs(t, marker, "sha256:"+hex.EncodeToString(fs[:]), nil), base64.StdEncoding.EncodeToString([]byte(foreign)), "DEPENDENTS_NOT_PROVEN")
	refuse("a list of the caller's", e.boundDocs(t, marker, dig, func(o map[string]any) { o["dependents"] = []any{} }), ev, "DEPENDENTS_CALLER_SUPPLIED")
	// positive control after all the refusals
	code, body := e.deleteWith(t, e.boundDocs(t, marker, dig, nil), ev)
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, 1, deletesSeen(e))
}

func TestTheDependentsReadNeedsItsPinAndItsInput(t *testing.T) {
	e := newHermeticDependentsFlow(t)
	e.hermeticCreated(t)
	for name, req := range map[string]map[string]any{
		"no scope":    {"module_id": e.o.mod.ID(), "resource_id": vcnID},
		"no resource": {"module_id": e.o.mod.ID(), "scope_id": vcnCompartment},
		"a separator": {"module_id": e.o.mod.ID(), "scope_id": vcnCompartment, "resource_id": "a|b"},
	} {
		code, body := e.post("/v1/controlled-write/dependents", req)
		assert.Equal(t, http.StatusBadRequest, code, "%s: %v", name, body)
	}
	assert.Equal(t, 0, len(e.d.seen)-1, "no read reached the provider on a bad request (only the create was sent)")
}

// A half pinned dependents read stops the start-up: it must not look like none.
func TestAHalfPinnedDependentsReadStopsTheStartUp(t *testing.T) {
	dir := t.TempDir()
	jd := &judgeDoc{ReadOperation: "list_vcns"}
	load := func(mut func(map[string]any)) (*deleteConfig, error) {
		doc := deleteTargetDocument()
		dd := vcnDependentsDoc()
		if mut != nil {
			mut(dd)
		}
		doc["dependents"] = dd
		p := filepath.Join(dir, "d.json")
		require.NoError(t, os.WriteFile(p, synthetic.Bytes(t, doc), 0o600))
		return loadDeleteConfig(kindSource{name: "k", vals: map[string]string{controlledWriteDeleteTargetEnv: p}}, jd, nil)
	}
	cfg, err := load(nil)
	require.NoError(t, err, "positive control: the complete block is loaded")
	assert.Equal(t, depsDigestPath, cfg.target.DependentsDigestPath)
	assert.NotNil(t, cfg.dependentsJudge)
	assert.Equal(t, "list_subnets_of_vcn", cfg.dependents.operation)
	for name, mut := range map[string]func(map[string]any){
		"no operation":        func(d map[string]any) { delete(d, "operation") },
		"no path":             func(d map[string]any) { delete(d, "path") },
		"a relative path":     func(d map[string]any) { d["path"] = "20160918/subnets" },
		"no binding digest":   func(d map[string]any) { d["binding_digest"] = "" },
		"no scope key":        func(d map[string]any) { d["scope_query_key"] = "" },
		"no parent key":       func(d map[string]any) { d["parent_query_key"] = "" },
		"the same query keys": func(d map[string]any) { d["parent_query_key"] = d["scope_query_key"] },
		"no paging header":    func(d map[string]any) { d["paging_header"] = "" },
		"no id field":         func(d map[string]any) { d["id_field"] = "" },
		"no parent field":     func(d map[string]any) { d["parent_field"] = "" },
		"no digest path":      func(d map[string]any) { d["digest_path"] = "" },
		"an unknown member":   func(d map[string]any) { d["extra"] = 1 },
	} {
		_, err := load(mut)
		assert.Error(t, err, name)
	}
	// and the older document, without the block, loads as it did
	plain := filepath.Join(dir, "plain.json")
	require.NoError(t, os.WriteFile(plain, synthetic.Bytes(t, deleteTargetDocument()), 0o600))
	cfg, err = loadDeleteConfig(kindSource{name: "k", vals: map[string]string{controlledWriteDeleteTargetEnv: plain}}, jd, nil)
	require.NoError(t, err)
	assert.Nil(t, cfg.dependentsJudge)
	assert.Equal(t, "", cfg.target.DependentsDigestPath)
}

// Without the block the delete target is the one measured before: no dependents read, no route.
func TestWithoutTheDependentsBlockThereIsNoDependentsRead(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.hermeticCreated(t)
	code, body := e.post("/v1/controlled-write/dependents", map[string]any{"module_id": e.o.mod.ID(), "scope_id": vcnCompartment, "resource_id": vcnID})
	assert.Equal(t, http.StatusServiceUnavailable, code, "%v", body)
}
