package main

import (
	"centralrelay/core/cabinet"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/resolutionjudge"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	if depsScopeless {
		return map[string]any{"operation": "list_subnets_of_vcn", "path": "/20160918/subnets", "binding_digest": cwBind, "scope_query_key": "",
			"parent_query_key": "vcnId", "paging_header": "opc-next-page", "id_field": "id", "parent_field": "vcnId", "digest_path": depsDigestPath}
	}
	return map[string]any{"operation": "list_subnets_of_vcn", "path": "/20160918/subnets", "binding_digest": cwBind, "scope_query_key": "compartmentId",
		"parent_query_key": "vcnId", "paging_header": "opc-next-page", "id_field": "id", "parent_field": "vcnId", "digest_path": depsDigestPath}
}

// depsScopeless makes the flow's dependents read one the provider filters by the parent alone (the query is the parent only).
var depsScopeless bool

// policyDependents is the dependents read as the verifier's policy pins it (the path of the read, not the host's document's names).
func policyDependents() map[string]any {
	d := vcnDependentsDoc()
	delete(d, "binding_digest")
	return d
}

// vcnDependentsPolicy is the delete policy with the read of the subnets of a VCN.
func vcnDependentsPolicy() hostsign.Policy {
	p := vcnDeletePolicy()
	p.Operations["list_subnets_of_vcn"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/subnets", Collection: true,
		QueryKeys: []string{"compartmentId", "vcnId"}, QueryBind: map[string]string{"compartmentId": "scope", "vcnId": "resource_id"}, RetainResponse: true}
	if depsScopeless {
		p.Operations["list_subnets_of_vcn"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/subnets", Collection: true,
			QueryKeys: []string{"vcnId"}, QueryBind: map[string]string{"vcnId": "resource_id"}, RetainResponse: true}
	}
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
			"accepted_statuses": d["accepted_statuses"], "refused_statuses": d["refused_statuses"], "dependents": policyDependents()},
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
	cfg, err = load(func(d map[string]any) { d["scope_query_key"] = "" })
	require.NoError(t, err, "a read the provider filters by the parent alone has no scope key")
	assert.Equal(t, map[string]string{"vcnId": "p"}, dependentsQuery(cfg.dependents, "s", "p"))
	cfg, err = load(nil)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"compartmentId": "s", "vcnId": "p"}, dependentsQuery(cfg.dependents, "s", "p"))
	for name, mut := range map[string]func(map[string]any){
		"no operation":        func(d map[string]any) { delete(d, "operation") },
		"no path":             func(d map[string]any) { delete(d, "path") },
		"a relative path":     func(d map[string]any) { d["path"] = "20160918/subnets" },
		"no binding digest":   func(d map[string]any) { d["binding_digest"] = "" },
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

// releasedWithDependents makes the whole delete on a proven empty read and returns the package directory it ended in.
func releasedWithDependents(t *testing.T) (*engineFlow, string) {
	e, dir, _ := releasedWithDependentsFrom(t)
	return e, dir
}

// releasedWithDependentsFrom is releasedWithDependents that also returns the Approval digest of the create that made the object.
func releasedWithDependentsFrom(t *testing.T) (*engineFlow, string, string) {
	t.Helper()
	e := newHermeticDependentsFlow(t)
	marker := e.hermeticCreated(t)
	e.d.writeStatus = 202
	e.d.dependents = `[]`
	code, read := e.readDependents()
	require.Equal(t, http.StatusOK, code, "%v", read)
	d := e.boundDocs(t, marker, read["evidence_digest"].(string), nil)
	code, body := e.deleteWith(t, d, read["evidence_base64"].(string))
	require.Equal(t, http.StatusOK, code, "%v", body)
	e.d.list = vcnListing("TERMINATED")
	code, o3 := e.absence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", o3)
	ev, err := base64.StdEncoding.DecodeString(o3["evidence_base64"].(string))
	require.NoError(t, err)
	code, out := e.post("/v1/controlled-write/close", e.closing(t, d, ev, o3["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	pkg := out["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	return e, pkg["path"].(string), marker
}

// The package of a delete that rested on the host's dependents read retains the read and its authority, and the offline verifier accepts it
// under the policy that pins the read — and refuses it when what the policy pins is not what the package shows.
func TestTheDeletePackageRetainsTheDependentsReadAndVerifiesOffline(t *testing.T) {
	e, dir, createApproval := releasedWithDependentsFrom(t)
	// CIC_F04_FIXTURE_OUT keeps the create package, the delete package, the host's records of the run and the policy for the o1verify measurement
	if out := os.Getenv("CIC_F04_FIXTURE_OUT"); out != "" {
		t.Setenv("CIC_E5_FIXTURE_OUT", out)
		e.fixtureOut(t, dir, dir)
		require.NoError(t, os.RemoveAll(filepath.Join(out, "adoption")))
		copyTree(t, filepath.Join(controlledWriteFiles.packageDir, dirName(m5evidence.KindCreate, createApproval)), filepath.Join(out, "create"))
	}
	pol := *controlledWriteFiles.policy
	require.NotNil(t, pol.Delete.Dependents)
	res := m5evidence.VerifyDelete(os.DirFS(dir), pol)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.Contains(t, res.Checks, "dependents")
	for _, f := range []string{m5evidence.DependentsEvidenceFile, m5evidence.DependentsAuthzFile} {
		_, err := os.Stat(filepath.Join(dir, f))
		assert.NoError(t, err, f)
	}
	// the policy pins another read, another path, another digest member, another parent member: not proven
	for name, mut := range map[string]func(*m5evidence.DependentsPins){
		"another operation":     func(p *m5evidence.DependentsPins) { p.Operation = "list_something_else" },
		"another path":          func(p *m5evidence.DependentsPins) { p.Path = "/20160918/other" },
		"another scope key":     func(p *m5evidence.DependentsPins) { p.ScopeQueryKey = "other" },
		"another parent key":    func(p *m5evidence.DependentsPins) { p.ParentQueryKey = "other" },
		"another paging header": func(p *m5evidence.DependentsPins) { p.PagingHeader = "other" },
		"another digest path":   func(p *m5evidence.DependentsPins) { p.DigestPath = "other_digest" },
	} {
		p := pol
		dp := *pol.Delete.Dependents
		mut(&dp)
		dl := *pol.Delete
		dl.Dependents = &dp
		p.Delete = &dl
		r := m5evidence.VerifyDelete(os.DirFS(dir), p)
		assert.False(t, r.Accepted, name)
		assert.Equal(t, m5evidence.ReasonDependentsNotProven, r.Code, "%s: %s", name, r.Detail)
	}
	// a policy that pins a list of the caller's as well as the read refuses nothing here (the observed state carries none); one that pins
	// an incomplete read is refused as such
	p := pol
	dl := *pol.Delete
	dl.Dependents = &m5evidence.DependentsPins{Operation: "x"}
	p.Delete = &dl
	assert.Equal(t, m5evidence.ReasonPolicyIncomplete, m5evidence.VerifyDelete(os.DirFS(dir), p).Code)
}

// A package whose dependents files are removed, edited or swapped is refused by the verifier, whatever else is intact.
func TestADeletePackageWithoutOrWithEditedDependentsEvidenceIsRefused(t *testing.T) {
	_, dir := releasedWithDependents(t)
	pol := *controlledWriteFiles.policy
	copyTo := func() string {
		out := filepath.Join(t.TempDir(), "p")
		require.NoError(t, os.CopyFS(out, os.DirFS(dir)))
		return out
	}
	for _, f := range []string{m5evidence.DependentsEvidenceFile, m5evidence.DependentsAuthzFile} {
		c := copyTo()
		require.NoError(t, os.Remove(filepath.Join(c, f)))
		r := m5evidence.VerifyDelete(os.DirFS(c), pol)
		assert.False(t, r.Accepted, "%s removed", f)
	}
	for _, f := range []string{m5evidence.DependentsEvidenceFile, m5evidence.DependentsAuthzFile} {
		c := copyTo()
		raw, err := os.ReadFile(filepath.Join(c, f))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(c, f), append(raw, ' '), 0o600))
		r := m5evidence.VerifyDelete(os.DirFS(c), pol)
		assert.False(t, r.Accepted, "%s edited", f)
	}
	// the evidence of the absence in place of the dependents read
	c := copyTo()
	abs, err := os.ReadFile(filepath.Join(c, "absence.bin"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(c, m5evidence.DependentsEvidenceFile), abs, 0o600))
	assert.False(t, m5evidence.VerifyDelete(os.DirFS(c), pol).Accepted)
}

// The dependents route refuses what it cannot answer for: an unknown member, another kind, a module the host has no grant for, a read the
// provider failed, and one it answered without the headers that show the listing whole. None of them reaches the delete.
func TestTheDependentsRouteRefusesWhatItCannotAnswerFor(t *testing.T) {
	e := newHermeticDependentsFlow(t)
	e.hermeticCreated(t)
	base := func() map[string]any {
		return map[string]any{"module_id": e.o.mod.ID(), "scope_id": vcnCompartment, "resource_id": vcnID}
	}
	with := func(k string, v any) map[string]any { m := base(); m[k] = v; return m }
	code, body := e.post("/v1/controlled-write/dependents", map[string]any{"module_id": e.o.mod.ID(), "scope_id": vcnCompartment, "resource_id": []int{1}})
	assert.Equal(t, http.StatusBadRequest, code, "%v", body)
	code, body = e.post("/v1/controlled-write/dependents", with("kind", "no-such-kind"))
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	code, body = e.post("/v1/controlled-write/dependents", with("module_id", ""))
	assert.Equal(t, http.StatusForbidden, code, "%v", body)
	keep := controlledWriteAuthorizer
	controlledWriteAuthorizer = func(string, string, string) (*cabinet.OperationGrant, error) { return nil, errors.New("not admitted") }
	code, body = e.post("/v1/controlled-write/dependents", base())
	controlledWriteAuthorizer = keep
	assert.Equal(t, http.StatusForbidden, code, "%v", body)
	assert.Equal(t, "MODULE_NOT_AUTHORIZED", body["error"].(map[string]any)["code"])
	e.d.dependents, e.d.dependentsStatus = `{"message":"boom"}`, 500
	before := len(e.d.seen)
	code, body = e.post("/v1/controlled-write/dependents", base())
	assert.Greater(t, len(e.d.seen), before, "the read was made")
	if code != http.StatusOK {
		assert.Equal(t, "observation", body["error"].(map[string]any)["stage"])
	} else {
		assert.NotEmpty(t, body["judge_error"], "a failed read is never a proof")
	}
}

// A package whose dependents read lost the authority the host kept for it is not written: the report says so and nothing is retained as proven.
func TestAPackageIsNotWrittenWhenTheDependentsAuthorityIsGone(t *testing.T) {
	e := newHermeticDependentsFlow(t)
	marker := e.hermeticCreated(t)
	e.d.writeStatus = 202
	e.d.dependents = `[]`
	_, read := e.readDependents()
	ev, dig := read["evidence_base64"].(string), read["evidence_digest"].(string)
	d := e.boundDocs(t, marker, dig, nil)
	code, body := e.deleteWith(t, d, ev)
	require.Equal(t, http.StatusOK, code, "%v", body)
	raw, err := base64.StdEncoding.DecodeString(ev)
	require.NoError(t, err)
	rd, err := resolutionjudge.DependentsInteractionDigest(raw)
	require.NoError(t, err)
	require.NoError(t, os.Remove(authzFile(controlledWriteFiles.packageDir, rd)))
	e.d.list = vcnListing("TERMINATED")
	code, o3 := e.absence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", o3)
	aev, err := base64.StdEncoding.DecodeString(o3["evidence_base64"].(string))
	require.NoError(t, err)
	code, out := e.post("/v1/controlled-write/close", e.closing(t, d, aev, o3["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	pkg := out["package"].(map[string]any)
	assert.NotEqual(t, true, pkg["written"], "%v", pkg)
	assert.Contains(t, pkg["error"], "dependents")
}

// A dependents read the network failed, or whose evidence the host cannot keep, is no evidence: the route answers an error and no digest.
func TestTheDependentsRouteGivesNoEvidenceForAReadItCouldNotMakeOrKeep(t *testing.T) {
	e := newHermeticDependentsFlow(t)
	e.hermeticCreated(t)
	e.d.dependents = `[]`
	req := map[string]any{"module_id": e.o.mod.ID(), "scope_id": vcnCompartment, "resource_id": vcnID}
	e.d.err = errors.New("connection refused")
	code, body := e.post("/v1/controlled-write/dependents", req)
	e.d.err = nil
	assert.Equal(t, http.StatusBadGateway, code, "%v", body)
	assert.NotContains(t, body, "evidence_digest")
	// the host cannot keep what it read: the retained-object store is not writable
	dir := filepath.Join(controlledWriteFiles.packageDir, observeDirName)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	e.d.dependents = `[` + depSubnet("ocid1.subnet.z", vcnID) + `]`
	code, body = e.post("/v1/controlled-write/dependents", req)
	if code == http.StatusInternalServerError {
		assert.Equal(t, "EVIDENCE_NOT_KEPT", body["error"].(map[string]any)["code"])
		assert.NotContains(t, body, "evidence_digest")
	} else {
		t.Skipf("the store accepted a write into a read-only directory (running as a user that ignores modes): %d", code)
	}
}

// The read is judged again after a restart: the relay is built anew from the files on disk, the evidence kept before the restart is still the
// host's own and still decides, and evidence of a read the restarted host never made — or one that was edited — still does not.
func TestTheDependentsEvidenceStillDecidesAfterARestart(t *testing.T) {
	e := newHermeticDependentsFlow(t)
	marker := e.hermeticCreated(t)
	e.d.writeStatus = 202
	e.d.dependents = `[` + depSubnet("ocid1.subnet.x", vcnID) + `]`
	code, drift := e.readDependents()
	require.Equal(t, http.StatusOK, code, "%v", drift)
	e.d.dependents = `[]`
	code, read := e.readDependents()
	require.Equal(t, http.StatusOK, code, "%v", read)
	ev, dig := read["evidence_base64"].(string), read["evidence_digest"].(string)
	e.restart(t)
	// the read that showed a dependent still refuses, with no provider write
	d := e.boundDocs(t, marker, drift["evidence_digest"].(string), nil)
	code, body := e.deleteWith(t, d, drift["evidence_base64"].(string))
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "DEPENDENTS_PRESENT", errCode(body))
	// edited evidence, rebound, is not the host's
	raw, err := base64.StdEncoding.DecodeString(ev)
	require.NoError(t, err)
	edited := strings.Replace(string(raw), `"interaction_id":"`, `"interaction_id":"x`, 1)
	require.NotEqual(t, string(raw), edited)
	sum := sha256.Sum256([]byte(edited))
	code, body = e.deleteWith(t, e.boundDocs(t, marker, "sha256:"+hex.EncodeToString(sum[:]), nil), base64.StdEncoding.EncodeToString([]byte(edited)))
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, 0, deletesSeen(e), "no provider write before the proven read")
	// the proven empty read made before the restart decides after it
	code, body = e.deleteWith(t, e.boundDocs(t, marker, dig, nil), ev)
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, 1, deletesSeen(e))
}

// A read the provider filters by the parent alone works end to end: the query is the parent only, the read is the host's own, the delete
// rests on it, and the package verifies offline under the policy that pins the same shape.
func TestAScopelessDependentsReadDecidesTheDeleteAndVerifiesOffline(t *testing.T) {
	depsScopeless = true
	t.Cleanup(func() { depsScopeless = false })
	e, dir, _ := releasedWithDependentsFrom(t)
	pol := *controlledWriteFiles.policy
	require.NotNil(t, pol.Delete.Dependents)
	assert.Equal(t, "", pol.Delete.Dependents.ScopeQueryKey)
	res := m5evidence.VerifyDelete(os.DirFS(dir), pol)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	var q string
	for _, r := range e.d.seen {
		if strings.HasSuffix(r.URL.Path, "/subnets") {
			q = r.URL.RawQuery
		}
	}
	assert.Equal(t, "vcnId="+vcnID, q, "the query is the parent only")
}
