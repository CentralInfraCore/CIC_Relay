package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/hostsender"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/resolutionjudge"
)

const (
	cwScope = "scope-a"
	cwName  = "vcn-main"
	cwBind  = "sha256:8888888888888888888888888888888888888888888888888888888888888888"
)

func cwHex(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }

// createSender is the provider seam of the create tests: it answers like a provider that created the object, or fails like a transport
// that dropped the answer, and counts the sends that reached it.
type createSender struct {
	calls int
	fail  bool
}

func (s *createSender) Send(context.Context, controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
	s.calls++
	if s.fail {
		return controlledwrite.SendResult{}, errors.New("connection reset")
	}
	return controlledwrite.SendResult{InteractionDigest: cwHex([]byte("the host record of the send")), Date: "Sat, 12 Dec 2026 10:30:00 GMT", Status: 201, ETag: "etag-c", OpcRequestID: "opc-c"}, nil
}

// createDoc is the operator's judge: the pinned list read and the marker of the create.
var createJudge = map[string]string{"operation": "create-synthetic", "name_field": "display-name", "correlation_field": "options.marker", "read_operation": "list-things",
	"read_path": "/synthetic/things", "scope_query_key": "compartmentId", "name_query_key": "displayName", "paging_header": "opc-next-page"}

// cwCreate is a relay configured for creates, with a package directory and the policy every package verifies under.
type cwCreate struct {
	*cwRelay
	snd            *createSender
	pkgDir         string
	scsRaw         []byte
	absence        []byte
	decRaw         []byte
	apRaw          []byte
	body           []byte
	approvalDigest string
	tag            int
}

// cwVariant is what differs between the synthetic create and a create of another shape: the member contract, the pinned create target
// and the operator's judge.
type cwVariant struct {
	contract map[string]any
	target   map[string]any
	judge    map[string]string
	// update, when set, is the pinned update target document (operation, method, path_template, binding_digest).
	update map[string]string
	// policyExtra is added to the package policy: the delete target and the absence judge the verifier pins.
	policyExtra map[string]any
}

func newCWCreate(t *testing.T, withPackages bool) *cwCreate {
	return newCWCreateVariant(t, withPackages, nil)
}

func newCWCreateVariant(t *testing.T, withPackages bool, v *cwVariant) *cwCreate {
	t.Helper()
	if v == nil {
		v = &cwVariant{contract: synthetic.ContractDoc(), judge: createJudge, target: map[string]any{"operation": "create-synthetic", "method": "POST", "path": "/synthetic/things", "binding_digest": cwBind,
			"scopes": []string{cwScope}, "scope_path": "opts.scope", "name_path": "opts.name", "correlation_path": "opts.marker"}}
	}
	r := newCWRelayWith(t, v.contract)
	updateOp := r.sc.Target.Operation
	if v.update != nil {
		r.write("target.json", synthetic.Bytes(t, v.update))
		updateOp = v.update["operation"]
	}
	x := &cwCreate{cwRelay: r, snd: &createSender{}, pkgDir: filepath.Join(r.dir, "packages")}
	r.write("create-target.json", synthetic.Bytes(t, v.target))
	operatorJudge := map[string]string{"read_binding_digest": cwBind}
	for k, v := range v.judge {
		operatorJudge[k] = v
	}
	r.write("judge.json", synthetic.Bytes(t, operatorJudge))
	t.Setenv(controlledWriteCreateTargetEnv, filepath.Join(r.dir, "create-target.json"))
	t.Setenv(controlledWriteJudgeEnv, filepath.Join(r.dir, "judge.json"))
	t.Setenv(controlledWritePackageDirEnv, "")
	t.Setenv(controlledWritePackagePolicyEnv, "")
	t.Setenv(controlledWriteLogKeyEnv, "")
	if withPackages {
		pol := map[string]any{"pinned_current_bundle_digest": r.w.Current.Digest, "writer_key_id": r.w.Writer.ID, "pinned_contract_digests": []string{r.contract.Digest()},
			"create_target": v.target, "resolution_judge": v.judge, "update_operation": updateOp}
		for k, x := range v.policyExtra {
			pol[k] = x
		}
		r.write("package-policy.json", synthetic.Bytes(t, pol))
		r.write("log.key", bytes.Repeat([]byte{0x5a}, 32))
		t.Setenv(controlledWriteLogKeyEnv, filepath.Join(r.dir, "log.key"))
		t.Setenv(controlledWritePackageDirEnv, x.pkgDir)
		t.Setenv(controlledWritePackagePolicyEnv, filepath.Join(r.dir, "package-policy.json"))
	}
	require.NoError(t, r.startTrust(r.w.BundleJSON(5, nil, -1)))
	closeControlledWrite()
	controlledWriteSender = x.snd
	require.NoError(t, loadControlledWrite(logrus.New(), func() time.Time { return r.w.Now }))
	r.srv = &relayServer{config: &config{MaxJSONInputSize: 1 << 20}, logger: logrus.New(), apiToken: cwToken}
	r.mux = newMux(r.srv)
	return x
}

// documents builds the CreateDecision, its Approval and the desired state for the name, as the operator would.
func (x *cwCreate) documents(name string) {
	t := x.t
	x.tag++
	x.scsRaw = synthetic.Bytes(t, map[string]any{"kind": realizationrel.KindSCS, "preserve": map[string]any{}, "changes": map[string]any{
		"opts.scope": map[string]any{"to": cwScope}, "opts.name": map[string]any{"to": name}, "capacity": map[string]any{"to": 10}}})
	scs, err := realizationrel.ParseSCS(x.scsRaw)
	require.NoError(t, err)
	scsDigest, err := scs.Digest()
	require.NoError(t, err)
	x.absence = synthetic.Bytes(t, map[string]any{"kind": "CICAbsenceEvidenceV0", "scope_id": cwScope, "logical_target": name})
	x.decRaw = synthetic.Bytes(t, map[string]any{"kind": approval.KindCreateDecision, "scope_id": cwScope, "logical_target": name, "operation": "create-synthetic",
		"binding_digest": cwBind, "absence_digest": cwHex(x.absence), "scs_digest": scsDigest, "member_contract_digest": x.contract.Digest(),
		"derivation_id": realizationrel.DeriveCreateID, "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": x.w.Current.Version})
	cd, err := approval.ParseCreateDecision(x.decRaw)
	require.NoError(t, err)
	dd, err := cd.Digest()
	require.NoError(t, err)
	x.sc.ApprovalNonce = "nonce-create-" + string(rune('a'+x.tag)) + "-0123456789"
	x.apRaw = x.sc.ApprovalFor(dd, x.w.Approver, x.w.Approver.ID)
	// the body is what the host derives: the desired state plus the correlation marker, the digest of this Approval
	pa, err := approval.ParseApproval(x.apRaw)
	require.NoError(t, err)
	x.approvalDigest, err = pa.Payload.Digest()
	require.NoError(t, err)
	marked, err := scs.WithCorrelation("opts.marker", x.approvalDigest)
	require.NoError(t, err)
	exp, err := realizationrel.DeriveCreate(x.contract, marked)
	require.NoError(t, err)
	x.body = exp.CanonicalBytes
}

// post sends a JSON body to a route and returns the status and the decoded answer.
func (x *cwCreate) post(path string, body any) (int, map[string]any) {
	x.t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(synthetic.Bytes(x.t, body)))
	req.Header.Set("Authorization", "Bearer "+cwToken)
	rec := httptest.NewRecorder()
	x.mux.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (x *cwCreate) create() (int, map[string]any) {
	return x.post("/v1/controlled-write/create", map[string]any{"module_id": cwModule, "decision": json.RawMessage(x.decRaw), "approval": json.RawMessage(x.apRaw), "scs": json.RawMessage(x.scsRaw),
		"absence": json.RawMessage(x.absence), "module_input": map[string]any{"test_body_base64": base64.StdEncoding.EncodeToString(x.body)}})
}

// listing is the evidence of one list read of the scope: the host's record, the headers document it digests and the body.
func listing(items string) []byte {
	body := []byte(items)
	bd := cwHex(body)
	hdoc := hostsign.ResponseHeadersDocument([]string{"opc-next-page"}, nil, true, &bd)
	q, hd, status := cwHex([]byte(hostsign.CanonicalQuery(map[string]string{"compartmentId": cwScope, "displayName": cwName}))), cwHex(hdoc), 200
	rec := hostsign.Record{InteractionID: "i-read", Decision: "allowed", Method: "GET", Host: "h", PathSHA256: cwHex([]byte("/synthetic/things")), Status: &status,
		ResponseBodySHA256: &bd, PolicyDigest: cwHex([]byte("p")), ProfileDigest: cwHex([]byte("q")), SigningProfileDigest: cwHex([]byte("s")),
		RecordVersion: hostsign.RecordFormHeaders, QuerySHA256: &q, ResponseHeadersSHA256: &hd,
		Intent: hostsign.RecordIntent{Operation: "list-things", ResourceID: "r", BindingDigest: cwHex([]byte("b"))}}
	b, err := resolutionjudge.Assemble(cwScope, cwName, rec, hdoc, body)
	if err != nil {
		panic(err)
	}
	return b
}

// resolve posts a resolution of the uncertain create for the outcome with the evidence.
func (x *cwCreate) resolve(uncertain map[string]any, outcome string, evidence []byte) (int, map[string]any) {
	rec := uncertain["record"].(map[string]any)
	raw := synthetic.Bytes(x.t, map[string]any{"kind": approval.KindResolutionDecision, "uncertain_approval_digest": rec["approval_digest"], "uncertain_decision_digest": rec["decision_digest"],
		"target": "create-synthetic|create@" + cwScope + "/" + cwName, "outcome": outcome, "evidence_digest": cwHex(evidence), "not_before": "2026-12-12T10:00:00Z",
		"not_after": "2026-12-12T12:00:00Z", "bundle_version": x.w.Current.Version})
	d, err := approval.ParseResolutionDecision(raw)
	require.NoError(x.t, err)
	dd, err := d.Digest()
	require.NoError(x.t, err)
	x.sc.ApprovalNonce = "nonce-resolve-" + outcome + "-0123"
	return x.post("/v1/controlled-write/resolve", map[string]any{"decision": json.RawMessage(raw), "approval": json.RawMessage(x.sc.ApprovalFor(dd, x.w.Approver, x.w.Approver.ID)),
		"evidence_base64": base64.StdEncoding.EncodeToString(evidence)})
}

func TestACreateThroughTheRouteWritesAPackageThatVerifies(t *testing.T) {
	x := newCWCreate(t, true)
	x.documents(cwName)
	code, body := x.create()
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	pkg := body["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	res, f := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	assert.Equal(t, cwHex([]byte("the host record of the send")), f.InteractionDigest)
	// the consumed Approval is refused and no second send reaches the provider
	code, body = x.create()
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, 1, x.snd.calls)
}

func TestAFailedPackageDoesNotChangeTheWrite(t *testing.T) {
	x := newCWCreate(t, true)
	require.NoError(t, os.RemoveAll(x.pkgDir))
	require.NoError(t, os.WriteFile(x.pkgDir, []byte("a file where the directory should be"), 0o600))
	x.documents(cwName)
	code, body := x.create()
	require.Equal(t, http.StatusOK, code, "the write is what it was: %v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	pkg := body["package"].(map[string]any)
	assert.Equal(t, false, pkg["written"])
	assert.NotEmpty(t, pkg["error"])
	st, _ := controlledWriteLedger.State(body["record"].(map[string]any)["approval_digest"].(string))
	assert.Equal(t, approvalledger.StateCompleted, st)
	code, _ = x.create()
	assert.NotEqual(t, http.StatusOK, code, "the Approval is consumed whatever happened to the package")
	assert.Equal(t, 1, x.snd.calls)
}

func TestWithoutAPackageDirectoryNoPackageIsReported(t *testing.T) {
	x := newCWCreate(t, false)
	x.documents(cwName)
	code, body := x.create()
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.NotContains(t, body, "package")
}

func TestAnUncertainCreateStaysUncertainUntilTheCauseIsShown(t *testing.T) {
	x := newCWCreate(t, true)
	x.snd.fail = true
	x.documents(cwName)
	code, body := x.create()
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	assert.Equal(t, "UNCERTAIN", body["state"])
	assert.NotContains(t, body, "package", "an uncertain write has no write evidence to package")
	approvalDigest := body["record"].(map[string]any)["approval_digest"].(string)
	att := body["attempt"].(map[string]any)
	require.Equal(t, true, att["written"], "%v", att)
	state := func() string { st, _ := controlledWriteLedger.State(approvalDigest); return string(st) }

	// the host holds no record of the read the evidence carries: nothing is decided, whatever the evidence says
	ours := listing(`[{"display-name":"vcn-main","options":{"marker":"` + approvalDigest + `"}}]`)
	code, out := x.resolve(body, "EFFECTED", ours)
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, string(approvalledger.StateUncertain), state())
	for _, ev := range [][]byte{ours, listing(`[{"display-name":"vcn-main"}]`), listing(`[]`)} {
		x.holdRead(ev)
	}
	// present, but without this create's marker: not shown to be its result
	code, _ = x.resolve(body, "EFFECTED", listing(`[{"display-name":"vcn-main"}]`))
	assert.NotEqual(t, http.StatusOK, code)
	assert.Equal(t, string(approvalledger.StateUncertain), state())
	// absent: the present is not the closure of the request
	code, _ = x.resolve(body, "NOT_EFFECTED", listing(`[]`))
	assert.NotEqual(t, http.StatusOK, code)
	assert.Equal(t, string(approvalledger.StateUncertain), state())
	// the object that carries the marker of this create
	code, out = x.resolve(body, "EFFECTED", ours)
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, true, out["resolved"])
	assert.Equal(t, att["digest"], out["attempt_digest"], "the resolution names the attempt it resolves")
	pkg := out["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	res := m5evidence.VerifyResolution(os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	assert.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	assert.Equal(t, string(approvalledger.StateResolved), state())
}

func TestTheCreateAndResolveRoutesAreClosedWhereUnconfigured(t *testing.T) {
	r := newCWRelay(t)
	r.startAll(r.w.BundleJSON(5, nil, -1))
	for _, route := range []string{"/v1/controlled-write/create", "/v1/controlled-write/resolve"} {
		unauth := httptest.NewRecorder()
		r.mux.ServeHTTP(unauth, httptest.NewRequest(http.MethodPost, route, strings.NewReader("{}")))
		assert.Equal(t, http.StatusUnauthorized, unauth.Code, route)
		get := httptest.NewRequest(http.MethodGet, route, nil)
		get.Header.Set("Authorization", "Bearer "+cwToken)
		rec := httptest.NewRecorder()
		r.mux.ServeHTTP(rec, get)
		assert.Equal(t, http.StatusMethodNotAllowed, rec.Code, route)
	}
	x := &cwCreate{cwRelay: r}
	code, body := x.post("/v1/controlled-write/create", map[string]any{"decision": map[string]any{}, "approval": nil, "scs": map[string]any{}, "absence": map[string]any{}, "request": map[string]any{}})
	assert.NotEqual(t, http.StatusOK, code)
	assert.NotEmpty(t, errCode(body), "no create target is pinned: a refusal with a closed code, nothing sent")
	code, body = x.post("/v1/controlled-write/resolve", map[string]any{"decision": map[string]any{}, "approval": nil, "evidence_base64": base64.StdEncoding.EncodeToString([]byte("x"))})
	assert.NotEqual(t, http.StatusOK, code)
	assert.NotEmpty(t, errCode(body))
	// a package directory without its policy stops the start-up, and so does a judge file that is not a judge
	t.Setenv(controlledWritePackageDirEnv, filepath.Join(r.dir, "p"))
	t.Setenv(controlledWritePackagePolicyEnv, "")
	closeControlledWrite()
	assert.ErrorContains(t, loadControlledWrite(logrus.New(), func() time.Time { return r.w.Now }), "go together")
	t.Setenv(controlledWritePackageDirEnv, "")
	r.write("bad-judge.json", []byte(`{"operation":"x"}`))
	t.Setenv(controlledWriteJudgeEnv, filepath.Join(r.dir, "bad-judge.json"))
	assert.Error(t, loadControlledWrite(logrus.New(), func() time.Time { return r.w.Now }))
	// a judge document with a member the operator invented is a start-up error, not a silently ignored pin
	extra := map[string]string{"extra": "x"}
	for k, v := range createJudge {
		extra[k] = v
	}
	r.write("extra-judge.json", synthetic.Bytes(t, extra))
	t.Setenv(controlledWriteJudgeEnv, filepath.Join(r.dir, "extra-judge.json"))
	assert.ErrorContains(t, loadControlledWrite(logrus.New(), func() time.Time { return r.w.Now }), "unknown field")
}

// TestAResolutionNeedsTheOriginalAttempt: with a package directory, a resolution whose attempt record is missing, altered or of another
// Approval is refused before the judge and the ledger; the write stays uncertain.
func TestAResolutionNeedsTheOriginalAttempt(t *testing.T) {
	x := newCWCreate(t, true)
	x.snd.fail = true
	x.documents(cwName)
	code, body := x.create()
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	approvalDigest := body["record"].(map[string]any)["approval_digest"].(string)
	att := body["attempt"].(map[string]any)
	require.Equal(t, true, att["written"], "%v", att)
	dir := att["path"].(string)
	ours := listing(`[{"display-name":"vcn-main","options":{"marker":"` + approvalDigest + `"}}]`)
	x.holdRead(ours)
	attempt := func() string { b, _ := os.ReadFile(filepath.Join(dir, "attempt.json")); return string(b) }
	original := attempt()
	refused := func(why string) {
		c, out := x.resolve(body, "EFFECTED", ours)
		assert.Equal(t, http.StatusConflict, c, why+": %v", out)
		assert.Equal(t, "ATTEMPT_EVIDENCE_MISSING", errCode(out), why)
		st, _ := controlledWriteLedger.State(approvalDigest)
		assert.Equal(t, approvalledger.StateUncertain, st, why)
	}
	// the sent bytes altered
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sent_body.bin"), []byte("other"), 0o600))
	refused("altered sent bytes")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sent_body.bin"), x.body, 0o600))
	// every other kept file is digested too
	for _, n := range []string{"scs.json", "absence.json", "decision.json", "approval.json"} {
		kept, _ := os.ReadFile(filepath.Join(dir, n))
		require.NoError(t, os.WriteFile(filepath.Join(dir, n), append(append([]byte{}, kept...), ' '), 0o600))
		refused("altered " + n)
		require.NoError(t, os.WriteFile(filepath.Join(dir, n), kept, 0o600))
	}
	// the sent bytes and the record digest both rewritten to agree with each other, but not with the request body the host recorded
	var doc map[string]any
	require.NoError(t, json.Unmarshal([]byte(original), &doc))
	doc["files"].(map[string]any)["sent_body.bin"] = cwHex([]byte("other"))
	rewritten, _ := json.Marshal(doc)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sent_body.bin"), []byte("other"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "attempt.json"), rewritten, 0o600))
	refused("sent bytes that are not the recorded request body")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sent_body.bin"), x.body, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "attempt.json"), []byte(original), 0o600))
	// the attempt record of another Approval
	require.NoError(t, os.WriteFile(filepath.Join(dir, "attempt.json"), []byte(strings.Replace(original, approvalDigest, cwHex([]byte("x")), 1)), 0o600))
	refused("another approval")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "attempt.json"), []byte(`{"kind":"X"}`), 0o600))
	refused("another kind")
	// the attempt directory gone
	require.NoError(t, os.RemoveAll(dir))
	refused("no attempt")
}

func TestAnAttemptIsKeptOnceAndOnlyWhenItWasSent(t *testing.T) {
	dir := t.TempDir()
	wf := &writeFiles{packageDir: dir, now: func() time.Time { return time.Unix(1_800_000_000, 0) }}
	out := &controlledwrite.Outcome{State: controlledwrite.StateUncertain, Reason: "r", Sent: []byte("body"),
		Record: controlledwrite.Record{ApprovalDigest: cwHex([]byte("a")), DecisionDigest: cwHex([]byte("d")), RequestBodySHA256: cwHex([]byte("body"))}}
	info := &controlledwrite.CreateInfo{ScopeID: cwScope, LogicalTarget: cwName}
	assert.True(t, wf.writeAttempt(out, controlledwrite.CreateInput{}, info, []byte("{}"), nil).Written)
	rep := wf.writeAttempt(out, controlledwrite.CreateInput{}, info, []byte("{}"), nil)
	assert.False(t, rep.Written)
	assert.Contains(t, rep.Error, "never overwritten")
	out.Sent = nil
	assert.Contains(t, wf.writeAttempt(out, controlledwrite.CreateInput{}, info, nil, nil).Error, "not complete")
	assert.Nil(t, (&writeFiles{}).writeAttempt(out, controlledwrite.CreateInput{}, info, nil, nil), "no package directory: no attempt record")
}

// holdRead puts the host's read of the evidence into the authenticated log the way an authorised observation does, for the tests that
// do not make the read through the engine.
func (x *cwCreate) holdRead(evidence []byte) {
	x.t.Helper()
	rec, err := resolutionjudge.ReadRecord(evidence)
	require.NoError(x.t, err)
	d, err := hostsign.RecordDigest(rec)
	require.NoError(x.t, err)
	g, _ := cwAuthorizer(cwModule, rec.Intent.Operation, cabinet.EffectExternalRead)
	require.NoError(x.t, controlledWriteFiles.keepObservation(&hostsender.Observation{Record: rec, Digest: d}, g))
}

// The request of a create is the module's, never the caller's: a caller that supplies one is refused, a relay that cannot run the
// module's proposal proposes nothing, and whatever the proposal run refuses or gets wrong never reaches the controller.
func TestTheCreateRequestIsTheModulesAndNeverTheCallers(t *testing.T) {
	x := newCWCreate(t, true)
	x.documents(cwName)
	post := func(extra map[string]any) (int, map[string]any) {
		m := map[string]any{"module_id": cwModule, "decision": json.RawMessage(x.decRaw), "approval": json.RawMessage(x.apRaw), "scs": json.RawMessage(x.scsRaw),
			"absence": json.RawMessage(x.absence), "module_input": map[string]any{"test_body_base64": base64.StdEncoding.EncodeToString(x.body)}}
		for k, v := range extra {
			if v == nil {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		return x.post("/v1/controlled-write/create", m)
	}
	code := func(body map[string]any) string {
		e, _ := body["error"].(map[string]any)
		c, _ := e["code"].(string)
		return c
	}
	// a request of the caller's own
	status, body := post(map[string]any{"request": map[string]any{"method": "POST", "path": "/synthetic/things", "body_base64": base64.StdEncoding.EncodeToString(x.body)}})
	assert.Equal(t, http.StatusBadRequest, status, "%v", body)
	assert.Equal(t, "REQUEST_NOT_ACCEPTED", code(body))
	// no module input
	status, body = post(map[string]any{"module_input": nil})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "MODULE_INPUT_REQUIRED", code(body))
	// the proposal run refuses
	controlledWriteProposer = func(context.Context, string, string, []byte) (*cabinet.Proposal, error) {
		return nil, &cabinet.ProfileGateError{Code: cabinet.CodeEffectNotAuthorized}
	}
	status, body = post(nil)
	assert.Equal(t, http.StatusForbidden, status)
	assert.Equal(t, cabinet.CodeEffectNotAuthorized, code(body))
	controlledWriteProposer = func(context.Context, string, string, []byte) (*cabinet.Proposal, error) {
		return nil, errors.New("boom")
	}
	status, body = post(nil)
	assert.Equal(t, http.StatusForbidden, status)
	assert.Equal(t, "MODULE_PROPOSAL_FAILED", code(body))
	// the module's proposal is not a send request, or its body is not base64
	for name, raw := range map[string]string{"not json": `x`, "bad base64": `{"v":1,"request":{"method":"POST","host":"iaas.eu-frankfurt-1.oraclecloud.com","path":"/p","body":{"base64":"!!"}}}`} {
		raw := raw
		controlledWriteProposer = func(context.Context, string, string, []byte) (*cabinet.Proposal, error) {
			return &cabinet.Proposal{Request: cabinet.ProposedRequest{Raw: []byte(raw)}}, nil
		}
		status, body = post(nil)
		assert.Equal(t, http.StatusBadGateway, status, name)
		assert.Equal(t, "MODULE_PROPOSAL_MALFORMED", code(body), name)
	}
	// no proposer at all
	controlledWriteProposer = nil
	status, body = post(nil)
	assert.Equal(t, http.StatusServiceUnavailable, status)
	assert.Equal(t, "MODULE_PROPOSER_UNAVAILABLE", code(body))
	// and through all of it nothing was sent and nothing reserved
	assert.Equal(t, 0, len(x.p.Calls), "the provider was never reached")
}

// The host takes the first proposal of a run and refuses anything else: a request that is not a v1 send request, and a second one.
func TestTheHostTakesOneWellFormedProposal(t *testing.T) {
	_, c := cabinet.WithProposalCapture(context.Background())
	for name, raw := range map[string]string{"not json": `x`, "another version": `{"v":2}`, "no version": `{}`} {
		assert.Contains(t, string(takeProposal(c, []byte(raw))), "PROPOSAL_MALFORMED", name)
	}
	_, ok := c.Result()
	assert.False(t, ok, "a malformed request was not taken")
	assert.JSONEq(t, `{"v":1,"outcome":"captured"}`, string(takeProposal(c, []byte(`{"v":1}`))))
	assert.Contains(t, string(takeProposal(c, []byte(`{"v":1}`))), "PROPOSAL_EXTRA")
	_, ok = c.Result()
	assert.False(t, ok)
}
