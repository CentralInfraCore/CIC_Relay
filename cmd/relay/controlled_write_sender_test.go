package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostrecordlog"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/realization"
	"centralrelay/pkg/resolutionjudge"
)

const cwHost = "iaas.eu-frankfurt-1.oraclecloud.com"

// cwDoer is the substituted provider transport: it answers like a provider (or fails like a network) and keeps what it was asked. It
// never leaves the process.
type cwDoer struct {
	mu   sync.Mutex
	err  error
	list string // the body of a GET: the listing the provider answers with
	// getETag is the entity tag a GET is answered with; "" answers none.
	getETag string
	// attachments is the body the provider answers a GET of the VNIC attachments with, and attachmentsNext the opc-next-page header of that answer.
	attachments, attachmentsNext string
	// dependents is the body the provider answers a GET of the subnets of a VCN with (the dependents read), dependentsNext the
	// opc-next-page header of that answer and dependentsStatus its status (0 is 200).
	dependents, dependentsNext string
	dependentsStatus           int
	// writeStatus is the status a write is answered with; 0 is 201.
	writeStatus int
	// getStatus is the status a GET (other than the VNIC attachments) is answered with; 0 is 200.
	getStatus int
	seen      []*http.Request
	bodies    []string
}

func (d *cwDoer) Do(r *http.Request) (*http.Response, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, _ := io.ReadAll(r.Body)
	d.seen, d.bodies = append(d.seen, r), append(d.bodies, string(b))
	if d.err != nil {
		return nil, d.err
	}
	// the dependents read of a VCN is the subnets collection asked by the parent only; the list read of a subnet by name is the same path with
	// the scope and the name, and is answered like any other list read
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/subnets") && r.URL.Query().Has("vcnId") {
		h := http.Header{"Date": {"Sat, 12 Dec 2026 10:31:00 GMT"}}
		if d.dependentsNext != "" {
			h.Set("opc-next-page", d.dependentsNext)
		}
		status := 200
		if d.dependentsStatus != 0 {
			status = d.dependentsStatus
		}
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(d.dependents))}, nil
	}
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/vnicAttachments") {
		h := http.Header{"Date": {"Sat, 12 Dec 2026 10:31:00 GMT"}}
		if d.attachmentsNext != "" {
			h.Set("opc-next-page", d.attachmentsNext)
		}
		return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(d.attachments))}, nil
	}
	if r.Method == http.MethodGet {
		h := http.Header{"Date": {"Sat, 12 Dec 2026 10:31:00 GMT"}}
		if d.getETag != "" {
			h.Set("Etag", d.getETag)
		}
		status := 200
		if d.getStatus != 0 {
			status = d.getStatus
		}
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(d.list))}, nil
	}
	status := 201
	if d.writeStatus != 0 {
		status = d.writeStatus
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Etag": {"etag-c"}, "Opc-Request-Id": {"opc-c"}, "Date": {"Sat, 12 Dec 2026 10:30:00 GMT"}},
		Body: io.NopCloser(strings.NewReader(`{}`))}, nil
}

type cwSigner struct {
	calls int
	// signed is every string the host handed the key to sign, in order.
	signed []string
}

func (s *cwSigner) Sign(_ context.Context, b []byte) (string, error) {
	s.calls++
	s.signed = append(s.signed, string(b))
	return "c2ln", nil
}

// useTheEngine replaces the test sender by the operator-configured production path: the send policy file, the key handle, the admitted
// realization context and the relay's engine, over the substituted transport. started reports the start-up error.
func (x *cwCreate) useTheEngine(d *cwDoer, sg *cwSigner, keyRef string, withRealization bool) error {
	pol := hostsign.Policy{
		Hosts: []string{cwHost},
		Operations: map[string]hostsign.OperationPolicy{
			"create-synthetic": {Methods: []string{"POST"}, PathTemplate: "/synthetic/things", Collection: true},
			"list-things":      {Methods: []string{"GET"}, PathTemplate: "/synthetic/things", Collection: true, QueryKeys: []string{"compartmentId", "displayName"}, QueryBind: map[string]string{"compartmentId": "scope", "displayName": "resource_id"}, RetainResponse: true},
		},
		Bindings:                map[string]string{cwName: cwBind},
		ResponseHeaderAllowlist: []string{"date", "etag", "opc-request-id"},
		Limits:                  hostsign.Limits{TimeoutMS: 2000, MaxRequestBytes: 4096, MaxResponseBytes: 4096},
		RecordVersion:           hostsign.RecordFormHeaders, RecordWriteLink: true, RecordResponseHeaders: []string{"opc-next-page"},
	}
	return x.useTheEnginePolicy(d, sg, keyRef, withRealization, pol, "/synthetic", cwScope)
}

// useTheEnginePolicy is useTheEngine for the policy, the API base path and the scope the operator chose.
func (x *cwCreate) useTheEnginePolicy(d *cwDoer, sg *cwSigner, keyRef string, withRealization bool, pol hostsign.Policy, basePath, scope string) error {
	t := x.t
	x.write("hostsign.json", synthetic.Bytes(t, pol))
	t.Setenv("CIC_HOSTSIGN_POLICY", filepath.Join(x.dir, "hostsign.json"))
	t.Setenv("CIC_OCI_SIGN_KEY_ID", "ten/usr/fp")
	t.Setenv(controlledWriteKeyRefEnv, keyRef)
	prevDoer, prevResolve, prevReal := controlledWriteDoer, controlledWriteKeyResolver, admittedRealization
	t.Cleanup(func() {
		controlledWriteDoer, controlledWriteKeyResolver, admittedRealization = prevDoer, prevResolve, prevReal
	})
	controlledWriteDoer = d
	controlledWriteKeyResolver = func(string) (signer, error) { return sg, nil }
	admittedRealization = nil
	if withRealization {
		raw := synthetic.Bytes(t, map[string]any{"kind": "CICRealizationContext", "version": 1, "context_id": "ctx-1", "provider": "oci", "region": "eu-frankfurt-1",
			"host": cwHost, "base_path": basePath, "scope_id": scope})
		a, err := realization.Admit(raw, realization.Digest(raw))
		require.NoError(t, err)
		admittedRealization = a
	}
	closeControlledWrite()
	controlledWriteSender = nil
	err := loadControlledWrite(logrus.New(), func() time.Time { return x.w.Now })
	x.srv = &relayServer{config: &config{MaxJSONInputSize: 1 << 20}, logger: logrus.New(), apiToken: cwToken}
	x.mux = newMux(x.srv)
	return err
}

func TestACreateReachesTheProviderOnlyThroughTheEngine(t *testing.T) {
	x := newCWCreate(t, true)
	d, sg := &cwDoer{}, &cwSigner{}
	require.NoError(t, x.useTheEngine(d, sg, "oci/controlled-write", true))
	x.documents(cwName)
	code, body := x.create()
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	require.Len(t, d.seen, 1, "one request reached the transport")
	got := d.seen[0]
	assert.Equal(t, "POST", got.Method)
	assert.Equal(t, cwHost, got.URL.Host)
	assert.Equal(t, "/synthetic/things", got.URL.Path)
	assert.NotEmpty(t, got.Header.Get("Authorization"), "the host signed it")
	assert.Equal(t, string(x.body), d.bodies[0], "the bytes the controller derived")
	assert.Equal(t, 1, sg.calls)
	pkg := body["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	res, f := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	assert.NotEmpty(t, f.InteractionDigest, "the package names the host's own record of the send")
	assert.Equal(t, 201, f.Status)
	// a second use of the consumed Approval reaches nothing
	code, _ = x.create()
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, d.seen, 1)
}

func TestALostAnswerIsUncertainAndNothingIsRepeated(t *testing.T) {
	x := newCWCreate(t, true)
	d, sg := &cwDoer{err: io.ErrUnexpectedEOF}, &cwSigner{}
	require.NoError(t, x.useTheEngine(d, sg, "oci/controlled-write", true))
	x.documents(cwName)
	code, body := x.create()
	assert.Equal(t, http.StatusAccepted, code, "%v", body)
	assert.Equal(t, "UNCERTAIN", body["state"])
	require.Len(t, d.seen, 1)
	st, _ := controlledWriteLedger.State(body["record"].(map[string]any)["approval_digest"].(string))
	assert.Equal(t, approvalledger.StateUncertain, st)
	code, _ = x.create()
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, d.seen, 1, "an uncertain write is never sent again by the same Approval")
}

func TestWithoutASendPolicyNothingIsReservedOrSent(t *testing.T) {
	x := newCWCreate(t, false)
	d := &cwDoer{}
	controlledWriteDoer = d
	t.Cleanup(func() { controlledWriteDoer = nil })
	t.Setenv("CIC_HOSTSIGN_POLICY", "")
	closeControlledWrite()
	controlledWriteSender = nil
	require.NoError(t, loadControlledWrite(logrus.New(), func() time.Time { return x.w.Now }))
	x.srv = &relayServer{config: &config{MaxJSONInputSize: 1 << 20}, logger: logrus.New(), apiToken: cwToken}
	x.mux = newMux(x.srv)
	x.documents(cwName)
	code, body := x.create()
	assert.Equal(t, http.StatusServiceUnavailable, code)
	assert.Equal(t, controlledwrite.CodeSenderUnavailable, errCode(body))
	assert.Empty(t, d.seen)
}

func TestAHalfConfiguredSendStopsTheStartUp(t *testing.T) {
	for name, c := range map[string]struct {
		ref  string
		real bool
		want string
	}{
		"no key handle":  {"", true, controlledWriteKeyRefEnv},
		"no realization": {"oci/controlled-write", false, "realization context"},
	} {
		x := newCWCreate(t, false)
		err := x.useTheEngine(&cwDoer{}, &cwSigner{}, c.ref, c.real)
		require.Error(t, err, name)
		assert.ErrorContains(t, err, c.want, name)
	}
	// no signing key at all
	x := newCWCreate(t, true)
	require.NoError(t, x.useTheEngine(&cwDoer{}, &cwSigner{}, "oci/controlled-write", true))
	controlledWriteKeyResolver = nil
	t.Setenv("CIC_OCI_SIGN_MOUNT", "")
	closeControlledWrite()
	assert.ErrorContains(t, loadControlledWrite(logrus.New(), func() time.Time { return x.w.Now }), "signing key")
}

func TestTheEgressOfTheControlledWriteIsTheRealizationsAlone(t *testing.T) {
	ok := func(host string, port int, path string) bool {
		return controlledWriteEgress(cwHost, "/20160918", host, port, path)
	}
	assert.True(t, ok(cwHost, 443, "/20160918/vcns"))
	assert.True(t, ok(cwHost, 443, "/20160918"))
	assert.False(t, ok("other.example.com", 443, "/20160918/vcns"), "another host")
	assert.False(t, ok(cwHost, 8443, "/20160918/vcns"), "another port")
	assert.False(t, ok(cwHost, 443, "/20160919/vcns"), "another base path")
	assert.False(t, ok(cwHost, 443, "/20160918x/vcns"), "a prefix that is not a path segment")
}

// TestAnUncertainCreateIsResolvedFromAnObservationTheEngineMade: the whole way through the relay's API with the substituted
// transport: the create is lost, the present state is read through the same engine, kept durably, and the resolution rests on it,
// also when the process has forgotten its own log.
func TestAnUncertainCreateIsResolvedFromAnObservationTheEngineMade(t *testing.T) {
	x := newCWCreate(t, true)
	d, sg := &cwDoer{err: io.ErrUnexpectedEOF}, &cwSigner{}
	require.NoError(t, x.useTheEngine(d, sg, "oci/controlled-write", true))
	x.documents(cwName)
	code, body := x.create()
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	approvalDigest := body["record"].(map[string]any)["approval_digest"].(string)

	// a listing without the marker of this create: read, kept, and not enough to resolve
	d.err, d.list = nil, `[{"display-name":"vcn-main"}]`
	code, obs := x.post("/v1/controlled-write/observe", map[string]any{"module_id": cwModule, "scope_id": cwScope, "logical_target": cwName})
	require.Equal(t, http.StatusOK, code, "%v", obs)
	ev, err := base64.StdEncoding.DecodeString(obs["evidence_base64"].(string))
	require.NoError(t, err)
	code, out := x.resolve(body, "EFFECTED", ev)
	assert.NotEqual(t, http.StatusOK, code, "%v", out)

	// a listing that carries it
	d.list = `[{"display-name":"vcn-main","options":{"marker":"` + approvalDigest + `"}}]`
	code, obs = x.post("/v1/controlled-write/observe", map[string]any{"module_id": cwModule, "scope_id": cwScope, "logical_target": cwName})
	require.Equal(t, http.StatusOK, code, "%v", obs)
	ev, err = base64.StdEncoding.DecodeString(obs["evidence_base64"].(string))
	require.NoError(t, err)
	digest := obs["interaction_digest"].(string)
	assert.True(t, controlledWriteFiles.heldHostRead(digest), "the read is a member of the host's authenticated log")
	// the process is restarted: the log is opened again from disk under the same key and still vouches for it
	reopened, err := hostrecordlog.Open(filepath.Join(controlledWriteFiles.packageDir, hostLogDir), bytes.Repeat([]byte{0x5a}, 32))
	require.NoError(t, err)
	controlledWriteFiles.hostlog = reopened
	code, out = x.resolve(body, "EFFECTED", ev)
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, true, out["resolved"])
	assert.NotEmpty(t, out["attempt_digest"])
	// three requests reached the transport: the lost create and the two reads
	assert.Len(t, d.seen, 3)
	assert.Equal(t, "GET", d.seen[1].Method)
	assert.Equal(t, cwScope, d.seen[1].URL.Query().Get("compartmentId"))
	assert.Equal(t, cwName, d.seen[1].URL.Query().Get("displayName"))
}

func TestAnObservationNeedsRetentionAScopeAndAnEngine(t *testing.T) {
	x := newCWCreate(t, true)
	d, sg := &cwDoer{list: `[]`}, &cwSigner{}
	require.NoError(t, x.useTheEngine(d, sg, "oci/controlled-write", true))
	obsReq := func(scope, name string) (int, map[string]any) {
		return x.post("/v1/controlled-write/observe", map[string]any{"module_id": cwModule, "scope_id": scope, "logical_target": name})
	}
	code, _ := obsReq("scope-other", cwName)
	assert.Equal(t, http.StatusForbidden, code, "a scope the create does not pin")
	code, _ = obsReq(cwScope, "a/b")
	assert.Equal(t, http.StatusBadRequest, code)
	code, _ = obsReq("", "")
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Empty(t, d.seen)
	// a record that is not the host's: nothing about its name or its file makes it so
	wf := controlledWriteFiles
	assert.False(t, wf.heldHostRead(cwHex([]byte("nothing"))))
	assert.False(t, wf.heldHostRead("sha256:../../etc/passwd"))
	assert.False(t, (*writeFiles)(nil).heldHostRead(cwHex([]byte("x"))))
	ev := listing(`[]`)
	rec, err := resolutionjudge.ReadRecord(ev)
	require.NoError(t, err)
	digest, err := hostsign.RecordDigest(rec)
	require.NoError(t, err)
	// files that hash to their names but are in no authenticated log
	raw, _ := json.Marshal(rec)
	require.NoError(t, os.MkdirAll(filepath.Join(wf.packageDir, hostLogDir), 0o700))
	require.NoError(t, os.WriteFile(recordFile(wf.packageDir, digest), raw, 0o600))
	grant, _ := cwAuthorizer(cwModule, rec.Intent.Operation, cabinet.EffectExternalRead)
	az, _ := json.Marshal(grant)
	require.NoError(t, os.WriteFile(authzFile(wf.packageDir, digest), az, 0o600))
	assert.False(t, wf.heldHostRead(digest), "a record file and its name are integrity, not origin")
	// the entry is appended: now it is the host's
	_, err = wf.hostlog.Append(digest, fileDigest(az))
	require.NoError(t, err)
	assert.True(t, wf.heldHostRead(digest))
	// but not when the record kept beside it was changed, the authorization is not the authenticated one, or it is not a read
	require.NoError(t, os.WriteFile(recordFile(wf.packageDir, digest), []byte(`{"interaction_id":"i-1"}`), 0o600))
	assert.False(t, wf.heldHostRead(digest), "a record file that does not hash to the digest")
	require.NoError(t, os.WriteFile(recordFile(wf.packageDir, digest), raw, 0o600))
	require.NoError(t, os.WriteFile(authzFile(wf.packageDir, digest), append(append([]byte{}, az...), ' '), 0o600))
	assert.False(t, wf.heldHostRead(digest), "an authorization other than the authenticated one")
	write := *grant
	write.Effect = cabinet.EffectExternalWrite
	waz, _ := json.Marshal(write)
	require.NoError(t, os.WriteFile(authzFile(wf.packageDir, digest), waz, 0o600))
	digest2 := cwHex([]byte("second"))
	rec2 := rec
	rec2.InteractionID = "i-2"
	d2, err := hostsign.RecordDigest(rec2)
	require.NoError(t, err)
	raw2, _ := json.Marshal(rec2)
	require.NoError(t, os.WriteFile(recordFile(wf.packageDir, d2), raw2, 0o600))
	require.NoError(t, os.WriteFile(authzFile(wf.packageDir, d2), waz, 0o600))
	_, err = wf.hostlog.Append(d2, fileDigest(waz))
	require.NoError(t, err)
	assert.False(t, wf.heldHostRead(d2), "authorised for a write, not for a read")
	_ = digest2
	// a grant of another operation than the record's, and another valid record under the digest's name
	other := *grant
	other.Operation = "list_other"
	oaz, _ := json.Marshal(other)
	rec3 := rec
	rec3.InteractionID = "i-3"
	d3, err := hostsign.RecordDigest(rec3)
	require.NoError(t, err)
	raw3, _ := json.Marshal(rec3)
	require.NoError(t, os.WriteFile(recordFile(wf.packageDir, d3), raw3, 0o600))
	require.NoError(t, os.WriteFile(authzFile(wf.packageDir, d3), oaz, 0o600))
	_, err = wf.hostlog.Append(d3, fileDigest(oaz))
	require.NoError(t, err)
	assert.False(t, wf.heldHostRead(d3), "a read authorised for another operation than the one it made")
	require.NoError(t, os.WriteFile(authzFile(wf.packageDir, d3), az, 0o600))
	_, err = wf.hostlog.Append(cwHex([]byte("fourth")), fileDigest(az))
	require.NoError(t, err)
	d4 := cwHex([]byte("fourth"))
	require.NoError(t, os.WriteFile(recordFile(wf.packageDir, d4), raw3, 0o600)) // a valid record, but not the one this digest names
	require.NoError(t, os.WriteFile(authzFile(wf.packageDir, d4), az, 0o600))
	assert.False(t, wf.heldHostRead(d4), "a record file that is another record")
	// a chain that does not verify vouches for nothing
	require.NoError(t, os.WriteFile(authzFile(wf.packageDir, digest), az, 0o600))
	assert.True(t, wf.heldHostRead(digest))
	chain := filepath.Join(wf.packageDir, hostLogDir, "chain.log")
	good, _ := os.ReadFile(chain)
	require.NoError(t, os.WriteFile(chain, good[:len(good)/2], 0o600))
	assert.False(t, wf.heldHostRead(digest), "a log that lost its tail decides nothing")
	require.NoError(t, os.WriteFile(chain, good, 0o600))
	// without an engine nothing is read
	unconfigured := newCWCreate(t, true)
	code, _ = unconfigured.post("/v1/controlled-write/observe", map[string]any{"module_id": cwModule, "scope_id": cwScope, "logical_target": cwName})
	assert.Equal(t, http.StatusServiceUnavailable, code)
}

func TestAProductionSenderNeedsRetention(t *testing.T) {
	x := newCWCreate(t, false)
	err := x.useTheEngine(&cwDoer{}, &cwSigner{}, "oci/controlled-write", true)
	require.Error(t, err)
	assert.ErrorContains(t, err, controlledWritePackageDirEnv)
}

func TestAProductionSenderNeedsTheRetentionPolicyToo(t *testing.T) {
	x := newCWCreate(t, true)
	t.Setenv(controlledWritePackagePolicyEnv, "")
	err := x.useTheEngine(&cwDoer{}, &cwSigner{}, "oci/controlled-write", true)
	require.Error(t, err)
	assert.ErrorContains(t, err, controlledWritePackagePolicyEnv)
}

// TestNoWriteAndNoObservationWithoutAnAdmittedModule: the module is a precondition of every provider operation of the controlled write.
func TestNoWriteAndNoObservationWithoutAnAdmittedModule(t *testing.T) {
	x := newCWCreate(t, true)
	d, sg := &cwDoer{list: `[]`}, &cwSigner{}
	require.NoError(t, x.useTheEngine(d, sg, "oci/controlled-write", true))
	x.documents(cwName)
	createWith := func(module any) (int, map[string]any) {
		return x.post("/v1/controlled-write/create", map[string]any{"module_id": module, "decision": json.RawMessage(x.decRaw), "approval": json.RawMessage(x.apRaw),
			"scs": json.RawMessage(x.scsRaw), "absence": json.RawMessage(x.absence), "module_input": map[string]any{"test_body_base64": base64.StdEncoding.EncodeToString(x.body)}})
	}
	observeWith := func(module any) (int, map[string]any) {
		return x.post("/v1/controlled-write/observe", map[string]any{"module_id": module, "scope_id": cwScope, "logical_target": cwName})
	}
	for name, module := range map[string]any{"none": "", "an unknown module": "mod-unknown", "an absent member": nil} {
		code, body := createWith(module)
		assert.Equal(t, http.StatusForbidden, code, name)
		assert.Contains(t, []string{"MODULE_REQUIRED", "MODULE_NOT_AUTHORIZED"}, errCode(body), name)
		code, body = observeWith(module)
		assert.Equal(t, http.StatusForbidden, code, name)
		assert.Contains(t, []string{"MODULE_REQUIRED", "MODULE_NOT_AUTHORIZED"}, errCode(body), name)
		code, body = x.post("/v1/controlled-write/execute", map[string]any{"module_id": module, "decision": map[string]any{}, "approval": nil, "scs": map[string]any{},
			"observed": map[string]any{}, "request": map[string]any{}})
		assert.Equal(t, http.StatusForbidden, code, name)
		assert.Contains(t, []string{"MODULE_REQUIRED", "MODULE_NOT_AUTHORIZED"}, errCode(body), name)
	}
	assert.Empty(t, d.seen, "nothing reached the transport")
	st, reserved := controlledWriteLedger.State(cwHex([]byte("nothing")))
	_ = st
	assert.False(t, reserved)
	// an authority that admits everything still cannot admit a request that names no module
	controlledWriteAuthorizer = func(string, string, string) (*cabinet.OperationGrant, error) { return &cabinet.OperationGrant{}, nil }
	code, body := createWith("")
	assert.Equal(t, http.StatusForbidden, code)
	assert.Equal(t, "MODULE_REQUIRED", errCode(body))
	// the cabinet's refusal keeps its closed code
	controlledWriteAuthorizer = func(string, string, string) (*cabinet.OperationGrant, error) {
		return nil, &cabinet.ProfileGateError{Phase: cabinet.RejectionPhasePolicy, Code: cabinet.CodeEffectNotAuthorized, Detail: "no"}
	}
	code, body = createWith(cwModule)
	assert.Equal(t, http.StatusForbidden, code)
	assert.Equal(t, cabinet.CodeEffectNotAuthorized, errCode(body))
	// a relay that wired no authority authorises nothing
	controlledWriteAuthorizer = nil
	code, body = createWith(cwModule)
	assert.Equal(t, http.StatusServiceUnavailable, code)
	assert.Equal(t, "MODULE_AUTHORITY_UNAVAILABLE", errCode(body))
	code, _ = observeWith(cwModule)
	assert.Equal(t, http.StatusServiceUnavailable, code)
	assert.Empty(t, d.seen)
	// with the module admitted, the grant is named in the answer and kept in the attempt record
	controlledWriteAuthorizer = cwAuthorizer
	d.err = io.ErrUnexpectedEOF
	code, body = createWith(cwModule)
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	g := body["module"].(map[string]any)
	assert.Equal(t, cwModule, g["ModuleID"])
	assert.Equal(t, "create-synthetic", g["Operation"])
	assert.Equal(t, "external-write", g["Effect"])
	attempt, err := os.ReadFile(filepath.Join(body["attempt"].(map[string]any)["path"].(string), "attempt.json"))
	require.NoError(t, err)
	assert.Contains(t, string(attempt), `"module":{"ModuleID":"mod-1"`)
	// the observation is authorised as a read of the pinned list operation
	d.err = nil
	code, body = observeWith(cwModule)
	require.Equal(t, http.StatusOK, code, "%v", body)
	g = body["module"].(map[string]any)
	assert.Equal(t, "list-things", g["Operation"])
	assert.Equal(t, "external-read", g["Effect"])
}

func TestTheLogKeyIsRequiredWithRetention(t *testing.T) {
	x := newCWCreate(t, true)
	t.Setenv(controlledWriteLogKeyEnv, "")
	closeControlledWrite()
	assert.ErrorContains(t, loadControlledWrite(logrus.New(), func() time.Time { return x.w.Now }), "is required")
	x.write("short.key", []byte("short"))
	t.Setenv(controlledWriteLogKeyEnv, filepath.Join(x.dir, "short.key"))
	assert.ErrorContains(t, loadControlledWrite(logrus.New(), func() time.Time { return x.w.Now }), "host record log")
	t.Setenv(controlledWriteLogKeyEnv, filepath.Join(x.dir, "missing.key"))
	assert.Error(t, loadControlledWrite(logrus.New(), func() time.Time { return x.w.Now }))
}
