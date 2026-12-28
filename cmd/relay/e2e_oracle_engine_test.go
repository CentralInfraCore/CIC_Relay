package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
)

// These tests run the whole write path with nothing substituted but the provider's transport and the key: the real WASM module's
// proposal through the cabinet, the controller, the ledger, the relay's own sign+send engine (policy, egress, signing profile, record
// log) and a stub doer standing for the provider. What reaches the doer is what the engine signed and sent.

// vcnEnginePolicy is the operator's send policy of the VCN writes: the create on the collection, the update on one VCN, both bound
// to the binding digest the Decision names.
func vcnEnginePolicy() hostsign.Policy {
	return hostsign.Policy{
		Hosts: []string{cwHost},
		Operations: map[string]hostsign.OperationPolicy{
			"create_vcn": {Methods: []string{"POST"}, PathTemplate: "/20160918/vcns", Collection: true},
			"update_vcn": {Methods: []string{"PUT"}, PathTemplate: "/20160918/vcns/{resource_id}"},
			// the host's own read of the object: the state before an update, and the state after it
			"observe": {Methods: []string{"GET"}, PathTemplate: "/20160918/vcns/{resource_id}", RetainResponse: true},
		},
		Bindings:                map[string]string{vcnNameOf(): cwBind, vcnID: cwBind},
		ResponseHeaderAllowlist: []string{"date", "etag", "opc-request-id"},
		Limits:                  hostsign.Limits{TimeoutMS: 2000, MaxRequestBytes: 4096, MaxResponseBytes: 4096},
		RecordVersion:           hostsign.RecordFormHeaders, RecordWriteLink: true, RecordResponseHeaders: []string{"opc-next-page", "etag"},
	}
}

// engineFlow is a VCN flow whose sender is the relay's engine over a stub doer.
type engineFlow struct {
	*vcnFlow
	d  *cwDoer
	sg *cwSigner
}

func newEngineFlow(t *testing.T) *engineFlow {
	t.Helper()
	f := newVCNUpdateFlow(t)
	e := &engineFlow{vcnFlow: f, d: &cwDoer{}, sg: &cwSigner{}}
	require.NoError(t, f.useTheEnginePolicy(e.d, e.sg, "oci/controlled-write", true, vcnEnginePolicy(), "/20160918", vcnCompartment))
	return e
}

// restart is a restart of the relay: the controller, the ledger and the engine are built again from the files on disk.
func (e *engineFlow) restart(t *testing.T) {
	t.Helper()
	closeControlledWrite()
	controlledWriteSender = nil
	require.NoError(t, loadControlledWrite(logrus.New(), func() time.Time { return e.w.Now }))
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// engineRecords is the host's own interaction records of the engine of the controlled write.
func engineRecords(t *testing.T) []hostsign.Record {
	t.Helper()
	require.NotNil(t, controlledWriteObserver, "the sender of the controlled write is the engine's")
	return controlledWriteObserver.Engine.Log().Records()
}

// What the engine signed and sent is what the host derived: the same method, path and bytes, the body digest the signature covers,
// and one interaction record that the evidence package names.
func TestAVCNCreateIsSignedAndSentAsTheHostDerivedIt(t *testing.T) {
	e := newEngineFlow(t)
	e.documents()
	code, body := e.create(t, e.moduleInput(t, e.approval))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	require.Len(t, e.d.seen, 1, "one request reached the transport")
	got := e.d.seen[0]
	pkg := body["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	derived, err := os.ReadFile(pkg["path"].(string) + "/sent_body.bin")
	require.NoError(t, err)

	assert.Equal(t, "POST", got.Method)
	assert.Equal(t, "/20160918/vcns", got.URL.Path)
	assert.Equal(t, cwHost, got.URL.Host)
	assert.Equal(t, string(derived), e.d.bodies[0], "the bytes sent are the bytes the host derived")
	assert.Contains(t, e.d.bodies[0], `"cic_approval":"`+e.approval+`"`)
	assert.Empty(t, got.Header.Get("If-Match"), "a create is conditional on nothing")
	// what the key was asked to sign names the same request
	require.Len(t, e.sg.signed, 1)
	s := e.sg.signed[0]
	assert.Contains(t, s, "(request-target): post /20160918/vcns")
	assert.Contains(t, s, "host: "+cwHost)
	sum := sha256.Sum256(derived)
	assert.Contains(t, s, "x-content-sha256: "+base64.StdEncoding.EncodeToString(sum[:]), "the signature covers the derived body")
	assert.Contains(t, got.Header.Get("Authorization"), `headers="(request-target) host date x-content-sha256 content-type content-length"`)

	// the package names the host's own record of exactly this send
	recs := engineRecords(t)
	require.Len(t, recs, 1)
	dg, err := hostsign.RecordDigest(recs[0])
	require.NoError(t, err)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	assert.Equal(t, dg, facts.InteractionDigest)
	assert.Equal(t, "POST", recs[0].Method)
	assert.Equal(t, cwHost, recs[0].Host)
	assert.Equal(t, sha([]byte("/20160918/vcns")), strings.TrimPrefix(recs[0].PathSHA256, "sha256:"))
	require.NotNil(t, recs[0].RequestBodySHA256)
	assert.Equal(t, sha(derived), strings.TrimPrefix(*recs[0].RequestBodySHA256, "sha256:"))
	assert.Equal(t, 201, facts.Status)

	// the consumed Approval is not executed again
	code, _ = e.create(t, e.moduleInput(t, e.approval))
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, e.d.seen, 1)
	assert.Len(t, engineRecords(t), 1)
}

// The update is conditional on the state the Decision was made on: If-Match reaches the provider, the body is the changed field
// alone, and the package that follows names the interaction record of this very send.
func TestAVCNUpdateIsSignedAndSentAsTheHostDerivedIt(t *testing.T) {
	e := newEngineFlow(t)
	d := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(d, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	require.Len(t, e.d.seen, 1)
	got := e.d.seen[0]
	assert.Equal(t, "PUT", got.Method)
	assert.Equal(t, "/20160918/vcns/"+vcnID, got.URL.Path)
	assert.Equal(t, vcnEtagBefore, got.Header.Get("If-Match"), "the etag the Decision names, nothing else")
	assert.JSONEq(t, `{"displayName":"renamed-vcn"}`, e.d.bodies[0])
	require.Len(t, e.sg.signed, 1)
	s := e.sg.signed[0]
	assert.Contains(t, s, "(request-target): put /20160918/vcns/"+vcnID)
	sum := sha256.Sum256([]byte(e.d.bodies[0]))
	assert.Contains(t, s, "x-content-sha256: "+base64.StdEncoding.EncodeToString(sum[:]))
	// measured, and an acceptance point: the signing profile does not cover If-Match, so the condition is the host's to keep, not the signature's
	assert.NotContains(t, strings.ToLower(s), "if-match")
	assert.NotContains(t, got.Header.Get("Authorization"), "if-match")

	rec := body["record"].(map[string]any)
	recs := engineRecords(t)
	require.Len(t, recs, 1)
	dg, err := hostsign.RecordDigest(recs[0])
	require.NoError(t, err)
	assert.Equal(t, dg, rec["interaction_digest"], "the controller's proof record names the engine's record")

	// the state after is the host's own read of the object after the write
	after, afterEtag := e.hostReadAfter(t, afterProviderBody(vcnRenamed), "etag-after-1")
	code, ev := e.evidence(rec["approval_digest"].(string), after, afterEtag)
	require.Equal(t, http.StatusOK, code, "%v", ev)
	pkg := ev["package"].(map[string]any)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindUpdate, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	assert.Equal(t, dg, facts.InteractionDigest, "the package is tied to the host's record of this send")

	// a second execution of the same Approval reaches nothing: the write and the host's read after it are all the provider saw
	code, _ = e.update(d, e.updateInput(t, vcnRenamed))
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, e.d.seen, 2)
	assert.Len(t, engineRecords(t), 2)
}

// An update whose condition is not the Decision's, or whose state is not the observed one, is refused before the key is used.
func TestAnUpdateAgainstAnotherStateReachesNeitherTheKeyNorTheTransport(t *testing.T) {
	e := newEngineFlow(t)
	d := e.updateDocuments(t, renameChange(vcnRenamed))
	// the module's If-Match is another etag than the Decision's
	code, body := e.update(d, e.updateInputRev(t, vcnRenamed, "etag-moved-on"))
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	assert.Empty(t, e.d.seen)
	assert.Empty(t, e.sg.signed)
	// positive control: with the Decision's etag the same documents go through
	code, body = e.update(d, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	assert.Len(t, e.d.seen, 1)
	assert.Len(t, e.sg.signed, 1, "only the positive control used the key")
}

// A lost answer leaves the write UNCERTAIN, and that is durable: after a restart the same Approval, and any other Approval for the
// same object, reach nothing.
func TestALostAnswerBlocksTheObjectAcrossARestart(t *testing.T) {
	t.Run("update", func(t *testing.T) {
		e := newEngineFlow(t)
		e.d.err = io.ErrUnexpectedEOF
		d := e.updateDocuments(t, renameChange(vcnRenamed))
		code, body := e.update(d, e.updateInput(t, vcnRenamed))
		assert.Equal(t, http.StatusAccepted, code, "%v", body)
		assert.Equal(t, "UNCERTAIN", body["state"])
		require.Len(t, e.d.seen, 1)
		ad := body["record"].(map[string]any)["approval_digest"].(string)
		att := body["attempt"].(map[string]any)
		require.Equal(t, true, att["written"], "%v", att)
		e.d.err = nil
		e.restart(t)
		st, _ := controlledWriteLedger.State(ad)
		assert.Equal(t, approvalledger.StateUncertain, st, "the ledger remembers across the restart")
		// the same Approval
		code, _ = e.update(d, e.updateInput(t, vcnRenamed))
		assert.NotEqual(t, http.StatusOK, code)
		// another Approval for the same object
		d2 := e.updateDocuments(t, renameChange("another-rename"))
		code, body = e.update(d2, e.updateInput(t, "another-rename"))
		assert.NotEqual(t, http.StatusOK, code, "%v", body)
		assert.Len(t, e.d.seen, 1, "nothing more was sent")
		assert.Len(t, e.sg.signed, 1, "and the key was not used again")
		// an uncertain update has no package
		code, ev := e.evidence(ad, e.afterTheUpdate(t), "etag-after")
		assert.Equal(t, http.StatusConflict, code, "%v", ev)
	})
	t.Run("create", func(t *testing.T) {
		e := newEngineFlow(t)
		e.d.err = io.ErrUnexpectedEOF
		e.documents()
		input := e.moduleInput(t, e.approval)
		code, body := e.create(t, input)
		assert.Equal(t, http.StatusAccepted, code, "%v", body)
		assert.Equal(t, "UNCERTAIN", body["state"])
		e.d.err = nil
		e.restart(t)
		code, _ = e.create(t, input)
		assert.NotEqual(t, http.StatusOK, code)
		assert.Len(t, e.d.seen, 1)
		assert.Len(t, e.sg.signed, 1)
	})
}

// The transport sees only what the engine admits: a request outside the pinned host is never made, whatever the controller handed it.
func TestTheEngineRefusesWhatTheOperatorsPolicyDoesNotName(t *testing.T) {
	e := newEngineFlow(t)
	pol := vcnEnginePolicy()
	delete(pol.Operations, "update_vcn")
	require.NoError(t, e.useTheEnginePolicy(e.d, e.sg, "oci/controlled-write", true, pol, "/20160918", vcnCompartment))
	d := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(d, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "REFUSED", body["state"], "the engine's refusal before the transport is a refusal, not an uncertain write")
	assert.Equal(t, "POLICY_TARGET", body["reason"])
	assert.Empty(t, e.d.seen, "an operation the policy does not name reaches no transport")
	assert.Empty(t, e.sg.signed)
}

// The module's own checks that a proposal's operation is of the wanted role are shadowed by the plan's digests (the module test suite
// has the mutants that survive for that reason). On the integrated path the same inputs are refused before the key or the transport:
// an update proposed from the plan of a create, and a create proposed from the plan of an update.
func TestAProposalFromThePlanOfTheOtherWriteReachesNeitherKeyNorTransport(t *testing.T) {
	e := newEngineFlow(t)
	d := e.updateDocuments(t, renameChange(vcnRenamed))
	// the plan of a create (no resource, no revision), the binding of an update
	create := e.moduleInput(t, e.approval)
	var m map[string]any
	require.NoError(t, json.Unmarshal(create, &m))
	m["binding"].(map[string]any)["resource_id"], m["binding"].(map[string]any)["revision"] = vcnID, vcnEtagBefore
	bad, _ := json.Marshal(m)
	code, body := e.update(d, bad)
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	// the plan of an update, the binding of a create
	up := e.updateInput(t, vcnRenamed)
	require.NoError(t, json.Unmarshal(up, &m))
	m["binding"].(map[string]any)["resource_id"], m["binding"].(map[string]any)["revision"] = "", ""
	bad, _ = json.Marshal(m)
	e.documents()
	code, body = e.create(t, bad)
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	assert.Empty(t, e.d.seen)
	assert.Empty(t, e.sg.signed)
}

// The attempt record is read back only when it is the attempt of the Approval it is filed under, in every place that says so.
func TestAnAttemptRecordThatNamesAnotherApprovalIsNotUsed(t *testing.T) {
	e := newEngineFlow(t)
	d := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(d, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	ad := body["record"].(map[string]any)["approval_digest"].(string)
	p := body["attempt"].(map[string]any)["path"].(string) + "/attempt.json"
	raw, err := os.ReadFile(p)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(raw, &doc))
	doc["record"].(map[string]any)["approval_digest"] = "sha256:" + strings.Repeat("0", 64)
	forged, _ := json.Marshal(doc)
	require.NoError(t, os.WriteFile(p, forged, 0o600))
	after := vcnBefore()
	after["name"] = vcnRenamed
	code, ev := e.evidence(ad, after, "etag-after-1")
	assert.Equal(t, http.StatusConflict, code, "%v", ev)
	assert.Equal(t, "ATTEMPT_EVIDENCE_MISSING", errCode(ev))
}

// A denial that the engine raises AFTER it handed the request to the transport (the transport refusing the destination address) is not
// proof that nothing was sent: the write is UNCERTAIN and blocks the object, not a refusal that frees it.
func TestADenialAfterTheTransportWasReachedIsStillUncertain(t *testing.T) {
	e := newEngineFlow(t)
	e.d.err = hostsign.ErrEgressBlockedAddr
	d := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(d, e.updateInput(t, vcnRenamed))
	assert.Equal(t, http.StatusAccepted, code, "%v", body)
	assert.Equal(t, "UNCERTAIN", body["state"])
	require.Len(t, e.d.seen, 1)
	e.d.err = nil
	d2 := e.updateDocuments(t, renameChange("another-rename"))
	code, _ = e.update(d2, e.updateInput(t, "another-rename"))
	assert.NotEqual(t, http.StatusOK, code, "the object stays blocked")
	assert.Len(t, e.d.seen, 1)
}
