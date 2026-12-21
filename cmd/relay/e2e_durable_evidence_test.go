package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
)

// These tests run the durable retention of the host's own interactions the whole way: the real WASM module, the controller, the ledger,
// the relay's sign+send engine, the host's authenticated record log and a stub doer standing for the provider. The provider is synthetic.
// A host that received an answer keeps its record of the request before the controller sees anything; after a restart the record, its
// origin (membership of the host's authenticated log, under an authorization), its integrity and its link to the Decision, the Approval and
// the attempt are asked again from the files, and nothing is sent a second time.

// lossySender hands the request to the host's sender, which keeps its record, and then loses the answer: the controller gets an error, as
// if the answer had been lost between the host and the controller.
type lossySender struct {
	inner controlledwrite.Sender
	sent  int
}

// Send implements controlledwrite.Sender.
func (l *lossySender) Send(ctx context.Context, req controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
	l.sent++
	if _, err := l.inner.Send(ctx, req); err != nil {
		return controlledwrite.SendResult{}, err
	}
	return controlledwrite.SendResult{}, errors.New("the answer was lost between the host and the controller")
}

// losingTheAnswers makes the next start of the controller lose every answer the host receives; the returned counter is the sender's.
func losingTheAnswers(t *testing.T) **lossySender {
	t.Helper()
	var l *lossySender
	controlledWriteSenderTap = func(s controlledwrite.Sender) controlledwrite.Sender { l = &lossySender{inner: s}; return l }
	t.Cleanup(func() { controlledWriteSenderTap = nil })
	return &l
}

// requestEvidence asks the relay for the record the host kept of the write an Approval authorised.
func (e *engineFlow) requestEvidence(ad string) (int, map[string]any) {
	return e.post("/v1/controlled-write/request-evidence", map[string]any{"approval_digest": ad})
}

// uncertainByLostAnswer makes a delete the provider accepted (202) whose answer the controller never got, and restarts the relay.
func (e *engineFlow) uncertainByLostAnswer(t *testing.T, status int) (deleteDocs, string, **lossySender) {
	t.Helper()
	marker := e.created(t)
	e.d.writeStatus = status
	lost := losingTheAnswers(t)
	e.restart(t)
	d := e.deleteDocuments(t, marker, nil)
	code, body := e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	require.Equal(t, "UNCERTAIN", body["state"])
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	require.Equal(t, approvalledger.StateUncertain, st)
	return d, marker, lost
}

// The host received the provider's answer and kept it; the controller did not get it. After a restart, with the engine's memory gone, the
// kept record is read back, resolves the delete under a proper Approval, and the delete is closed on the host's own later read.
func TestAnAnswerOnlyTheHostGotIsKeptAndResolvesAfterARestart(t *testing.T) {
	e := newEngineDeleteFlow(t)
	d, _, lost := e.uncertainByLostAnswer(t, 202)
	assert.Equal(t, 1, (*lost).sent)
	sent := len(e.d.seen)
	require.Equal(t, 2, sent, "the create and the delete reached the provider, once each")
	digest, ok := controlledWriteFiles.writeRecordOf(d.approvalDigest)
	require.True(t, ok, "the host kept its record of the delete before the controller saw anything")
	before, ok := controlledWriteFiles.heldHostWrite(digest)
	require.True(t, ok)
	require.NotNil(t, before.Status)
	assert.Equal(t, 202, *before.Status)

	// a restart: the controller, the ledger and the engine are built again; the engine's memory of the interaction is gone
	controlledWriteSenderTap = nil
	e.restart(t)
	assert.Empty(t, engineRecords(t), "the engine remembers nothing")
	assert.Len(t, e.d.seen, sent, "a restart sends nothing")
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateUncertain, st)

	// the record is asked for again: its origin, integrity and link are what the host's authenticated retention says
	code, ev := e.requestEvidence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", ev)
	assert.Equal(t, digest, ev["record_digest"])
	rec := ev["record"].(map[string]any)
	assert.Equal(t, "DELETE", rec["method"])
	assert.EqualValues(t, 202, rec["status"])
	assert.Equal(t, d.approvalDigest, rec["intent"].(map[string]any)["approval_digest"], "linked to the Approval that authorised it")
	evBytes, err := base64.StdEncoding.DecodeString(ev["delete_request_evidence_base64"].(string))
	require.NoError(t, err)

	// resolution under an Approval of its own
	code, out := e.post("/v1/controlled-write/resolve", e.resolveDeleteWith(t, d, "EFFECTED", evBytes, "k"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	st, _ = controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateResolved, st, "accepted: the object is not yet shown gone, the name is held")
	e.documents()
	code, _ = e.create(t, e.moduleInput(t, e.approval))
	assert.NotEqual(t, http.StatusOK, code)

	// the absence, read by the restarted host after the request, and the closing
	e.d.list = vcnListing("TERMINATED")
	code, o := e.absence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", o)
	assert.Equal(t, "ABSENT_CONFIRMED", o["class"], "%v", o["class_detail"])
	readDigest := o["interaction_digest"].(string)
	read, ok := controlledWriteFiles.heldRecord(readDigest, "external-read")
	require.True(t, ok)
	assert.Greater(t, read.Seq, before.Seq, "the numbering continues across the restart: the read is after the request")
	evAbs, err := base64.StdEncoding.DecodeString(o["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/close", e.closing(t, d, evAbs, o["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	pkg := out["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)

	// the package verifies offline with no key: the policy names none, and no package file carries any
	res, facts := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.Equal(t, digest, facts.InteractionDigest, "the package names the interaction the host kept")
	assert.NotEmpty(t, facts.ResolveApproval)
	key := bytes.Repeat([]byte{0x5a}, 32)
	require.NoError(t, filepath.WalkDir(pkg["path"].(string), func(p string, de os.DirEntry, err error) error {
		if err != nil || de.IsDir() {
			return err
		}
		b, rerr := os.ReadFile(p)
		require.NoError(t, rerr)
		assert.False(t, bytes.Contains(b, key), "%s carries the log key", p)
		assert.False(t, bytes.Contains(b, []byte(strings.Repeat("Wl", 16))), "%s carries the encoded key", p)
		return nil
	}))
	st, _ = controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateReleased, st)
	assert.Len(t, e.d.seen, sent+1, "only the host's own absence read was sent after the restart")
}

// Create, update and delete are kept by one mechanism: the same files, the same log, the same authorization check.
func TestCreateUpdateAndDeleteAreKeptByOneMechanism(t *testing.T) {
	e := newEngineDeleteFlow(t)
	e.documents()
	code, body := e.create(t, e.moduleInput(t, e.approval))
	require.Equal(t, http.StatusOK, code, "%v", body)
	createApproval := body["record"].(map[string]any)["approval_digest"].(string)
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body = e.update(u, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	updateApproval := body["record"].(map[string]any)["approval_digest"].(string)
	e.d.writeStatus = 202
	marker := createApproval
	dd := e.deleteDocuments(t, marker, nil)
	code, body = e.deleteVCN(dd, e.deleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusOK, code, "%v", body)
	wf := controlledWriteFiles
	ops := map[string]string{}
	for name, ad := range map[string]string{"create": createApproval, "update": updateApproval, "delete": dd.approvalDigest} {
		dg, ok := wf.writeRecordOf(ad)
		require.True(t, ok, name)
		r, ok := wf.heldHostWrite(dg)
		require.True(t, ok, name)
		ops[name] = r.Intent.Operation
		require.NotNil(t, r.Intent.ApprovalDigest)
		assert.Equal(t, ad, *r.Intent.ApprovalDigest, "%s: linked to its own Approval", name)
		_, err := os.Stat(recordFile(wf.packageDir, dg))
		assert.NoError(t, err, name)
		_, err = os.Stat(authzFile(wf.packageDir, dg))
		assert.NoError(t, err, name)
	}
	assert.Len(t, ops, 3)
	assert.NotEqual(t, ops["create"], ops["update"])
	assert.NotEqual(t, ops["update"], ops["delete"])
	// one entry each in the one log
	for _, ad := range []string{createApproval, updateApproval, dd.approvalDigest} {
		dg, _ := wf.writeRecordOf(ad)
		_, member, err := wf.hostlog.Member(dg)
		require.NoError(t, err)
		assert.True(t, member)
	}
	// the numbering is the host's: strictly increasing across the three writes
	var seqs []int
	for _, ad := range []string{createApproval, updateApproval, dd.approvalDigest} {
		dg, _ := wf.writeRecordOf(ad)
		r, _ := wf.heldHostWrite(dg)
		seqs = append(seqs, r.Seq)
	}
	assert.Less(t, seqs[0], seqs[1])
	assert.Less(t, seqs[1], seqs[2])
}

// What is not intact, not the host's, or not linked is not evidence: a record file changed after it was kept, a missing record, a missing
// index, a log whose chain does not verify, and the record of another request each leave the delete blocked.
func TestAKeptRecordThatIsNotIntactIsNoEvidence(t *testing.T) {
	cases := map[string]func(t *testing.T, wf *writeFiles, digest, ad string){
		"a record file changed after it was kept": func(t *testing.T, wf *writeFiles, digest, ad string) {
			p := recordFile(wf.packageDir, digest)
			b, err := os.ReadFile(p)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(p, bytes.Replace(b, []byte(`"status":202`), []byte(`"status":204`), 1), 0o600))
		},
		"a record file that is gone": func(t *testing.T, wf *writeFiles, digest, ad string) {
			require.NoError(t, os.Remove(recordFile(wf.packageDir, digest)))
		},
		"an authorization that is gone": func(t *testing.T, wf *writeFiles, digest, ad string) {
			require.NoError(t, os.Remove(authzFile(wf.packageDir, digest)))
		},
		"an authorization that is not the one the entry authenticates": func(t *testing.T, wf *writeFiles, digest, ad string) {
			require.NoError(t, os.WriteFile(authzFile(wf.packageDir, digest), []byte(`{"ModuleID":"m","Operation":"delete_vcn","Effect":"external-write"}`), 0o600))
		},
		"an index that is gone": func(t *testing.T, wf *writeFiles, digest, ad string) {
			require.NoError(t, os.Remove(writeIndexFile(wf.packageDir, ad)))
		},
		"an index that names another record": func(t *testing.T, wf *writeFiles, digest, ad string) {
			require.NoError(t, os.WriteFile(writeIndexFile(wf.packageDir, ad), []byte("sha256:"+strings.Repeat("0", 64)), 0o600))
		},
	}
	for name, mut := range cases {
		e := newEngineDeleteFlow(t)
		d, _, _ := e.uncertainByLostAnswer(t, 202)
		digest, ok := controlledWriteFiles.writeRecordOf(d.approvalDigest)
		require.True(t, ok, name)
		controlledWriteSenderTap = nil
		e.restart(t)
		mut(t, controlledWriteFiles, digest, d.approvalDigest)
		code, ev := e.requestEvidence(d.approvalDigest)
		assert.Equal(t, http.StatusNotFound, code, "%s: %v", name, ev)
		// what is not held is not known, however the judge is asked
		if !strings.Contains(name, "index") { // an index only says which record belongs to which Approval; the record itself is still held
			assert.False(t, knownHostWrite(digest), name)
		}
		st, _ := controlledWriteLedger.State(d.approvalDigest)
		assert.Equal(t, approvalledger.StateUncertain, st, name)
	}
}

// A chain of the host's log that does not verify stops the relay at start: nothing is decided on a log that cannot vouch for itself.
func TestAHostLogThatDoesNotVerifyStopsTheRestart(t *testing.T) {
	e := newEngineDeleteFlow(t)
	_, _, _ = e.uncertainByLostAnswer(t, 202)
	chain := filepath.Join(controlledWriteFiles.packageDir, hostLogDir, "chain.log")
	b, err := os.ReadFile(chain)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(chain, bytes.Replace(b, []byte(`"digest":"sha256:`), []byte(`"digest":"sha256:0`), 1), 0o600))
	closeControlledWrite()
	controlledWriteSender, controlledWriteSenderTap = nil, nil
	assert.Error(t, loadControlledWrite(logrus.New(), func() time.Time { return e.w.Now }), "a chain that does not verify is not repaired")
}

// The record of another request, however genuinely kept, is not evidence of this one.
func TestTheRecordOfAnotherRequestResolvesNothing(t *testing.T) {
	e := newEngineDeleteFlow(t)
	d, _, _ := e.uncertainByLostAnswer(t, 202)
	// another delete, made under another Approval, whose record is kept too
	controlledWriteSenderTap = nil
	e.restart(t)
	digest, ok := controlledWriteFiles.writeRecordOf(d.approvalDigest)
	require.True(t, ok)
	rec, ok := controlledWriteFiles.heldHostWrite(digest)
	require.True(t, ok)
	moved := rec
	x := "sha256:" + strings.Repeat("1", 64)
	moved.Intent.ApprovalDigest = &x
	code, out := e.post("/v1/controlled-write/resolve", e.resolveDeleteBody(t, d, "EFFECTED", moved, "m"))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateUncertain, st)
}

// A host that got no answer keeps only that: the request was made and no answer came. It decides nothing, nothing is sent again, and the
// delete stays UNCERTAIN, blocked.
func TestARequestThatGotNoAnswerIsKeptAsSuchAndDecidesNothing(t *testing.T) {
	e := newEngineDeleteFlow(t)
	marker := e.created(t)
	d := e.deleteDocuments(t, marker, nil)
	e.d.err = io.ErrUnexpectedEOF
	code, body := e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	assert.Equal(t, "UNCERTAIN", body["state"])
	sent := len(e.d.seen)
	e.d.err = nil
	e.restart(t)
	code, ev := e.requestEvidence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", ev)
	assert.Nil(t, ev["record"].(map[string]any)["status"], "no answer is claimed")
	evBytes, err := base64.StdEncoding.DecodeString(ev["delete_request_evidence_base64"].(string))
	require.NoError(t, err)
	for i, outcome := range []string{"EFFECTED", "NOT_EFFECTED"} {
		code, out := e.post("/v1/controlled-write/resolve", e.resolveDeleteWith(t, d, outcome, evBytes, string(rune('a'+i))))
		assert.NotEqual(t, http.StatusOK, code, "%v", out)
	}
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateUncertain, st)
	d2 := e.deleteDocuments(t, marker, nil)
	code, _ = e.deleteVCN(d2, e.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, e.d.seen, sent, "nothing was sent again")
}

// The host got the answer but could not keep it: the write is UNCERTAIN, not claimed, and nothing is sent again.
func TestAnAnswerThatCannotBeKeptLeavesTheWriteUncertain(t *testing.T) {
	e := newEngineDeleteFlow(t)
	marker := e.created(t)
	e.d.writeStatus = 202
	// the retention directory becomes unusable: a file stands where the directory of the host's records was
	hl := filepath.Join(controlledWriteFiles.packageDir, hostLogDir)
	moved := hl + ".moved"
	require.NoError(t, os.Rename(hl, moved))
	require.NoError(t, os.WriteFile(hl, []byte("x"), 0o600))
	d := e.deleteDocuments(t, marker, nil)
	code, body := e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	assert.Equal(t, "UNCERTAIN", body["state"], "the answer was received but is not kept: it is not claimed")
	sent := len(e.d.seen)
	assert.Equal(t, 2, sent, "the delete reached the provider once")
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateUncertain, st)
	d2 := e.deleteDocuments(t, marker, nil)
	code, _ = e.deleteVCN(d2, e.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, e.d.seen, sent, "no automatic resend, and no second Approval is accepted for the blocked object")
}

// A status the operation does not pin as an acceptance or a refusal decides nothing, whatever its class: the delete stays UNCERTAIN even
// when the host kept the answer.
func TestAnAnswerTheOperationDoesNotPinDecidesNothing(t *testing.T) {
	for _, status := range []int{200, 404, 400} {
		e := newEngineDeleteFlow(t)
		marker := e.created(t)
		e.d.writeStatus = status
		d := e.deleteDocuments(t, marker, nil)
		code, body := e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
		require.Equal(t, http.StatusAccepted, code, "%d: %v", status, body)
		assert.Equal(t, "UNCERTAIN", body["state"], "%d", status)
		code, ev := e.requestEvidence(d.approvalDigest)
		require.Equal(t, http.StatusOK, code, "%v", ev)
		evBytes, err := base64.StdEncoding.DecodeString(ev["delete_request_evidence_base64"].(string))
		require.NoError(t, err)
		for i, outcome := range []string{"EFFECTED", "NOT_EFFECTED"} {
			code, out := e.post("/v1/controlled-write/resolve", e.resolveDeleteWith(t, d, outcome, evBytes, string(rune('a'+i))))
			assert.NotEqual(t, http.StatusOK, code, "%d %s: %v", status, outcome, out)
		}
		st, _ := controlledWriteLedger.State(d.approvalDigest)
		assert.Equal(t, approvalledger.StateUncertain, st, "%d", status)
	}
}

// A provider that refuses with a status the operation pins as a refusal leaves a delete that is COMPLETED, not UNCERTAIN: the object
// stays and the name stays, and nothing needs resolving.
func TestAPinnedRefusalIsACompletedDeleteNotAnUncertainOne(t *testing.T) {
	e := newEngineDeleteFlow(t)
	marker := e.created(t)
	e.d.writeStatus = 412
	d := e.deleteDocuments(t, marker, nil)
	code, body := e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	assert.Equal(t, true, body["conflict"])
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateCompleted, st)
}

// The host keeps a record only under the authorization it was made under, only the record the digest names, and only a write that carries
// the link to its Approval; and a record kept under a read's grant is a read, never a write, however it is asked for.
func TestTheHostKeepsOnlyWhatItCanVouchFor(t *testing.T) {
	e := newEngineDeleteFlow(t)
	marker := e.created(t)
	wf := controlledWriteFiles
	createDigest, ok := wf.writeRecordOf(marker)
	require.True(t, ok)
	rec, ok := wf.heldHostWrite(createDigest)
	require.True(t, ok)
	fresh := rec
	fresh.Seq = 500
	freshDigest, err := hostsign.RecordDigest(fresh)
	require.NoError(t, err)
	assert.Error(t, wf.keepRecord(fresh, freshDigest, nil), "no authorization, no record")
	_, member, err := wf.hostlog.Member(freshDigest)
	require.NoError(t, err)
	assert.False(t, member, "and no entry")
	other := fresh
	other.Method = "PUT"
	assert.Error(t, wf.keepRecord(other, freshDigest, &cabinet.OperationGrant{ModuleID: "m", Operation: rec.Intent.Operation, Effect: cabinet.EffectExternalWrite}), "not the record the digest names")
	_, member, err = wf.hostlog.Member(freshDigest)
	require.NoError(t, err)
	assert.False(t, member, "and no entry")
	linkless := rec
	linkless.Intent.ApprovalDigest, linkless.Intent.DecisionDigest = nil, nil
	assert.Error(t, keepWrite(withWriteGrant(context.Background(), &cabinet.OperationGrant{ModuleID: "m", Operation: rec.Intent.Operation, Effect: cabinet.EffectExternalWrite}), linkless),
		"a write without its link is not kept")
	assert.Error(t, keepWrite(context.Background(), rec), "a write is kept only under the authorization of the route")
	bad := rec
	bad.Intent.ApprovalDigest = ptr("not-a-digest")
	assert.Error(t, keepWrite(withWriteGrant(context.Background(), &cabinet.OperationGrant{ModuleID: "m", Operation: rec.Intent.Operation, Effect: cabinet.EffectExternalWrite}), bad))
	// a record kept as a read is not a write, and a write's record under another operation's grant is neither
	rd := hostsign.Record{InteractionID: "i-x", Seq: 99, Decision: "allowed", Method: "GET", Host: "h", PathSHA256: createDigest, PolicyDigest: createDigest, ProfileDigest: createDigest,
		SigningProfileDigest: createDigest, Intent: hostsign.RecordIntent{Operation: "list_vcns", ResourceID: "r", BindingDigest: createDigest}}
	rdDigest, err := hostsign.RecordDigest(rd)
	require.NoError(t, err)
	require.NoError(t, wf.keepRecord(rd, rdDigest, &cabinet.OperationGrant{ModuleID: "m", Operation: "list_vcns", Effect: cabinet.EffectExternalRead}))
	_, isWrite := wf.heldHostWrite(rdDigest)
	assert.False(t, isWrite, "a read is not a write")
	_, isRead := wf.heldRecord(rdDigest, cabinet.EffectExternalRead)
	assert.True(t, isRead)
	wr := rd
	wr.Seq, wr.Method = 100, "DELETE"
	wrDigest, err := hostsign.RecordDigest(wr)
	require.NoError(t, err)
	require.NoError(t, wf.keepRecord(wr, wrDigest, &cabinet.OperationGrant{ModuleID: "m", Operation: "another_operation", Effect: cabinet.EffectExternalWrite}))
	_, held := wf.heldHostWrite(wrDigest)
	assert.False(t, held, "the grant is for another operation than the record names")
	// keeping the same record again is no second entry
	require.NoError(t, wf.keepRecord(rd, rdDigest, &cabinet.OperationGrant{ModuleID: "m", Operation: "list_vcns", Effect: cabinet.EffectExternalRead}))
}

// ptr returns a pointer to s.
func ptr(s string) *string { return &s }
