package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite/synthetic"
)

// These tests resolve an UNCERTAIN create or update from the host's own durably kept record of the request, through the Resolution
// mechanism. The provider is synthetic. What a resolution says is one claim: the provider accepted or refused the request, by the
// operation's PINNED answers. That the operation completed, and that the state after it is the one asked for, are not said.

// resolveWriteBody builds the resolution of an uncertain write: the Decision names the write, its Decision, its target and the outcome,
// and the Approval is the resolver's own.
func (e *engineFlow) resolveWriteBody(t *testing.T, uncertainApproval, uncertainDecision, target, outcome string, ev []byte, tag string) map[string]any {
	t.Helper()
	raw := synthetic.Bytes(t, map[string]any{"kind": approval.KindResolutionDecision, "uncertain_approval_digest": uncertainApproval, "uncertain_decision_digest": uncertainDecision,
		"target": target, "outcome": outcome, "evidence_digest": "sha256:" + sha(ev),
		"not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": e.w.Current.Version})
	rd, err := approval.ParseResolutionDecision(raw)
	require.NoError(t, err)
	rdd, err := rd.Digest()
	require.NoError(t, err)
	e.sc.ApprovalNonce = "nonce-write-resolve-" + tag + "-0123456789"
	return map[string]any{"decision": json.RawMessage(raw), "approval": json.RawMessage(e.sc.ApprovalFor(rdd, e.w.Approver, e.w.Approver.ID)),
		"evidence_base64": base64.StdEncoding.EncodeToString(ev)}
}

// keptEvidence asks the relay for the evidence document of the record the host kept of a write.
func (e *engineFlow) keptEvidence(t *testing.T, ad string) []byte {
	t.Helper()
	code, ev := e.requestEvidence(ad)
	require.Equal(t, http.StatusOK, code, "%v", ev)
	b, err := base64.StdEncoding.DecodeString(ev["write_request_evidence_base64"].(string))
	require.NoError(t, err)
	return b
}

// uncertainCreate makes a create the provider answered with status, whose answer the controller lost, and restarts the relay: the engine's
// memory is gone and only what the host kept remains.
func (e *engineFlow) uncertainCreate(t *testing.T, status int) (ad, dd, target string) {
	t.Helper()
	e.d.writeStatus = status
	losingTheAnswers(t)
	e.restart(t)
	e.documents()
	code, body := e.create(t, e.moduleInput(t, e.approval))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	require.Equal(t, "UNCERTAIN", body["state"])
	cd, err := approval.ParseCreateDecision(e.decRaw)
	require.NoError(t, err)
	ddig, err := cd.Digest()
	require.NoError(t, err)
	controlledWriteSenderTap = nil
	e.restart(t)
	return e.approval, ddig, cd.TargetString()
}

// uncertainUpdate makes an update of the bound VCN the provider answered with status, whose answer the controller lost, restarts the relay,
// and returns what a resolution names.
func (e *engineFlow) uncertainUpdate(t *testing.T, status int) (ad, dd, target string, u updateDocs) {
	t.Helper()
	e.created(t)
	e.d.writeStatus = status
	losingTheAnswers(t)
	e.restart(t)
	u = e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	require.Equal(t, "UNCERTAIN", body["state"])
	pd, err := approval.ParseDecision(u.decision)
	require.NoError(t, err)
	ddig, err := pd.Digest()
	require.NoError(t, err)
	controlledWriteSenderTap = nil
	e.restart(t)
	return body["record"].(map[string]any)["approval_digest"].(string), ddig, pd.TargetString(), u
}

func (e *engineFlow) ledgerState(ad string) string {
	st, _ := controlledWriteLedger.State(ad)
	return string(st)
}

// A create the provider REFUSED by an answer the create operation pins as a refusal is resolved NOT_EFFECTED from the host's kept record,
// after a restart, and then the name is free again. Nothing was sent twice.
func TestACreateTheProviderRefusedIsResolvedNotEffectedFromTheKeptRecord(t *testing.T) {
	e := newEngineDeleteFlow(t)
	ad, dd, target := e.uncertainCreate(t, 409)
	sent := len(e.d.seen)
	require.Equal(t, 1, sent)
	ev := e.keptEvidence(t, ad)
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "NOT_EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, "NOT_EFFECTED", out["outcome"])
	assert.Equal(t, string(approvalledger.StateResolved), e.ledgerState(ad))
	assert.Len(t, e.d.seen, sent, "the resolution sends nothing")
	// the refused create left nothing: the same name can be created again
	e.d.writeStatus = 0
	e.documents()
	code, body := e.create(t, e.moduleInput(t, e.approval))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
}

// A create the provider ACCEPTED is not resolved by the answer: whether the object exists is shown by the correlation marker in a listing,
// never by a status. Nor is it resolved as refused, and an answer the operation does not pin decides nothing.
func TestACreateTheProviderAcceptedOrAnsweredUnpinnedStaysUncertain(t *testing.T) {
	for _, status := range []int{201, 422, 404} {
		e := newEngineDeleteFlow(t)
		ad, dd, target := e.uncertainCreate(t, status)
		ev := e.keptEvidence(t, ad)
		for i, outcome := range []string{"EFFECTED", "NOT_EFFECTED"} {
			code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, outcome, ev, string(rune('a'+i))))
			assert.NotEqual(t, http.StatusOK, code, "%d %s: %v", status, outcome, out)
		}
		assert.Equal(t, string(approvalledger.StateUncertain), e.ledgerState(ad), "%d", status)
	}
}

// An update the provider ACCEPTED by a pinned answer is resolved EFFECTED from the kept record, and its object stays HELD: that it
// completed and that the state after it is the one asked for are not shown, so no further modification or delete of the object can start,
// not now and not after a restart. Only an update the provider REFUSED frees the object.
func TestAnAcceptedUpdateIsResolvedButItsObjectStaysHeld(t *testing.T) {
	e := newEngineDeleteFlow(t)
	ad, dd, target, _ := e.uncertainUpdate(t, 200)
	sent := len(e.d.seen)
	require.Equal(t, 2, sent, "the create and the update reached the provider once each")
	ev := e.keptEvidence(t, ad)
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, true, out["held"])
	assert.Equal(t, string(approvalledger.StateResolved), e.ledgerState(ad))
	for round := 0; round < 2; round++ {
		u2 := e.updateDocuments(t, renameChange("another-name"))
		code, body := e.update(u2, e.updateInput(t, "another-name"))
		assert.NotEqual(t, http.StatusOK, code, "round %d: %v", round, body)
		assert.Equal(t, "TARGET_OCCUPIED", errCode(body), "%v", body)
		marker := e.approval
		dd2 := e.deleteDocuments(t, marker, nil)
		code, body = e.deleteVCN(dd2, e.deleteInput(t, vcnEtagBefore))
		assert.NotEqual(t, http.StatusOK, code, "round %d: %v", round, body)
		assert.Len(t, e.d.seen, sent, "round %d: nothing more reached the provider", round)
		e.restart(t) // the hold is the ledger's, not the process's
	}
}

// An update the provider refused by a pinned answer is resolved NOT_EFFECTED, and the object is free: the next update goes through.
func TestARefusedUpdateIsResolvedAndTheObjectIsFreed(t *testing.T) {
	e := newEngineDeleteFlow(t)
	ad, dd, target, _ := e.uncertainUpdate(t, 412)
	ev := e.keptEvidence(t, ad)
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "NOT_EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Nil(t, out["held"])
	e.d.writeStatus = 200
	u2 := e.updateDocuments(t, renameChange("another-name"))
	code, body := e.update(u2, e.updateInput(t, "another-name"))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
}

// The record decides one way only: an accepted request is not refused by a resolution, nor a refused one accepted; an answer the
// operation does not pin, and no answer at all, decide nothing; and the record of another write is no evidence of this one.
func TestAnUpdateResolutionFollowsThePinnedAnswerOnly(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		outcomes []string
	}{
		{"accepted is not refused", 200, []string{"NOT_EFFECTED"}},
		{"refused is not accepted", 412, []string{"EFFECTED"}},
		{"an unpinned answer decides nothing", 404, []string{"EFFECTED", "NOT_EFFECTED"}},
		{"a 2xx the operation does not pin decides nothing", 202, []string{"EFFECTED", "NOT_EFFECTED"}},
	}
	for _, c := range cases {
		e := newEngineDeleteFlow(t)
		ad, dd, target, _ := e.uncertainUpdate(t, c.status)
		ev := e.keptEvidence(t, ad)
		for i, outcome := range c.outcomes {
			code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, outcome, ev, string(rune('a'+i))))
			assert.NotEqual(t, http.StatusOK, code, "%s %s: %v", c.name, outcome, out)
			assert.Equal(t, "RESOLUTION_EVIDENCE_REJECTED", errCode(out), "%s: %v", c.name, out)
		}
		assert.Equal(t, string(approvalledger.StateUncertain), e.ledgerState(ad), c.name)
	}
}

// The record of the create under another Approval is no evidence of the update, however genuinely the host kept it.
func TestTheRecordOfAnotherWriteIsNoEvidenceOfThisUpdate(t *testing.T) {
	e := newEngineDeleteFlow(t)
	marker := e.created(t)
	e.d.writeStatus = 200
	losingTheAnswers(t)
	e.restart(t)
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	ad := body["record"].(map[string]any)["approval_digest"].(string)
	pd, err := approval.ParseDecision(u.decision)
	require.NoError(t, err)
	dd, err := pd.Digest()
	require.NoError(t, err)
	controlledWriteSenderTap = nil
	e.restart(t)
	other := e.keptEvidence(t, marker) // the create's record
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, pd.TargetString(), "EFFECTED", other, "a"))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, string(approvalledger.StateUncertain), e.ledgerState(ad))
}

// A host that got no answer to its update keeps only that, and decides nothing; nothing is sent again.
func TestAnUpdateThatGotNoAnswerStaysUncertainAndIsNotSentAgain(t *testing.T) {
	e := newEngineDeleteFlow(t)
	e.created(t)
	e.d.err = io.ErrUnexpectedEOF
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	ad := body["record"].(map[string]any)["approval_digest"].(string)
	pd, err := approval.ParseDecision(u.decision)
	require.NoError(t, err)
	dd, err := pd.Digest()
	require.NoError(t, err)
	sent := len(e.d.seen)
	e.d.err = nil
	e.restart(t)
	ev := e.keptEvidence(t, ad)
	for i, outcome := range []string{"EFFECTED", "NOT_EFFECTED"} {
		code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, pd.TargetString(), outcome, ev, string(rune('a'+i))))
		assert.NotEqual(t, http.StatusOK, code, "%v", out)
	}
	assert.Equal(t, string(approvalledger.StateUncertain), e.ledgerState(ad))
	assert.Len(t, e.d.seen, sent)
}

// With the request judges configured, an effected create is still shown by the correlation marker in the host's own listing, under the
// trust conditions of that judge, and not by the answer to the request: the record's acceptance neither replaces nor is needed for it.
func TestAnEffectedCreateIsStillShownByTheMarkerNotTheAnswer(t *testing.T) {
	e := newEngineDeleteFlow(t)
	ad, dd, target := e.uncertainCreate(t, 201)
	// the record of the accepted request is not the marker: refused as evidence of an effected create
	rec := e.keptEvidence(t, ad)
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "EFFECTED", rec, "a"))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	// a listing without the marker is not enough, and one that carries it is
	e.d.list = `[{"id":"` + vcnID + `","displayName":"` + vcnName + `","freeformTags":{"cic_approval":"sha256:` + strings.Repeat("0", 64) + `"}}]`
	code, obs := e.post("/v1/controlled-write/observe", map[string]any{"module_id": e.o.mod.ID(), "scope_id": vcnCompartment, "logical_target": vcnName})
	require.Equal(t, http.StatusOK, code, "%v", obs)
	ev, err := base64.StdEncoding.DecodeString(obs["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "b"))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	e.d.list = `[{"id":"` + vcnID + `","displayName":"` + vcnName + `","freeformTags":{"cic_approval":"` + ad + `"}}]`
	code, obs = e.post("/v1/controlled-write/observe", map[string]any{"module_id": e.o.mod.ID(), "scope_id": vcnCompartment, "logical_target": vcnName})
	require.Equal(t, http.StatusOK, code, "%v", obs)
	ev, err = base64.StdEncoding.DecodeString(obs["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "c"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, string(approvalledger.StateResolved), e.ledgerState(ad))
}

// The pins are the operator's and are checked at start: a document that is not exactly the pinned shape, or a pin that is empty, unsorted,
// out of range or in both lists, stops the relay rather than being read leniently.
func TestTheRequestPinsAreCheckedAtStart(t *testing.T) {
	ok := map[string]any{"accepted_statuses": []int{200}, "refused_statuses": []int{412}}
	bad := map[string][]byte{}
	mk := func(name string, v any) { bad[name] = synthetic.Bytes(t, v) }
	mk("create empty", map[string]any{"create": map[string]any{"accepted_statuses": []int{}, "refused_statuses": []int{409}}, "update": ok})
	mk("update overlap", map[string]any{"create": ok, "update": map[string]any{"accepted_statuses": []int{200, 412}, "refused_statuses": []int{412}}})
	mk("update unsorted", map[string]any{"create": ok, "update": map[string]any{"accepted_statuses": []int{204, 200}, "refused_statuses": []int{412}}})
	mk("update out of range", map[string]any{"create": ok, "update": map[string]any{"accepted_statuses": []int{200}, "refused_statuses": []int{99}}})
	mk("unknown member", map[string]any{"create": ok, "update": ok, "delete": ok})
	mk("update missing", map[string]any{"create": ok})
	e := newEngineDeleteFlow(t)
	for name, raw := range bad {
		e.write("bad-pins.json", raw)
		t.Setenv(controlledWriteRequestPinsEnv, filepath.Join(e.dir, "bad-pins.json"))
		closeControlledWrite()
		controlledWriteSender = nil
		assert.Error(t, loadControlledWrite(logrus.New(), func() time.Time { return e.w.Now }), name)
	}
}

// Without the pins an uncertain update has nothing to be resolved by, and an uncertain create only by the marker.
func TestWithoutThePinsAnUncertainUpdateCannotBeResolved(t *testing.T) {
	e := newEngineDeleteFlow(t)
	t.Setenv(controlledWriteRequestPinsEnv, "")
	e.created(t)
	e.d.writeStatus = 200
	losingTheAnswers(t)
	e.restart(t)
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	ad := body["record"].(map[string]any)["approval_digest"].(string)
	pd, err := approval.ParseDecision(u.decision)
	require.NoError(t, err)
	dd, err := pd.Digest()
	require.NoError(t, err)
	controlledWriteSenderTap = nil
	e.restart(t)
	ev := e.keptEvidence(t, ad)
	for i, outcome := range []string{"EFFECTED", "NOT_EFFECTED"} {
		code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, pd.TargetString(), outcome, ev, string(rune('a'+i))))
		assert.NotEqual(t, http.StatusOK, code, "%v", out)
	}
	assert.Equal(t, string(approvalledger.StateUncertain), e.ledgerState(ad))
}
