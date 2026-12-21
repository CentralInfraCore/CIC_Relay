package main

import (
	"encoding/base64"
	"net/http"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/m5evidence"
)

// The closing of an accepted update, run where no module is built: the module's proposal is named in the module input (see
// hermetic_delete_test.go), everything else is the relay's own. e2e_write_closing_test.go runs the same flow with the real module.

// hermeticUpdateInput is the request the module builds for the rename: the PUT of the object with the changed field alone.
func hermeticUpdateInput(t *testing.T, name string) []byte {
	t.Helper()
	return testRequest(t, "PUT", "/20160918/vcns/"+vcnID, map[string]string{"content-type": "application/json", "if-match": vcnEtagBefore}, []byte(`{"displayName":"`+name+`"}`))
}

// hermeticUncertainUpdate makes an update the provider answered with status and whose answer the controller lost.
func (e *engineFlow) hermeticUncertainUpdate(t *testing.T, status int) (ad, dd, target string) {
	t.Helper()
	e.hermeticCreated(t)
	e.d.writeStatus = status
	losingTheAnswers(t)
	e.restart(t)
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, hermeticUpdateInput(t, vcnRenamed))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	require.Equal(t, "UNCERTAIN", body["state"])
	pd, err := approval.ParseDecision(u.decision)
	require.NoError(t, err)
	ddig, err := pd.Digest()
	require.NoError(t, err)
	controlledWriteSenderTap = nil
	e.restart(t)
	return body["record"].(map[string]any)["approval_digest"].(string), ddig, pd.TargetString()
}

// An update the provider accepted is resolved (HELD), and only the host's own read after the request, showing the changed field, and a
// closing Approval of its own release the object; the closed package verifies offline.
func TestAHermeticAcceptedUpdateIsClosedOnTheStateAfterIt(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad, dd, target := e.hermeticUncertainUpdate(t, 200)
	ev := e.keptEvidence(t, ad)
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	held := out["package"].(map[string]any)
	require.Equal(t, true, held["written"], "%v", held)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindWriteResolution, os.DirFS(held["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.True(t, facts.Held)

	// the old name still listed: not shown, nothing closed
	e.d.list = listingOf(vcnName)
	code, st := e.updateState(ad)
	require.Equal(t, http.StatusOK, code, "%v", st)
	assert.Equal(t, false, st["shown"], "%v", st)
	stEv := decodeB64(t, st["evidence_base64"].(string))
	code, out = e.post("/v1/controlled-write/update-close", e.updateCloseBody(t, ad, dd, target, stEv, st["evidence_base64"].(string), nil))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, string(approvalledger.StateResolved), e.ledgerState(ad))

	// the new name listed
	e.d.list = listingOf(vcnRenamed)
	code, st = e.updateState(ad)
	require.Equal(t, http.StatusOK, code, "%v", st)
	assert.Equal(t, true, st["shown"], "%v", st)
	stEv = decodeB64(t, st["evidence_base64"].(string))
	code, out = e.post("/v1/controlled-write/update-close", e.updateCloseBody(t, ad, dd, target, []byte("something else"), st["evidence_base64"].(string), nil))
	assert.NotEqual(t, http.StatusOK, code, "evidence the closing does not name: %v", out)
	code, out = e.post("/v1/controlled-write/update-close", e.updateCloseBody(t, ad, dd, target, stEv, st["evidence_base64"].(string), func(m map[string]any) { m["target"] = "close-update|" + ad }))
	assert.NotEqual(t, http.StatusOK, code, "the update's own target reused: %v", out)
	assert.Equal(t, string(approvalledger.StateResolved), e.ledgerState(ad))
	code, out = e.post("/v1/controlled-write/update-close", e.updateCloseBody(t, ad, dd, target, stEv, st["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, "RELEASED", out["state"])
	closed := out["package"].(map[string]any)
	require.Equal(t, true, closed["written"], "%v", closed)
	res, facts = m5evidence.VerifyFacts(m5evidence.KindWriteResolution, os.DirFS(closed["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.False(t, facts.Held)
	assert.NotEmpty(t, facts.ReleaseApproval)
}

// A refused update has a package with no closing, and an update that was refused has no state to close.
func TestAHermeticRefusedUpdateHasAPackageAndNoClosing(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad, dd, target := e.hermeticUncertainUpdate(t, 412)
	ev := e.keptEvidence(t, ad)
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "NOT_EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	e.d.list = listingOf(vcnRenamed)
	code, st := e.updateState(ad)
	assert.NotEqual(t, http.StatusOK, code, "%v", st)
}

// decodeB64 is the standard base64 decoding of a route's answer.
func decodeB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}
