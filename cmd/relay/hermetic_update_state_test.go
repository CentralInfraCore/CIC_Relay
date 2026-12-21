package main

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalledger"
)

// The state of an accepted update is read and closed only for an update the provider accepted: each thing the caller can get wrong, and each
// way the provider's answer can be no state, is refused, and none of them releases the object.

func TestTheStateAfterAnUpdateIsReadAndClosedOnlyForAnAcceptedOne(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad, dd, target := e.hermeticUncertainUpdate(t, 200)
	state := func(m map[string]any) (int, map[string]any) { return e.post("/v1/controlled-write/update-state", m) }
	good := func() map[string]any {
		return map[string]any{"module_id": cwModule, "approval_digest": ad, "scope_id": vcnCompartment, "logical_target": vcnName}
	}
	e.d.list = listingOf(vcnRenamed)

	// not resolved yet: no state to show, and nothing to close
	code, out := state(good())
	assert.Equal(t, http.StatusConflict, code, "%v", out)
	assert.Equal(t, "UPDATE_NOT_ACCEPTED", errCode(out))
	ev := e.keptEvidence(t, ad)
	code, out = e.post("/v1/controlled-write/update-close", e.updateCloseBody(t, ad, dd, target, ev, "AAAA", nil))
	assert.Equal(t, http.StatusConflict, code, "%v", out)
	assert.Equal(t, "UPDATE_NOT_ACCEPTED", errCode(out))

	code, out = e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)

	m := good()
	delete(m, "module_id")
	code, out = state(m)
	assert.Equal(t, http.StatusForbidden, code, "%v", out)
	assert.Equal(t, "MODULE_REQUIRED", errCode(out))
	m = good()
	m["approval_digest"] = "sha256:" + strings.Repeat("d", 64)
	code, out = state(m)
	assert.Equal(t, http.StatusConflict, code, "%v", out)
	e.d.err = io.ErrUnexpectedEOF
	code, out = state(good())
	assert.Equal(t, http.StatusBadGateway, code, "a read that fails: %v", out)
	e.d.err = nil
	e.d.list = `not a listing`
	code, out = state(good())
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, false, out["shown"], "an answer that is no listing shows nothing")
	assert.NotEmpty(t, out["shown_detail"])
	e.d.list = `[]`
	code, out = state(good())
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, false, out["shown"], "an empty listing does not show the object")
	e.d.list = listingOf(vcnRenamed)
	code, out = state(good())
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, true, out["shown"])
	stEv, stB64 := decodeB64(t, out["evidence_base64"].(string)), out["evidence_base64"].(string)

	// the closing: evidence that is not base64, an update nobody accepted, a Decision of no closing, no Approval
	body := e.updateCloseBody(t, ad, dd, target, stEv, stB64, nil)
	body["evidence_base64"] = "not base64!"
	code, out = e.post("/v1/controlled-write/update-close", body)
	assert.Equal(t, http.StatusBadRequest, code, "%v", out)
	body = e.updateCloseBody(t, ad, dd, target, stEv, stB64, nil)
	body["update_approval_digest"] = "sha256:" + strings.Repeat("d", 64)
	code, out = e.post("/v1/controlled-write/update-close", body)
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	body = e.updateCloseBody(t, ad, dd, target, stEv, stB64, nil)
	body["decision"] = map[string]any{"kind": "nothing"}
	code, out = e.post("/v1/controlled-write/update-close", body)
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	body = e.updateCloseBody(t, ad, dd, target, stEv, stB64, nil)
	delete(body, "approval")
	code, out = e.post("/v1/controlled-write/update-close", body)
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	assert.Equal(t, string(approvalledger.StateResolved), e.ledgerState(ad), "nothing of this released the object")

	// no retention directory: nothing to read and nothing to close
	saved := controlledWriteFiles.packageDir
	t.Cleanup(func() { controlledWriteFiles.packageDir = saved })
	controlledWriteFiles.packageDir = ""
	code, out = state(good())
	assert.Equal(t, http.StatusServiceUnavailable, code, "%v", out)
	code, out = e.post("/v1/controlled-write/update-close", e.updateCloseBody(t, ad, dd, target, stEv, stB64, nil))
	assert.Equal(t, http.StatusServiceUnavailable, code, "%v", out)
}
