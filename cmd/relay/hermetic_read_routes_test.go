package main

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The routes that read for the delete and the binding (absence, observe, adopt-observe, request-evidence, close), each with the refusals of what
// it is asked and of what the provider answers. A read that fails or an answer that is not evidence decides nothing.

func TestTheAbsenceReadRefusesWhatItCannotRestOn(t *testing.T) {
	e, d := requestedDelete(t)
	ask := func(m map[string]any) (int, map[string]any) { return e.post("/v1/controlled-write/absence", m) }
	e.d.list = vcnListing("AVAILABLE")
	good := func() map[string]any {
		return map[string]any{"module_id": cwModule, "approval_digest": d.approvalDigest}
	}

	m := good()
	delete(m, "module_id")
	code, out := ask(m)
	assert.Equal(t, http.StatusForbidden, code, "%v", out)
	assert.Equal(t, "MODULE_REQUIRED", errCode(out))
	m = good()
	m["approval_digest"] = "sha256:" + strings.Repeat("3", 64)
	code, out = ask(m)
	assert.Equal(t, http.StatusConflict, code, "%v", out)
	assert.Equal(t, "ATTEMPT_EVIDENCE_MISSING", errCode(out))
	m = good()
	m["approval_digest"] = "not a digest"
	code, out = ask(m)
	assert.Equal(t, http.StatusConflict, code, "%v", out)
	m = good()
	m["previous"] = []string{"not base64!"}
	code, out = ask(m)
	assert.Equal(t, http.StatusBadRequest, code, "%v", out)
	e.d.err = io.ErrUnexpectedEOF
	code, out = ask(good())
	assert.Equal(t, http.StatusBadGateway, code, "a read that fails: %v", out)
	e.d.err = nil
	e.d.list = `not a listing`
	code, out = ask(good())
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, "NOT_OBSERVABLE", out["class"], "an answer that is no listing shows nothing, and is not an absence")
	assert.NotEmpty(t, out["class_detail"])

	// the listing and the previous observations: a good previous one is carried into the evidence
	e.d.list = vcnListing("AVAILABLE")
	code, first := ask(good())
	require.Equal(t, http.StatusOK, code, "%v", first)
	m = good()
	m["previous"] = []string{first["observation_base64"].(string)}
	code, out = ask(m)
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.NotEqual(t, first["evidence_base64"], out["evidence_base64"], "the evidence holds both observations")
}

func TestTheReadRoutesOfTheBindingRefuseWhatTheyCannotRestOn(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.hermeticCreated(t)
	for _, route := range []string{"observe", "adopt-observe"} {
		path := "/v1/controlled-write/" + route
		body := func() map[string]any {
			return map[string]any{"module_id": cwModule, "scope_id": vcnCompartment, "logical_target": vcnName, "resource_id": vcnID}
		}
		e.d.list = vcnListing("AVAILABLE")
		code, out := e.post(path, body())
		assert.Equal(t, http.StatusOK, code, "%s: %v", route, out)
		m := body()
		delete(m, "module_id")
		code, out = e.post(path, m)
		assert.Equal(t, http.StatusForbidden, code, "%s: %v", route, out)
		m = body()
		m["scope_id"] = "ocid1.compartment.oc1..other"
		code, out = e.post(path, m)
		assert.GreaterOrEqual(t, code, 400, "a scope the read pins do not name: %s: %v", route, out)
		e.d.err = io.ErrUnexpectedEOF
		code, out = e.post(path, body())
		assert.Equal(t, http.StatusBadGateway, code, "a read that fails: %s: %v", route, out)
		e.d.err = nil
		m = body()
		m["logical_target"] = "a|b"
		code, out = e.post(path, m)
		assert.GreaterOrEqual(t, code, 400, "a name with a separator: %s: %v", route, out)
	}
}

func TestTheDeleteClosingAndTheKeptRecordRefuseWhatTheyCannotRestOn(t *testing.T) {
	e, d := requestedDelete(t)
	e.d.list = vcnListing("TERMINATED")
	code, obs := e.absence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", obs)
	evB64 := obs["evidence_base64"].(string)
	ev := decodeB64(t, evB64)

	// the record the host kept of a write: by a digest it has, and by none
	code, out := e.requestEvidence(d.approvalDigest)
	assert.Equal(t, http.StatusOK, code, "%v", out)
	code, out = e.requestEvidence("sha256:" + strings.Repeat("4", 64))
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	code, out = e.requestEvidence("not a digest")
	assert.GreaterOrEqual(t, code, 400, "%v", out)

	// the closing: evidence that is not base64, a delete the host holds no attempt for, a Decision that names another delete
	body := e.closing(t, d, ev, evB64, nil)
	body["evidence_base64"] = "not base64!"
	code, out = e.post("/v1/controlled-write/close", body)
	assert.Equal(t, http.StatusBadRequest, code, "%v", out)
	body = e.closing(t, d, ev, evB64, nil)
	body["delete_approval_digest"] = "sha256:" + strings.Repeat("5", 64)
	code, out = e.post("/v1/controlled-write/close", body)
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	body = e.closing(t, d, ev, evB64, func(m map[string]any) { m["delete_approval_digest"] = "sha256:" + strings.Repeat("6", 64) })
	code, out = e.post("/v1/controlled-write/close", body)
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	body = e.closing(t, d, ev, evB64, nil)
	body["decision"] = map[string]any{"kind": "nothing"}
	code, out = e.post("/v1/controlled-write/close", body)
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	body = e.closing(t, d, ev, evB64, nil)
	delete(body, "approval")
	code, out = e.post("/v1/controlled-write/close", body)
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, "REQUESTED", string(st), "nothing of this released the object")
}
