package main

import (
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The host's own read of one object, with everything that can go wrong with the read or with what it answers. Each of these is refused with a code
// of its own, none of them keeps a projection, and the provider is read at most once.

func TestTheObservedReadRefusesWhatIsNotAnObjectOfThisScopeAndIdentity(t *testing.T) {
	e := observedFlowOn(t, newHermeticVCNUpdateFlow(t))
	ask := func(m map[string]any) (int, map[string]any) { return e.post("/v1/controlled-write/observed", m) }
	good := func() map[string]any {
		return map[string]any{"module_id": cwModule, "resource_id": vcnID, "scope_id": vcnCompartment}
	}
	e.d.list, e.d.getETag = vcnObject(vcnID, "dev"), "etag-1"

	// what the caller names
	for name, mut := range map[string]func(m map[string]any){
		"no resource":              func(m map[string]any) { delete(m, "resource_id") },
		"no scope":                 func(m map[string]any) { delete(m, "scope_id") },
		"a separator in the id":    func(m map[string]any) { m["resource_id"] = "a/b" },
		"a separator in the scope": func(m map[string]any) { m["scope_id"] = "a|b" },
	} {
		m := good()
		mut(m)
		code, out := ask(m)
		assert.Equal(t, http.StatusBadRequest, code, "%s: %v", name, out)
		assert.Equal(t, "invalid_field", errCodeOf(out), name)
	}
	m := good()
	delete(m, "module_id")
	code, out := ask(m)
	assert.Equal(t, http.StatusForbidden, code, "%v", out)
	assert.Equal(t, "MODULE_REQUIRED", errCode(out))
	assert.Empty(t, e.d.seen, "nothing was read for any of them")

	// what the provider answers
	e.d.list = `["not an object"]`
	code, out = ask(good())
	assert.Equal(t, http.StatusBadGateway, code, "%v", out)
	assert.Equal(t, "BODY_NOT_AN_OBJECT", errCode(out))
	e.d.list = `{"id":"` + vcnID + `","compartmentId":"ocid1.compartment.oc1..other","displayName":"x"}`
	code, out = ask(good())
	assert.Equal(t, http.StatusUnprocessableEntity, code, "%v", out)
	assert.Equal(t, "OBJECT_SCOPE_MISMATCH", errCode(out))
	e.d.list = vcnObject("ocid1.vcn.oc1..someoneelse", "dev")
	code, out = ask(good())
	assert.Equal(t, http.StatusUnprocessableEntity, code, "%v", out)
	assert.Equal(t, "OBJECT_IDENTITY_MISMATCH", errCode(out))
	e.d.err = io.ErrUnexpectedEOF
	code, out = ask(good())
	assert.Equal(t, http.StatusBadGateway, code, "a read that fails: %v", out)
	e.d.err = nil
	e.d.getETag = ""
	e.d.list = vcnObject(vcnID, "dev")
	code, out = ask(good())
	assert.Equal(t, http.StatusBadGateway, code, "a read without a revision: %v", out)
	assert.Equal(t, "REVISION_NOT_OBSERVED", errCode(out))

	// a request for an object the kind has no update target for, and for a relay with no retention directory
	saved := controlledWriteFiles.packageDir
	t.Cleanup(func() { controlledWriteFiles.packageDir = saved })
	controlledWriteFiles.packageDir = ""
	code, out = ask(good())
	assert.Equal(t, http.StatusServiceUnavailable, code, "%v", out)
	assert.Equal(t, "observation_not_configured", errCode(out))
	require.NotNil(t, e)
}

// A read the provider answers with something other than 200 is not a state: the projection route refuses it, and the evidence routes carry it as
// evidence that decides nothing (no absence is confirmed, no object is shown).
func TestAReadTheProviderAnswersWithAnErrorStatusShowsNothing(t *testing.T) {
	e := observedFlowOn(t, newHermeticVCNUpdateFlow(t))
	e.d.list, e.d.getETag, e.d.getStatus = vcnObject(vcnID, "dev"), "etag-1", http.StatusInternalServerError
	code, out := e.post("/v1/controlled-write/observed", map[string]any{"module_id": cwModule, "resource_id": vcnID, "scope_id": vcnCompartment})
	assert.Equal(t, http.StatusBadGateway, code, "%v", out)
	assert.Equal(t, "READ_NOT_COMPLETE", errCode(out))

	r, d := requestedDelete(t)
	r.d.getStatus = http.StatusNotFound
	r.d.list = ``
	code, abs := r.absence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", abs)
	assert.NotEqual(t, "ABSENT_CONFIRMED", abs["class"], "a 404 is not a listing that shows the object gone")
	code, obs := r.post("/v1/controlled-write/adopt-observe", map[string]any{"module_id": cwModule, "scope_id": vcnCompartment, "logical_target": vcnName, "resource_id": vcnID})
	require.Equal(t, http.StatusOK, code, "%v", obs)
	assert.Equal(t, false, obs["shown"])
	code, obs = r.post("/v1/controlled-write/observe", map[string]any{"module_id": cwModule, "scope_id": vcnCompartment, "logical_target": vcnName})
	assert.Equal(t, http.StatusOK, code, "%v", obs)
}
