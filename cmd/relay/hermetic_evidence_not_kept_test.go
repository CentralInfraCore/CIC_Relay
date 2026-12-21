package main

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A read the host cannot keep is not answered: the evidence is kept before it is handed out, so a store that cannot be opened is an error with
// its own code, on every route that reads for the caller, and nothing is released by it.

func TestAReadTheHostCannotKeepIsNotAnswered(t *testing.T) {
	e, d := requestedDelete(t)
	e.d.list = vcnListing("TERMINATED")
	wf := controlledWriteFiles
	store := filepath.Join(wf.packageDir, observeDirName)
	// the evidence store is a file, so it cannot be opened as a store
	require.NoError(t, os.RemoveAll(store))
	require.NoError(t, os.WriteFile(store, []byte("not a directory"), 0o600))
	t.Cleanup(func() { _ = os.Remove(store) })

	for route, body := range map[string]map[string]any{
		"absence":       {"module_id": cwModule, "approval_digest": d.approvalDigest},
		"observe":       {"module_id": cwModule, "scope_id": vcnCompartment, "logical_target": vcnName},
		"adopt-observe": {"module_id": cwModule, "scope_id": vcnCompartment, "logical_target": vcnName, "resource_id": vcnID},
	} {
		code, out := e.post("/v1/controlled-write/"+route, body)
		assert.Equal(t, http.StatusInternalServerError, code, "%s: %v", route, out)
		assert.Equal(t, "EVIDENCE_NOT_KEPT", errCode(out), route)
	}
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, "REQUESTED", string(st), "nothing was released")

	// the projection of the object by the host is not answered either
	o := observedFlowOn(t, newHermeticVCNUpdateFlow(t))
	o.d.list, o.d.getETag = vcnObject(vcnID, "dev"), "etag-1"
	ostore := filepath.Join(controlledWriteFiles.packageDir, observeDirName)
	require.NoError(t, os.WriteFile(ostore, []byte("not a directory"), 0o600))
	t.Cleanup(func() { _ = os.Remove(ostore) })
	code, out := o.post("/v1/controlled-write/observed", map[string]any{"module_id": cwModule, "resource_id": vcnID, "scope_id": vcnCompartment})
	assert.Equal(t, http.StatusInternalServerError, code, "%v", out)
	assert.Equal(t, "EVIDENCE_NOT_KEPT", errCode(out))
}
