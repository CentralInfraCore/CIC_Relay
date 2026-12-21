package main

import (
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/resolutionjudge"
)

// The adoption of an object the provider already has is taken only on the host's own read, whole: evidence that is not base64, a package that
// cannot rest on a read the host kept, a relay with nothing to read with, and a Decision that is none are each refused, and nothing is bound.

func TestAnAdoptionIsRefusedForEvidenceOrReadsTheHostCannotRestOn(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.d.list = vcnListing("AVAILABLE")
	code, obs := e.adoptObserve(vcnID)
	require.Equal(t, http.StatusOK, code, "%v", obs)
	b64 := obs["evidence_base64"].(string)
	ev := decodeB64(t, b64)

	body, _ := e.adoptBody(t, vcnID, ev, b64, "", nil)
	body["evidence_base64"] = "not base64!"
	code, out := e.post("/v1/controlled-write/adopt", body)
	assert.Equal(t, http.StatusBadRequest, code, "%v", out)
	body, _ = e.adoptBody(t, vcnID, ev, b64, "", nil)
	body["decision"] = map[string]any{"kind": "nothing"}
	code, out = e.post("/v1/controlled-write/adopt", body)
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	body, _ = e.adoptBody(t, vcnID, ev, b64, "", nil)
	delete(body, "approval")
	code, out = e.post("/v1/controlled-write/adopt", body)
	assert.GreaterOrEqual(t, code, 400, "%v", out)

	// the package of an adoption: no directory, no policy, evidence that names no read, a read whose authorization is gone
	wf := controlledWriteFiles
	dec, apr := []byte(`{}`), []byte(`{}`)
	assert.Nil(t, (*writeFiles)(nil).writeAdoptionPackage(dec, apr, ev, "sha256:"+strings.Repeat("a", 64)))
	assert.Nil(t, (&writeFiles{packageDir: wf.packageDir}).writeAdoptionPackage(dec, apr, ev, "sha256:"+strings.Repeat("a", 64)), "no policy")
	rep := wf.writeAdoptionPackage(dec, apr, []byte("not evidence"), "sha256:"+strings.Repeat("a", 64))
	require.NotNil(t, rep)
	assert.NotEmpty(t, rep.Error)
	rd, err := resolutionjudge.ReadInteractionDigests(ev)
	require.NoError(t, err)
	require.NotEmpty(t, rd)
	az := authzFile(wf.packageDir, rd[0])
	kept, err := os.ReadFile(az)
	require.NoError(t, err)
	require.NoError(t, os.Remove(az))
	rep = wf.writeAdoptionPackage(dec, apr, ev, "sha256:"+strings.Repeat("a", 64))
	require.NotNil(t, rep)
	assert.Contains(t, rep.Error, "no authorization is kept for the read")
	require.NoError(t, os.WriteFile(az, kept, 0o600))

	// a relay with nothing to read with does not observe for an adoption
	saved := wf.packageDir
	t.Cleanup(func() { wf.packageDir = saved })
	wf.packageDir = ""
	code, out = e.post("/v1/controlled-write/adopt-observe", map[string]any{"module_id": cwModule, "scope_id": vcnCompartment, "logical_target": vcnName, "resource_id": vcnID})
	assert.Equal(t, http.StatusServiceUnavailable, code, "%v", out)
	assert.Equal(t, "observation_not_configured", out["code"])
	assert.Equal(t, "", e.ledgerState("sha256:"+strings.Repeat("a", 64)), "nothing was bound")
}
