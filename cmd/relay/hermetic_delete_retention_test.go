package main

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite"
)

// A delete is shown only the records the host keeps: without the host record log nothing is kept and the route says so; the record of a
// resolution is written only where a directory is configured, and only from evidence that is one.
func TestADeleteIsNotClosedWithoutTheHostRecordLogAndAResolutionNeedsEvidence(t *testing.T) {
	e, d := requestedDelete(t)
	wf := controlledWriteFiles
	log := wf.hostlog
	t.Cleanup(func() { wf.hostlog = log })
	wf.hostlog = nil
	code, out := e.post("/v1/controlled-write/request-evidence", map[string]any{"approval_digest": d.approvalDigest})
	assert.Equal(t, http.StatusServiceUnavailable, code, "%v", out)
	assert.Equal(t, "retention_not_configured", out["code"])
	wf.hostlog = log

	rd := &approval.ResolutionDecision{UncertainApprovalDigest: d.approvalDigest, Outcome: "NOT_EFFECTED"}
	assert.NoError(t, (*writeFiles)(nil).writeDeleteResolution(rd, controlledwrite.ResolveInput{}))
	assert.NoError(t, (&writeFiles{}).writeDeleteResolution(rd, controlledwrite.ResolveInput{}))
	require.Error(t, wf.writeDeleteResolution(rd, controlledwrite.ResolveInput{Evidence: []byte("not evidence")}))
}
