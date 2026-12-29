// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/resolutionjudge"
)

// These tests run the end-binding route where no module is built: what the route refuses before and at the controller, and what it keeps of an
// ending. The ending that succeeds, with the real module, is e2e_end_binding_test.go.

// TestTheEndBindingRouteRefusesWhatItCannotTake: a body that is not an object, evidence that is not standard base64, and an Approval and
// a Decision that name no binding the ledger holds are each refused, and nothing reaches the provider.
func TestTheEndBindingRouteRefusesWhatItCannotTake(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	sent := len(e.d.seen)
	post := func(m map[string]any) (int, map[string]any) { return e.post("/v1/controlled-write/end-binding", m) }

	code, out := e.post("/v1/controlled-write/end-binding", "not an object")
	assert.Equal(t, http.StatusBadRequest, code, "%v", out)

	code, out = post(map[string]any{"decision": map[string]any{"kind": "CICExternalAbsenceV1"}, "approval": map[string]any{}, "evidence_base64": "not base64!"})
	assert.Equal(t, http.StatusBadRequest, code, "%v", out)

	code, out = post(map[string]any{"decision": map[string]any{"kind": "CICExternalAbsenceV1"}, "approval": map[string]any{}, "evidence_base64": ""})
	assert.NotEqual(t, http.StatusOK, code, "an Approval that verifies nothing ends nothing: %v", out)
	assert.NotEqual(t, http.StatusInternalServerError, code, "%v", out)

	code, out = post(map[string]any{"kind": "no-such-kind", "decision": map[string]any{}, "approval": map[string]any{}, "evidence_base64": ""})
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	assert.Len(t, e.d.seen, sent, "none of them reached the transport")
}

// TestWhatEndedABindingIsKeptBesideTheHostLogAndOnlyWhereThereIsADirectory: the Decision, the Approval and the evidence of an ending are written
// owner-only under the package directory, one directory per ending; without a package directory nothing is written and nothing is an error.
func TestWhatEndedABindingIsKeptBesideTheHostLogAndOnlyWhereThereIsADirectory(t *testing.T) {
	var none *writeFiles
	dir, err := none.keepEnding("sha256:aa", []byte("d"), []byte("a"), []byte("e"))
	require.NoError(t, err)
	assert.Empty(t, dir)
	dir, err = (&writeFiles{}).keepEnding("sha256:aa", []byte("d"), []byte("a"), []byte("e"))
	require.NoError(t, err)
	assert.Empty(t, dir, "no package directory, nothing kept")

	root := t.TempDir()
	wf := &writeFiles{packageDir: root}
	dir, err = wf.keepEnding("sha256:abcdef", []byte("decision"), []byte("approval"), []byte("evidence"))
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(root, endDirName, "abcdef"), dir)
	for name, want := range map[string]string{"decision.json": "decision", "approval.json": "approval", "evidence.bin": "evidence"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		assert.Equal(t, want, string(raw))
		st, err := os.Stat(filepath.Join(dir, name))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), st.Mode().Perm(), name)
	}

	// a package directory that cannot hold the ending is an error to the caller, which keeps the ledger as it is
	file := filepath.Join(root, "a-file")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0o600))
	_, err = (&writeFiles{packageDir: file}).keepEnding("sha256:abcdef", []byte("d"), []byte("a"), []byte("e"))
	assert.Error(t, err)
}

// TestAnAdoptedObjectThatIsGoneIsEndedWithoutAModuleAndNothingIsSent runs the ending through the relay's real route, controller, judge and
// ledger with the provider's transport substituted: an adoption, the host's own reads (one that lists the object, one that does not), the
// authorised ending, which sends nothing and keeps what ended the binding, and the same ending a second time, which ends nothing.
func TestAnAdoptedObjectThatIsGoneIsEndedWithoutAModuleAndNothingIsSent(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.d.list = vcnListing("AVAILABLE")
	code, obs := e.adoptObserve(vcnID)
	require.Equal(t, http.StatusOK, code, "%v", obs)
	evB64 := obs["evidence_base64"].(string)
	ev, err := base64.StdEncoding.DecodeString(evB64)
	require.NoError(t, err)
	body, ad := e.adoptBody(t, vcnID, ev, evB64, "", nil)
	code, out := e.post("/v1/controlled-write/adopt", body)
	require.Equal(t, http.StatusOK, code, "%v", out)
	ad0, err := approval.ParseAdopt(body["decision"].(json.RawMessage))
	require.NoError(t, err)
	add, err := ad0.Digest()
	require.NoError(t, err)
	sent := len(e.d.seen)

	_, present := e.observeForBinding(t, vcnName)
	e.d.list = vcnListing("")
	_, gone := e.observeForBinding(t, vcnName)
	good, err := resolutionjudge.AssembleExternalAbsence(present, gone)
	require.NoError(t, err)
	reads := len(e.d.seen)

	req := e.endBody(t, ad, add, good, "", nil)
	code, out = e.post("/v1/controlled-write/end-binding", req)
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, "ENDED", out["state"])
	assert.Equal(t, string(approvalledger.StateEnded), e.ledgerState(out["approval_digest"].(string)), "the ending is on the ledger under its own Approval")
	assert.Equal(t, string(approvalledger.StateAdopted), e.ledgerState(ad), "the binding stays as history")
	assert.Len(t, e.d.seen, reads, "an ending sends nothing to the provider, not even a read")
	assert.Greater(t, reads, sent)
	code, out = e.post("/v1/controlled-write/end-binding", req)
	assert.NotEqual(t, http.StatusOK, code, "the same ending twice: %v", out)
}
