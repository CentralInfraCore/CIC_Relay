package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// F-03 (independent review): the state after an update is the caller's word unless the host read it. A provider that accepts the PUT and does
// not change the object must not yield a package whose state after is the state that was asked for.

func TestTheStateAfterAnUpdateIsNotTheCallersWordAlone(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.hermeticCreated(t)
	e.d.writeStatus = 200
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, hermeticUpdateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	ad := body["record"].(map[string]any)["approval_digest"].(string)

	// the provider took the PUT and changed nothing: the caller presents the state that was asked for as the state after
	asked := vcnBefore()
	asked["name"] = vcnRenamed
	code, out := e.post("/v1/controlled-write/update-evidence", map[string]any{"approval_digest": ad, "observed_after": asked, "etag_after": "etag-after-1"})
	t.Logf("update-evidence with an unread state after: http=%d %v", code, out)
	assert.NotEqual(t, http.StatusOK, code, "a state after nobody read must not give a package: %v", out)
}

// afterProviderBody is the provider's answer for the VCN as an update of its name leaves it.
func afterProviderBody(name string) string {
	b, _ := json.Marshal(map[string]any{"id": vcnID, "compartmentId": vcnCompartment, "displayName": name, "cidrBlocks": []any{"10.0.0.0/16"},
		"freeformTags": map[string]any{"cic_approval": "sha256:" + strings.Repeat("c", 64)}, "lifecycleState": "AVAILABLE"})
	return string(b)
}

// hostReadAfter has the host read the object (the provider answers body, at the revision etag) and returns the projection and revision it kept.
func (e *engineFlow) hostReadAfter(t *testing.T, body, etag string) (json.RawMessage, string) {
	t.Helper()
	e.d.list, e.d.getETag = body, etag
	module := cwModule
	if !e.hermetic {
		module = e.o.mod.ID() // the real module's own observe operation
	}
	code, out := e.post("/v1/controlled-write/observed", map[string]any{"module_id": module, "resource_id": vcnID, "scope_id": vcnCompartment})
	require.Equal(t, http.StatusOK, code, "%v", out)
	rec := out["record"].(map[string]any)
	raw, err := json.Marshal(rec["observed"])
	require.NoError(t, err)
	return raw, rec["revision"].(string)
}

// The positive control and the other negatives of F-03: the state the host read after the write gives the package; a state read BEFORE the
// write, a read of another revision, and a state the host read that is not the one asked for do not.
func TestTheStateAfterAnUpdateIsTheHostsOwnReadAfterTheWrite(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.hermeticCreated(t)
	e.d.writeStatus = 200
	// a read of the object before the update: its projection is a host-read state, but of the state before
	beforeRaw, beforeEtag := e.hostReadAfter(t, afterProviderBody(vcnName), "etag-before-1")
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, hermeticUpdateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	ad := body["record"].(map[string]any)["approval_digest"].(string)
	evidence := func(observed json.RawMessage, etag string) (int, map[string]any) {
		return e.post("/v1/controlled-write/update-evidence", map[string]any{"approval_digest": ad, "observed_after": observed, "etag_after": etag})
	}
	code, out := evidence(beforeRaw, beforeEtag)
	assert.Equal(t, http.StatusUnprocessableEntity, code, "a read from before the write is not the state after it: %v", out)
	assert.Equal(t, "OBSERVED_AFTER_NOT_HOST_READ", errCode(out))

	// the host reads the object after the write, but the provider changed nothing: the state read is the old one, which is not the state asked for
	oldRaw, oldEtag := e.hostReadAfter(t, afterProviderBody(vcnName), "etag-after-0")
	code, out = evidence(oldRaw, oldEtag)
	assert.Equal(t, http.StatusUnprocessableEntity, code, "%v", out)
	assert.Equal(t, "UPDATE_PACKAGE_NOT_WRITTEN", errCode(out), "the host's own read shows the object unchanged: no package")

	// the host reads the object after the write and it is as asked: a package; a revision other than the read one is refused
	newRaw, newEtag := e.hostReadAfter(t, afterProviderBody(vcnRenamed), "etag-after-1")
	code, out = evidence(newRaw, "etag-after-other")
	assert.Equal(t, http.StatusUnprocessableEntity, code, "%v", out)
	assert.Equal(t, "OBSERVED_AFTER_NOT_HOST_READ", errCode(out))
	code, out = evidence(newRaw, newEtag)
	assert.Equal(t, http.StatusOK, code, "the positive control: %v", out)
}
