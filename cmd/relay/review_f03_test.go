package main

import (
	"net/http"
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
