package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// controlledWriteRoutes are the routes of the controlled write that take a JSON body from the caller.
var controlledWriteRoutes = []string{"execute", "create", "delete", "absence", "request-evidence", "close", "update-state", "update-close", "adopt-observe", "adopt",
	"bind-created", "references", "observed", "plan", "update-evidence", "resolve", "observe"}

// rawPost posts the text as it is, as a client that does not send JSON would.
func (x *cwCreate) rawPost(path, body string) (int, map[string]any) {
	x.t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+cwToken)
	rec := httptest.NewRecorder()
	x.mux.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// Every route of the controlled write refuses what is not a request: a body that is not JSON, one with a member nobody knows, and a kind
// the relay does not have. None of them reaches the provider, and none is answered 200.
func TestEveryControlledWriteRouteRefusesAMalformedRequest(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	sent := len(e.d.seen)
	for _, r := range controlledWriteRoutes {
		path := "/v1/controlled-write/" + r
		code, out := e.rawPost(path, "this is not json")
		assert.Equal(t, http.StatusBadRequest, code, "%s: %v", r, out)
		code, out = e.rawPost(path, `{"no_such_member":1}`)
		assert.GreaterOrEqual(t, code, 400, "%s: %v", r, out)
		code, out = e.rawPost(path, `{"kind":"no-such-kind"}`)
		assert.GreaterOrEqual(t, code, 400, "%s: %v", r, out)
		code, out = e.rawPost(path, `{}`)
		assert.GreaterOrEqual(t, code, 400, "an empty request: %s: %v", r, out)
		code, out = e.rawPost(path, `{"module_id":"`+cwModule+`","approval_digest":"sha256:`+strings.Repeat("0", 64)+`","scope_id":"x","logical_target":"y","resource_id":"z"}`)
		assert.GreaterOrEqual(t, code, 400, "a request that names nothing the relay holds: %s: %v", r, out)
	}
	assert.Len(t, e.d.seen, sent, "nothing reached the provider")
}

// The same routes on a relay whose controlled write is not configured: each says so and does nothing.
func TestEveryControlledWriteRouteSaysWhenTheControlledWriteIsNotConfigured(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	closeControlledWrite()
	t.Cleanup(func() { writeKinds = nil })
	for _, r := range controlledWriteRoutes {
		code, out := e.rawPost("/v1/controlled-write/"+r, `{"module_id":"`+cwModule+`"}`)
		assert.GreaterOrEqual(t, code, 400, "%s: %v", r, out)
		assert.NotEqual(t, http.StatusOK, code, r)
	}
	assert.Len(t, e.d.seen, 0)
	require.Nil(t, writeKinds)
}
