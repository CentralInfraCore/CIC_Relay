package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A body larger than the relay takes is refused by every route of the controlled write before anything is read from it.
func TestEveryControlledWriteRouteRefusesABodyLargerThanTheRelayTakes(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	big := `{"kind":"` + strings.Repeat("a", (1<<20)+10) + `"}`
	for _, r := range controlledWriteRoutes {
		code, out := e.rawPost("/v1/controlled-write/"+r, big)
		assert.Equal(t, http.StatusRequestEntityTooLarge, code, "%s: %v", r, out)
	}
	assert.Empty(t, e.d.seen)
}

// A resolution is taken only for the attempt it names, with the evidence it names, for the outcome the evidence shows: each other way is
// refused before the ledger is touched or by the judge after, and the uncertain write stays uncertain.
func TestAResolutionIsRefusedForAnAttemptOrEvidenceOrOutcomeThatIsNotTheOnesItNames(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad, dd, target := e.uncertainCreate(t, 400)
	ev := e.keptEvidence(t, ad)
	resolve := func(b map[string]any) (int, map[string]any) { return e.post("/v1/controlled-write/resolve", b) }

	// another Approval's attempt is none
	other := "sha256:" + strings.Repeat("f", 64)
	code, out := resolve(e.resolveWriteBody(t, other, dd, target, "NOT_EFFECTED", ev, "a"))
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	// a Decision of no resolution, and one of no kind
	body := e.resolveWriteBody(t, ad, dd, target, "NOT_EFFECTED", ev, "b")
	body["decision"] = map[string]any{"kind": "nothing"}
	code, out = resolve(body)
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	// evidence that is not base64, and evidence that is not the host's record
	body = e.resolveWriteBody(t, ad, dd, target, "NOT_EFFECTED", ev, "c")
	body["evidence_base64"] = "not base64!"
	code, out = resolve(body)
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	foreign := []byte(`{"kind":"nothing"}`)
	code, out = resolve(e.resolveWriteBody(t, ad, dd, target, "NOT_EFFECTED", foreign, "d"))
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	// the provider refused the request: it is not shown as effected
	code, out = resolve(e.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "e"))
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	assert.Equal(t, "UNCERTAIN", e.ledgerState(ad), "none of these resolved the create")

	// and the one that is right is taken
	code, out = resolve(e.resolveWriteBody(t, ad, dd, target, "NOT_EFFECTED", ev, "f"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, true, out["resolved"])
	assert.NotEqual(t, "UNCERTAIN", e.ledgerState(ad))
}

// The references route answers the identifiers the ledger's bindings give for a desired state, and refuses one that is none.
func TestTheReferencesRouteRefusesADesiredStateThatIsNone(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.documents()
	code, out := e.post("/v1/controlled-write/references", map[string]any{"scs": "not a change set"})
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	code, out = e.post("/v1/controlled-write/references", map[string]any{"scs": map[string]any{"kind": "nothing"}})
	assert.GreaterOrEqual(t, code, 400, "%v", out)
	code, out = e.post("/v1/controlled-write/references", map[string]any{"scs": json.RawMessage(e.scsRaw)})
	assert.Less(t, code, 500, "a desired state with no references is no server error: %v", out)
}
