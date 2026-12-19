package resolutionjudge

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
)

const target = "create-vcn|create@scope-1/vcn-main"

func decision(outcome string) *approval.ResolutionDecision {
	return &approval.ResolutionDecision{Target: target, Outcome: outcome}
}

func doc(extra string) []byte {
	return []byte(`{"kind":"CICResolutionObservationV0","scope_id":"scope-1","logical_target":"vcn-main","has_more":false,` + extra + `}`)
}

var j = Judge{Operation: "create-vcn", NameField: "display-name"}

func TestTheJudgeDerivesPresenceFromTheListing(t *testing.T) {
	present := doc(`"items":[{"display-name":"other"},{"display-name":"vcn-main","id":"x"}]`)
	absent := doc(`"items":[{"display-name":"other"}]`)
	empty := doc(`"items":[]`)
	require.NoError(t, j.Judge(decision("EFFECTED"), present))
	require.NoError(t, j.Judge(decision("NOT_EFFECTED"), absent))
	require.NoError(t, j.Judge(decision("NOT_EFFECTED"), empty))
	for name, c := range map[string]struct {
		outcome string
		ev      []byte
	}{
		"effected, but absent":    {"EFFECTED", absent},
		"effected, but empty":     {"EFFECTED", empty},
		"not effected, but there": {"NOT_EFFECTED", present},
		"several of the name":     {"EFFECTED", doc(`"items":[{"display-name":"vcn-main"},{"display-name":"vcn-main"}]`)},
		"several, not effected":   {"NOT_EFFECTED", doc(`"items":[{"display-name":"vcn-main"},{"display-name":"vcn-main"}]`)},
	} {
		err := j.Judge(decision(c.outcome), c.ev)
		require.Error(t, err, name)
		assert.True(t, errors.Is(err, ErrEvidence), name)
	}
}

func TestTheJudgeRefusesWhatItCannotRead(t *testing.T) {
	ok := `"items":[{"display-name":"vcn-main"}]`
	for name, ev := range map[string][]byte{
		"another page":                []byte(`{"kind":"CICResolutionObservationV0","scope_id":"scope-1","logical_target":"vcn-main","has_more":true,` + ok + `}`),
		"no has_more":                 []byte(`{"kind":"CICResolutionObservationV0","scope_id":"scope-1","logical_target":"vcn-main",` + ok + `}`),
		"no items":                    doc(``)[:0],
		"items missing":               []byte(`{"kind":"CICResolutionObservationV0","scope_id":"scope-1","logical_target":"vcn-main","has_more":false}`),
		"another kind":                []byte(`{"kind":"X","scope_id":"scope-1","logical_target":"vcn-main","has_more":false,` + ok + `}`),
		"another scope":               []byte(`{"kind":"CICResolutionObservationV0","scope_id":"scope-2","logical_target":"vcn-main","has_more":false,` + ok + `}`),
		"another name":                []byte(`{"kind":"CICResolutionObservationV0","scope_id":"scope-1","logical_target":"vcn-x","has_more":false,` + ok + `}`),
		"a separator in a name":       []byte(`{"kind":"CICResolutionObservationV0","scope_id":"scope-1","logical_target":"a/b","has_more":false,` + ok + `}`),
		"an unknown member":           doc(ok + `,"present":true`),
		"trailing data":               append(doc(ok), []byte(` {}`)...),
		"an element without the name": doc(`"items":[{"id":"x"}]`),
		"a name that is a number":     doc(`"items":[{"display-name":7}]`),
		"an element that is not one":  doc(`"items":["vcn-main"]`),
		"not json":                    []byte("vcn-main exists"),
	} {
		require.Error(t, j.Judge(decision("EFFECTED"), ev), name)
	}
	assert.Error(t, Judge{}.Judge(decision("EFFECTED"), doc(`"items":[]`)), "an unset judge decides nothing")
	assert.Error(t, j.Judge(nil, doc(`"items":[]`)))
}

func TestTheReasonsAreTheRightOnes(t *testing.T) {
	several := doc(`"items":[{"display-name":"vcn-main"},{"display-name":"vcn-main"}]`)
	assert.ErrorContains(t, j.Judge(decision("EFFECTED"), several), "2 elements carry the name")
	assert.ErrorContains(t, j.Judge(decision("EFFECTED"), doc(`"items":[]`)), "holds no object")
	assert.ErrorContains(t, j.Judge(decision("NOT_EFFECTED"), doc(`"items":[{"display-name":"vcn-main"}]`)), "holds the object")
	// an absent listing is not an empty one: nothing was read
	missing := []byte(`{"kind":"CICResolutionObservationV0","scope_id":"scope-1","logical_target":"vcn-main","has_more":false}`)
	assert.ErrorContains(t, j.Judge(decision("NOT_EFFECTED"), missing), "items is required")
	assert.ErrorContains(t, j.Judge(decision("NOT_EFFECTED"), []byte(`{"kind":"CICResolutionObservationV0","scope_id":"scope-1","logical_target":"vcn-main","has_more":false,"items":null}`)), "items is required")
}
