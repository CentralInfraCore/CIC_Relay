package realizationrel

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// v3Doc is baseDoc as a KindContractV3 contract: every member declares create_only, options.shape and labels.zone are
// create-only (the most specific pattern wins over options.* and labels.*).
func v3Doc() map[string]any {
	d := baseDoc()
	d["kind"] = KindContractV3
	for _, m := range d["members"].([]any) {
		mm := m.(map[string]any)
		mm["create_only"] = []any{}
		switch mm["body_member"] {
		case "options":
			mm["create_only"] = []any{"options.shape"}
		case "labels":
			mm["create_only"] = []any{"labels.zone"}
		}
	}
	return d
}

func chg(to any) Change { return Change{To: to, HasTo: true} }

func TestV3AdmissionAndDigests(t *testing.T) {
	rawV2 := marshal(t, baseDoc())
	d2, err := DigestOf(rawV2)
	require.NoError(t, err)
	raw3 := marshal(t, v3Doc())
	d3, err := DigestOf(raw3)
	require.NoError(t, err)
	assert.NotEqual(t, d2, d3, "a new kind is a new digest")
	// the V2 contract is untouched by V3 existing: still admitted, same digest, still no create-only
	a2, err := Admit(rawV2, []string{d2})
	require.NoError(t, err)
	assert.Equal(t, d2, a2.Digest())
	a3, err := Admit(raw3, []string{d3})
	require.NoError(t, err)
	assert.Equal(t, d3, a3.Digest())
	// the canonical bytes of a V3 contract name the kind and carry create_only for every member, an empty list included
	var canon map[string]any
	require.NoError(t, json.Unmarshal(a3.Canonical(), &canon))
	assert.Equal(t, KindContractV3, canon["kind"])
	for _, m := range canon["members"].([]any) {
		_, has := m.(map[string]any)["create_only"]
		assert.True(t, has)
	}
	var canon2 map[string]any
	require.NoError(t, json.Unmarshal(a2.Canonical(), &canon2))
	assert.Equal(t, KindContract, canon2["kind"])
	for _, m := range canon2["members"].([]any) {
		_, has := m.(map[string]any)["create_only"]
		assert.False(t, has, "a V2 contract never carries create_only")
	}
}

func TestV3AdmissionRefusals(t *testing.T) {
	cases := []struct {
		name string
		code Code
		mut  func(d map[string]any)
	}{
		{"create_only in a V2 contract", CodeContractMalformed, func(d map[string]any) { d["kind"] = KindContract }},
		{"V3 member without create_only", CodeContractMalformed, func(d map[string]any) { delete(mem(d, "size"), "create_only") }},
		{"V3 member with null create_only", CodeContractMalformed, func(d map[string]any) { mem(d, "size")["create_only"] = nil }},
		{"create_only outside its body member", CodeContractMalformed, func(d map[string]any) { mem(d, "labels")["create_only"] = []any{"options.shape"} }},
		{"create_only listed twice", CodeContractMalformed, func(d map[string]any) { mem(d, "options")["create_only"] = []any{"options.shape", "options.shape"} }},
		{"create_only and mutable match one path with one specificity", CodeContractClassOverlap, func(d map[string]any) { mem(d, "options")["create_only"] = []any{"options.*"} }},
		{"create_only and reserved match one path with one specificity", CodeContractClassOverlap, func(d map[string]any) { mem(d, "options")["create_only"] = []any{"options.locked"} }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := v3Doc()
			c.mut(d)
			raw := marshal(t, d)
			dg, derr := DigestOf(raw)
			if derr != nil {
				expect(t, derr, c.code)
				return
			}
			_, err := Admit(raw, []string{dg})
			require.Error(t, err)
			expect(t, err, c.code)
		})
	}
	t.Run("positive control", func(t *testing.T) { admit(t, v3Doc()) })
}

func TestCreateMaySetACreateOnlyPath(t *testing.T) {
	a := admit(t, v3Doc())
	e, err := DeriveCreate(a, &SCS{Changes: map[string]Change{"opts.shape": chg("round"), "opts.a": chg(1)}})
	require.NoError(t, err)
	assert.Equal(t, `{"labels":{},"options":{"a":1,"shape":"round"}}`, bodyString(e))
	// a create of a whole-map member with a create-only key
	e, err = DeriveCreate(a, &SCS{Changes: map[string]Change{"tags.zone": chg("z"), "tags.env": chg("prod")}})
	require.NoError(t, err)
	assert.Equal(t, `{"labels":{"env":"prod","zone":"z"}}`, bodyString(e))
	// a reserved or an uncovered path is still refused for a create
	_, err = DeriveCreate(a, &SCS{Changes: map[string]Change{"opts.locked": chg("x")}})
	expect(t, err, CodeDeriveNotMutable)
	// a V2 contract has no create-only class: the same path is whatever V2 made it
	_, err = DeriveCreate(admit(t, baseDoc()), &SCS{Changes: map[string]Change{"opts.locked": chg("x")}})
	expect(t, err, CodeDeriveNotMutable)
}

func TestUpdateNeverChangesACreateOnlyPath(t *testing.T) {
	a := admit(t, v3Doc())
	obs := baseObserved()
	obs["opts.shape"] = "round"
	obs["tags.zone"] = "z"
	// a change to it is refused with its own code
	_, err := Derive(a, obs, &SCS{Changes: map[string]Change{"opts.shape": {From: "round", HasFrom: true, To: "square", HasTo: true}}})
	expect(t, err, CodeDeriveCreateOnly)
	// control: an ordinary change of the same member works, and the body does not carry the create-only value
	delete(obs, "tags.zone") // a carried whole-map member would otherwise be refused first; that is the next case
	e, err := Derive(a, obs, pres(&SCS{Changes: map[string]Change{"opts.a": {From: 1, HasFrom: true, To: 2, HasTo: true}}}))
	require.NoError(t, err)
	assert.Equal(t, `{`+carriedLabels+`,"options":{"a":2}}`, bodyString(e), "an update never sends a create-only value")
	obs["tags.zone"] = "z"
	// a whole-map member that observed one cannot be replaced without a statement the contract does not make
	_, err = Derive(a, obs, pres(&SCS{Changes: map[string]Change{"tags.env": {From: "drift", HasFrom: true, To: "prod", HasTo: true}}}))
	expect(t, err, CodeDeriveCreateOnlyInReplace)
	// the same update without the create-only value observed is fine (control)
	delete(obs, "tags.zone")
	_, err = Derive(a, obs, pres(&SCS{Changes: map[string]Change{"tags.env": {From: "drift", HasFrom: true, To: "prod", HasTo: true}}}))
	require.NoError(t, err)
}

func TestPostStateWatchesACreateOnlyValue(t *testing.T) {
	a := admit(t, v3Doc())
	o1 := baseObserved()
	o1["opts.shape"] = "round"
	scs := &SCS{Changes: map[string]Change{"opts.a": {From: 1, HasFrom: true, To: 2, HasTo: true}}}
	o2 := baseObserved()
	o2["opts.shape"] = "round"
	o2["opts.a"] = 2
	require.NoError(t, PostStateMatches(a, o1, o2, scs))
	o2["opts.shape"] = "square"
	expect(t, PostStateMatches(a, o1, o2, scs), CodePostStateMismatch)
}

// A carried path is set by the create and repeated unchanged by an update, which cannot change it: the correlation marker of a whole-map
// member (a provider whose update replaces the map has to be sent the marker again) is such a path.
func TestACarriedPathIsSetByACreateAndNeverChangedByAnUpdate(t *testing.T) {
	d := v3Doc()
	m := mem(d, "labels")
	m["mutable"], m["create_only"], m["carried"] = []any{"labels.env"}, []any{}, []any{"labels.marker"}
	a := admit(t, d)
	create := &SCS{Changes: map[string]Change{"tags.env": {To: "prod", HasTo: true}, "tags.marker": {To: "m1", HasTo: true}}}
	e, err := DeriveCreate(a, create)
	require.NoError(t, err)
	assert.Equal(t, `{"labels":{"env":"prod","marker":"m1"}}`, bodyString(e), "a create sets the carried marker")

	obs := map[string]any{"tags.env": "dev", "tags.marker": "m1"}
	change := func(to string) *SCS {
		return &SCS{Changes: map[string]Change{"tags.env": {From: "dev", HasFrom: true, To: to, HasTo: true}}, Preserve: map[string]any{"tags.marker": "m1"}}
	}
	e, err = Derive(a, obs, change("prod"))
	require.NoError(t, err)
	assert.Equal(t, `{"labels":{"env":"prod","marker":"m1"}}`, bodyString(e), "an update sends the marker again, unchanged")

	_, err = Derive(a, obs, &SCS{Changes: map[string]Change{"tags.marker": {From: "m1", HasFrom: true, To: "m2", HasTo: true}}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), CodeDeriveNotMutable, "an update cannot change the marker")
	_, err = Derive(a, obs, &SCS{Changes: map[string]Change{"tags.env": {From: "dev", HasFrom: true, To: "prod", HasTo: true}}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), CodeDeriveCarriedNotPres, "an update that does not preserve the marker is refused: replacing the map would drop it")
}

// The emitted-bytes check accepts a carried value the create's own SCS adds, and nothing else that is not preserved.
func TestTheEmittedCheckAcceptsACarriedValueTheCreateAdds(t *testing.T) {
	d := v3Doc()
	m := mem(d, "labels")
	m["mutable"], m["create_only"], m["carried"] = []any{"labels.env"}, []any{}, []any{"labels.marker"}
	a := admit(t, d)
	add := &SCS{Changes: map[string]Change{"tags.marker": {To: "m1", HasTo: true}}}
	require.NoError(t, CheckEmittedCarried(a, []byte(`{"labels":{"marker":"m1"}}`), add))
	require.Error(t, CheckEmittedCarried(a, []byte(`{"labels":{"marker":"m2"}}`), add), "a value other than the one the SCS adds")
	require.Error(t, CheckEmittedCarried(a, []byte(`{"labels":{"marker":"m1"}}`), &SCS{Changes: map[string]Change{"tags.env": {To: "x", HasTo: true}}}), "nothing adds or preserves it")
	moved := &SCS{Changes: map[string]Change{"tags.marker": {From: "m0", HasFrom: true, To: "m1", HasTo: true}}}
	require.Error(t, CheckEmittedCarried(a, []byte(`{"labels":{"marker":"m1"}}`), moved), "a change of a carried value is no addition")
}
