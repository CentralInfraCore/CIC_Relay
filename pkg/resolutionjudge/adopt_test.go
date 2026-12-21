package resolutionjudge

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/hostsign"
)

func adoptJudgeFor(r *read, known bool) AdoptJudge {
	d, _ := hostsign.RecordDigest(r.rec)
	return AdoptJudge{
		Judge:   Judge{NameField: "display-name", ReadOperation: "list-vcns", ReadPath: "/20160918/vcns", ScopeQueryKey: "compartmentId", NameQueryKey: "displayName", PagingHeader: "opc-next-page"},
		IDField: "id", Known: func(x string) bool { return known && x == d }, Scopes: []string{"scope-1"},
	}
}

func adoptDecisionOf(id string) *approval.AdoptDecision {
	return &approval.AdoptDecision{ScopeID: "scope-1", LogicalTarget: "vcn-main", ResourceID: id}
}

// An object is shown for adoption only by the host's own whole list read of the Decision's scope and name that lists it exactly once under
// that name; what the object's other fields say, a drift included, does not matter to the binding.
func TestAnObjectIsShownForAdoptionOnlyByTheHostsOwnReadUnderTheName(t *testing.T) {
	el := func(id, name string) string {
		return `{"id":"` + id + `","display-name":"` + name + `","lifecycleState":"WHATEVER"}`
	}
	good := newRead(`[` + el("other", "vcn-main") + `,` + el(usObj, "vcn-main") + `]`)
	check := func(r *read, known bool, d *approval.AdoptDecision) error {
		return adoptJudgeFor(r, known).JudgeAdopt(d, r.evidence(t))
	}
	require.NoError(t, check(good, true, adoptDecisionOf(usObj)), "a drifted object is shown as well as any")
	for name, tc := range map[string]struct {
		r     *read
		known bool
		d     *approval.AdoptDecision
	}{
		"a read the host does not hold":    {good, false, adoptDecisionOf(usObj)},
		"the object not listed":            {good, true, adoptDecisionOf("ocid1.absent")},
		"the object listed twice":          {newRead(`[` + el(usObj, "vcn-main") + `,` + el(usObj, "vcn-main") + `]`), true, adoptDecisionOf(usObj)},
		"the object under another name":    {newRead(`[` + el(usObj, "vcn-other") + `]`), true, adoptDecisionOf(usObj)},
		"an element without an id":         {newRead(`[{"display-name":"vcn-main"}]`), true, adoptDecisionOf(usObj)},
		"not an array":                     {newRead(`{}`), true, adoptDecisionOf(usObj)},
		"a read of another scope":          {good, true, &approval.AdoptDecision{ScopeID: "scope-2", LogicalTarget: "vcn-main", ResourceID: usObj}},
		"a read of another logical target": {good, true, &approval.AdoptDecision{ScopeID: "scope-1", LogicalTarget: "vcn-x", ResourceID: usObj}},
		"an element that is not an object": {newRead(`[3]`), true, adoptDecisionOf(usObj)},
		"a name that is not a string":      {newRead(`[{"id":"` + usObj + `","display-name":3}]`), true, adoptDecisionOf(usObj)},
	} {
		assert.Error(t, check(tc.r, tc.known, tc.d), name)
	}
	other := newRead(`[` + el(usObj, "vcn-main") + `]`)
	other.name = "vcn-other"
	other.seal()
	assert.Error(t, check(other, true, adoptDecisionOf(usObj)), "a read of another name shows nothing of this one")
	assert.Error(t, check(good, true, nil))
	assert.Error(t, (AdoptJudge{}).JudgeAdopt(adoptDecisionOf(usObj), good.evidence(t)), "an unset judge shows nothing")
	assert.Error(t, adoptJudgeFor(good, true).JudgeAdopt(adoptDecisionOf(usObj), []byte("not evidence")))
	notWhole := newRead(`[` + el(usObj, "vcn-main") + `]`)
	notWhole.headers = http.Header{"Opc-Next-Page": {"p2"}}
	notWhole.seal()
	assert.Error(t, check(notWhole, true, adoptDecisionOf(usObj)), "a listing with a next page is not whole")
}
