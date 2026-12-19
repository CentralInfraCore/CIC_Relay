package resolutionjudge

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/realizationrel"
)

const usObj = "ocid1.vcn.oc1..aaaa"

// usJudge knows the read it is given, ordered after the request.
func usJudge(r *read) UpdateStateJudge {
	d, _ := hostsign.RecordDigest(r.rec)
	order := map[string]int{reqDig: 1, d: 2}
	return UpdateStateJudge{
		Judge:   Judge{ReadOperation: "list-vcns", ReadPath: "/20160918/vcns", ScopeQueryKey: "compartmentId", NameQueryKey: "displayName", PagingHeader: "opc-next-page"},
		IDField: "id", Projection: map[string]string{"name": "display-name", "tags.owner": "freeform.owner"},
		Known:     func(x string) bool { _, ok := order[x]; return ok && x != reqDig },
		SeqOf:     func(x string) (int, bool) { s, ok := order[x]; return s, ok },
		RequestOf: func(a string) (string, bool) { return reqDig, a == delApproval },
		Scopes:    []string{"scope-1"},
	}
}

func usDecision() *approval.Decision {
	d := &approval.Decision{}
	d.Target.ResourceID = usObj
	return d
}

func usSCS(changes map[string]realizationrel.Change) *realizationrel.SCS {
	return &realizationrel.SCS{Changes: changes}
}

func usEl(id, name, owner string) string {
	return `{"id":"` + id + `","display-name":"` + name + `","freeform":{"owner":"` + owner + `"}}`
}

// The state after an accepted update is shown only by the host's own read, after the request, listing the object once with EVERY changed
// field as asked; what no pinned field shows is not shown, and a removal is never shown by a listing.
func TestTheStateAfterAnUpdateIsShownFieldByFieldOrNotAtAll(t *testing.T) {
	rename := map[string]realizationrel.Change{"name": {From: "a", HasFrom: true, To: "b", HasTo: true}}
	both := map[string]realizationrel.Change{"name": {To: "b", HasTo: true}, "tags.owner": {To: "me", HasTo: true}}
	good := newRead(`[` + usEl("ocid1.other", "x", "y") + `,` + usEl(usObj, "b", "me") + `]`)
	check := func(r *read, scs *realizationrel.SCS) error {
		return usJudge(r).JudgeUpdateState(usDecision(), delApproval, scs, r.evidence(t))
	}
	require.NoError(t, check(good, usSCS(rename)))
	require.NoError(t, check(good, usSCS(both)))

	for name, tc := range map[string]struct {
		items string
		scs   map[string]realizationrel.Change
	}{
		"the old name still listed":       {`[` + usEl(usObj, "a", "me") + `]`, rename},
		"one of two changes not shown":    {`[` + usEl(usObj, "b", "someone") + `]`, both},
		"the object not listed":           {`[` + usEl("ocid1.other", "b", "me") + `]`, rename},
		"the object listed twice":         {`[` + usEl(usObj, "b", "me") + `,` + usEl(usObj, "b", "me") + `]`, rename},
		"a change with no pinned field":   {`[` + usEl(usObj, "b", "me") + `]`, map[string]realizationrel.Change{"cidr": {To: "10.0.0.0/16", HasTo: true}}},
		"a removal":                       {`[` + usEl(usObj, "b", "me") + `]`, map[string]realizationrel.Change{"name": {From: "a", HasFrom: true}}},
		"no change at all":                {`[` + usEl(usObj, "b", "me") + `]`, nil},
		"a removal over a null":           {`[{"id":"` + usObj + `","display-name":null}]`, map[string]realizationrel.Change{"name": {From: "a", HasFrom: true}}},
		"a value of another type":         {`[{"id":"` + usObj + `","display-name":3}]`, rename},
		"a listed member that is missing": {`[{"id":"` + usObj + `"}]`, rename},
		"not an array":                    {`{}`, rename},
	} {
		assert.Error(t, check(newRead(tc.items), usSCS(tc.scs)), name)
	}

	// the read itself: not whole, not the pinned one, not the host's own, not after the request, not of a pinned scope
	for name, mut := range map[string]func(r *read){
		"a denied read":      func(r *read) { r.rec.Decision = "denied" },
		"answered 404":       func(r *read) { s := 404; r.rec.Status = &s },
		"another operation":  func(r *read) { r.rec.Intent.Operation = "list-subnets" },
		"the paging present": func(r *read) { r.headers = map[string][]string{"Opc-Next-Page": {"x"}}; r.seal() },
		"another scope":      func(r *read) { r.scope = "scope-2"; r.seal() },
		"another body":       func(r *read) { r.body = []byte(`[` + usEl(usObj, "a", "me") + `]`) },
	} {
		r := newRead(`[` + usEl(usObj, "b", "me") + `]`)
		mut(r)
		assert.Error(t, check(r, usSCS(rename)), name)
	}
	r := newRead(`[` + usEl(usObj, "b", "me") + `]`)
	j := usJudge(r)
	ev := r.evidence(t)
	j.Known = func(string) bool { return false }
	assert.Error(t, j.JudgeUpdateState(usDecision(), delApproval, usSCS(rename), ev), "a read the host does not hold")
	j = usJudge(r)
	j.SeqOf = func(string) (int, bool) { return 1, true }
	assert.Error(t, j.JudgeUpdateState(usDecision(), delApproval, usSCS(rename), ev), "a read not after the request")
	j = usJudge(r)
	assert.Error(t, j.JudgeUpdateState(usDecision(), "sha256:"+"9999999999999999999999999999999999999999999999999999999999999999", usSCS(rename), ev), "another update")
	assert.Error(t, UpdateStateJudge{}.JudgeUpdateState(usDecision(), delApproval, usSCS(rename), ev), "a judge that is not set")
	j = usJudge(r)
	j.Projection = nil
	assert.Error(t, j.JudgeUpdateState(usDecision(), delApproval, usSCS(rename), ev))
}
