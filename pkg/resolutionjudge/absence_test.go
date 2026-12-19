package resolutionjudge

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/hostsign"
)

const (
	delApproval = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	delID       = "ocid1.vcn.oc1..aaaa"
	reqDig      = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
)

// absenceJudge knows the records it is given, in the order they are given, with the request before all of them.
func absenceJudge(t *testing.T, reads ...*read) AbsenceJudge {
	order := map[string]int{reqDig: 1}
	for i, r := range reads {
		if d, err := hostsign.RecordDigest(r.rec); err == nil { // a record without a digest is one the evidence cannot name
			order[d] = i + 2
		}
	}
	return AbsenceJudge{Judge: Judge{NameField: "display-name", ReadOperation: "list-vcns", ReadPath: "/20160918/vcns", ScopeQueryKey: "compartmentId", NameQueryKey: "displayName", PagingHeader: "opc-next-page"},
		IDField: "id", StateField: "lifecycle-state", TerminalStates: []string{"TERMINATED"}, ProgressStates: []string{"TERMINATING"},
		Known:     func(d string) bool { _, ok := order[d]; return ok && d != reqDig },
		SeqOf:     func(d string) (int, bool) { s, ok := order[d]; return s, ok },
		RequestOf: func(a string) (string, bool) { return reqDig, a == delApproval }}
}

func elem(id, state string) string {
	return `{"display-name":"vcn-main","id":"` + id + `","lifecycle-state":"` + state + `"}`
}

func classify(t *testing.T, items string) (string, error) {
	r := newRead(items)
	return absenceJudge(t, r).Classify(r.evidence(t), "scope-1", "vcn-main", delID, reqDig)
}

// Absence, the delete still going and the object still there are three different things, and the listing alone cannot say more than
// it shows.
func TestWhatAListingShowsOfADeletedObject(t *testing.T) {
	for name, tc := range map[string]struct{ items, class string }{
		"not listed":             {`[]`, ClassAbsent},
		"other objects only":     {`[` + elem("ocid1.vcn.oc1..zzzz", "AVAILABLE") + `]`, ClassAbsent},
		"listed as terminated":   {`[` + elem(delID, "TERMINATED") + `]`, ClassAbsent},
		"listed as terminating":  {`[` + elem(delID, "TERMINATING") + `]`, ClassInProgress},
		"listed as available":    {`[` + elem(delID, "AVAILABLE") + `]`, ClassPresent},
		"listed as provisioning": {`[` + elem(delID, "PROVISIONING") + `]`, ClassPresent},
	} {
		class, err := classify(t, tc.items)
		require.NoError(t, err, name)
		assert.Equal(t, tc.class, class, name)
	}
	for name, items := range map[string]string{
		"the id twice":         `[` + elem(delID, "TERMINATED") + `,` + elem(delID, "AVAILABLE") + `]`,
		"an element w/o state": `[{"display-name":"vcn-main","id":"` + delID + `"}]`,
		"an element w/o id":    `[{"display-name":"vcn-main"}]`,
		"not an array":         `{}`,
	} {
		class, err := classify(t, items)
		require.Error(t, err, name)
		assert.Equal(t, ClassNotObservable, class, name)
	}
}

// Whatever would make the listing less than the host's whole, ordered read is NOT_OBSERVABLE, never absence.
func TestAReadThatIsNotTheHostsWholeAndLaterReadIsNotObservable(t *testing.T) {
	mutate := map[string]func(r *read){
		"a denied read":      func(r *read) { r.rec.Decision = "denied" },
		"answered 404":       func(r *read) { s := 404; r.rec.Status = &s },
		"another operation":  func(r *read) { r.rec.Intent.Operation = "list-subnets" },
		"another scope":      func(r *read) { r.scope = "scope-2"; r.seal() },
		"another name":       func(r *read) { r.name = "other"; r.seal() },
		"the paging present": func(r *read) { r.headers = map[string][]string{"Opc-Next-Page": {"x"}}; r.seal() },
		"not form 3":         func(r *read) { r.rec.RecordVersion = hostsign.RecordFormQuery },
		"another body":       func(r *read) { r.body = []byte(`[` + elem(delID, "AVAILABLE") + `]`) },
		"headers of a body":  func(r *read) { r.hdoc = []byte(`{}`) },
	}
	for name, m := range mutate {
		r := newRead(`[]`)
		m(r)
		class, err := absenceJudge(t, r).Classify(r.evidence(t), "scope-1", "vcn-main", delID, reqDig)
		require.Error(t, err, name)
		assert.Equal(t, ClassNotObservable, class, name)
	}
	r := newRead(`[]`)
	good := absenceJudge(t, r)
	class, err := good.Classify(r.evidence(t), "scope-1", "vcn-main", delID, reqDig)
	require.NoError(t, err, "positive control")
	assert.Equal(t, ClassAbsent, class)
	// a record the host does not hold, a read that is not after the request, an unordered log
	unknown := good
	unknown.Known = func(string) bool { return false }
	_, err = unknown.Classify(r.evidence(t), "scope-1", "vcn-main", delID, reqDig)
	assert.ErrorContains(t, err, "not shown to be its own")
	_, err = good.Classify(r.evidence(t), "scope-1", "vcn-main", delID, "sha256:2222222222222222222222222222222222222222222222222222222222222222")
	assert.ErrorContains(t, err, "after the request")
	early := good
	d, _ := hostsign.RecordDigest(r.rec)
	early.SeqOf = func(x string) (int, bool) {
		if x == d {
			return 1, true
		}
		return 2, true
	}
	_, err = early.Classify(r.evidence(t), "scope-1", "vcn-main", delID, reqDig)
	assert.ErrorContains(t, err, "after the request", "a read made before the request shows nothing of it")
	noOrder := good
	noOrder.SeqOf = nil
	_, err = noOrder.Classify(r.evidence(t), "scope-1", "vcn-main", delID, reqDig)
	assert.ErrorContains(t, err, "order")
	// the object of another scope and name
	_, err = good.Classify(r.evidence(t), "scope-2", "vcn-main", delID, reqDig)
	assert.Error(t, err)
}

func deleteDec(min uint64) *approval.DeleteDecision {
	return &approval.DeleteDecision{ScopeID: "scope-1", LogicalTarget: "vcn-main", Target: approval.Target{Operation: "delete-vcn", ResourceID: delID},
		AbsenceOperation: "list-vcns", MinObservations: min}
}

// The closing is judged on all the observations the Decision needs, each one absent, none repeated.
func TestTheClosingNeedsEveryObservationTheDecisionAsksFor(t *testing.T) {
	a, b := newRead(`[]`), newRead(`[`+elem(delID, "TERMINATED")+`]`)
	b.rec.InteractionID = "i-2"
	c := newRead(`[` + elem(delID, "TERMINATING") + `]`)
	c.rec.InteractionID = "i-3"
	closing := &approval.AbsenceCloseDecision{Class: approval.AbsenceConfirmed}
	ev := func(rs ...*read) []byte {
		var obs [][]byte
		for _, r := range rs {
			obs = append(obs, r.evidence(t))
		}
		out, err := AssembleAbsence(obs...)
		require.NoError(t, err)
		return out
	}
	jg := absenceJudge(t, a, b, c)
	require.NoError(t, jg.JudgeAbsence(deleteDec(1), delApproval, closing, ev(a)))
	require.NoError(t, jg.JudgeAbsence(deleteDec(2), delApproval, closing, ev(a, b)))
	assert.ErrorContains(t, jg.JudgeAbsence(deleteDec(2), delApproval, closing, ev(a)), "needs 2")
	assert.ErrorContains(t, jg.JudgeAbsence(deleteDec(2), delApproval, closing, ev(a, a)), "repeats")
	assert.ErrorContains(t, jg.JudgeAbsence(deleteDec(2), delApproval, closing, ev(a, c)), ClassInProgress, "one observation still going")
	assert.ErrorContains(t, jg.JudgeAbsence(deleteDec(1), delApproval, &approval.AbsenceCloseDecision{Class: "NOT_OBSERVABLE"}, ev(a)), "only")
	other := deleteDec(1)
	other.AbsenceOperation = "list-subnets"
	assert.ErrorContains(t, jg.JudgeAbsence(other, delApproval, closing, ev(a)), "pinned")
	assert.Error(t, jg.JudgeAbsence(deleteDec(1), delApproval, closing, []byte(`{"kind":"x"}`)))
	assert.ErrorContains(t, jg.JudgeAbsence(deleteDec(1), "sha256:4444444444444444444444444444444444444444444444444444444444444444", closing, ev(a)), "no record of a delete request")
	noReq := jg
	noReq.RequestOf = nil
	assert.ErrorContains(t, noReq.JudgeAbsence(deleteDec(1), delApproval, closing, ev(a)), "not known")
	recs, err := ObservationRecords(ev(a, b))
	require.NoError(t, err)
	assert.Len(t, recs, 2)
}
