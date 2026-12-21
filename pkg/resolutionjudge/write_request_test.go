package resolutionjudge

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/hostsign"
)

const (
	wrCreateOp = "create-vcn"
	wrUpdateOp = "update-vcn"
	wrCreateT  = "create-vcn|create@comp-1/vcn-main"
	wrUpdateT  = "update-vcn|ocid1.vcn.x"
)

// wrBody is the digest of the request body the host retained of the write.
var wrBody = sha([]byte("the body the host sent"))

func wrBodyOf(string) (string, bool) { return wrBody, true }

func wrRecord(method, path, op, id string, status *int) hostsign.Record {
	a, d := drApp, drDec
	b := wrBody
	return hostsign.Record{RequestBodySHA256: &b, InteractionID: "i-1", Seq: 4, Decision: "allowed", Method: method, Host: "h", PathSHA256: sha([]byte(path)), Status: status,
		PolicyDigest: sha([]byte("p")), ProfileDigest: sha([]byte("q")), SigningProfileDigest: sha([]byte("s")),
		Intent: hostsign.RecordIntent{Operation: op, ResourceID: id, BindingDigest: drBinding, ApprovalDigest: &a, DecisionDigest: &d}}
}

func wrCreateJudge(known bool) WriteRequestJudge {
	return WriteRequestJudge{Creates: true, Operation: wrCreateOp, BindingDigest: drBinding, Method: "POST", Path: "/20160918/vcns",
		AcceptedStatuses: []int{200, 201}, RefusedStatuses: []int{400, 409}, Known: func(string) bool { return known }, BodyOf: wrBodyOf}
}

func wrUpdateJudge(known bool) WriteRequestJudge {
	return WriteRequestJudge{Operation: wrUpdateOp, BindingDigest: drBinding, Method: "PUT", PathTemplate: "/20160918/vcns/{id}", Placeholder: "{id}",
		AcceptedStatuses: []int{200}, RefusedStatuses: []int{412}, Known: func(string) bool { return known }, BodyOf: wrBodyOf}
}

func wrDec(target, outcome string) *approval.ResolutionDecision {
	return &approval.ResolutionDecision{UncertainApprovalDigest: drApp, UncertainDecisionDigest: drDec, Target: target, Outcome: outcome}
}

func wrEv(t *testing.T, r hostsign.Record) []byte {
	t.Helper()
	b, err := AssembleWriteRequest(r)
	require.NoError(t, err)
	return b
}

// A create is decided as refused only, by a pinned refusal; that it took effect is the marker's to show, never an answer's.
func TestACreateIsDecidedAsRefusedOnlyByAPinnedRefusal(t *testing.T) {
	j := wrCreateJudge(true)
	rec := func(st int) []byte { return wrEv(t, wrRecord("POST", "/20160918/vcns", wrCreateOp, "", intp(st))) }
	assert.NoError(t, j.Judge(wrDec(wrCreateT, "NOT_EFFECTED"), rec(409)))
	assert.NoError(t, j.Judge(wrDec(wrCreateT, "NOT_EFFECTED"), rec(400)))
	for _, st := range []int{200, 201, 404, 422, 500} {
		assert.Error(t, j.Judge(wrDec(wrCreateT, "NOT_EFFECTED"), rec(st)), "%d", st)
	}
	for _, st := range []int{200, 201, 409} {
		assert.Error(t, j.Judge(wrDec(wrCreateT, "EFFECTED"), rec(st)), "an accepted create is not shown by the answer (%d)", st)
	}
}

// An update is decided both ways, by the pinned answers only.
func TestAnUpdateIsDecidedByThePinnedAnswersOnly(t *testing.T) {
	j := wrUpdateJudge(true)
	rec := func(st int) []byte {
		return wrEv(t, wrRecord("PUT", "/20160918/vcns/ocid1.vcn.x", wrUpdateOp, "ocid1.vcn.x", intp(st)))
	}
	assert.NoError(t, j.Judge(wrDec(wrUpdateT, "EFFECTED"), rec(200)))
	assert.NoError(t, j.Judge(wrDec(wrUpdateT, "NOT_EFFECTED"), rec(412)))
	assert.Error(t, j.Judge(wrDec(wrUpdateT, "NOT_EFFECTED"), rec(200)))
	assert.Error(t, j.Judge(wrDec(wrUpdateT, "EFFECTED"), rec(412)))
	for _, st := range []int{201, 202, 204, 404, 409, 429, 500, 503} {
		assert.Error(t, j.Judge(wrDec(wrUpdateT, "EFFECTED"), rec(st)), "%d", st)
		assert.Error(t, j.Judge(wrDec(wrUpdateT, "NOT_EFFECTED"), rec(st)), "%d", st)
	}
	assert.Error(t, j.Judge(wrDec(wrUpdateT, "MAYBE"), rec(200)))
}

// Every record that is not this request's decides nothing.
func TestARecordThatIsNotThisWritesDecidesNothing(t *testing.T) {
	good := wrRecord("PUT", "/20160918/vcns/ocid1.vcn.x", wrUpdateOp, "ocid1.vcn.x", intp(200))
	d := wrDec(wrUpdateT, "EFFECTED")
	require.NoError(t, wrUpdateJudge(true).Judge(d, wrEv(t, good)))
	mut := map[string]func(r *hostsign.Record){
		"denied":        func(r *hostsign.Record) { r.Decision = "denied" },
		"failed":        func(r *hostsign.Record) { r.Decision = "failed" },
		"other method":  func(r *hostsign.Record) { r.Method = "POST" },
		"other path":    func(r *hostsign.Record) { r.PathSHA256 = sha([]byte("/other")) },
		"other op":      func(r *hostsign.Record) { r.Intent.Operation = "other" },
		"other binding": func(r *hostsign.Record) { r.Intent.BindingDigest = "sha256:" + drApp[7:] },
		"other object":  func(r *hostsign.Record) { r.Intent.ResourceID = "ocid1.vcn.y" },
		"no approval":   func(r *hostsign.Record) { r.Intent.ApprovalDigest = nil },
		"no decision":   func(r *hostsign.Record) { r.Intent.DecisionDigest = nil },
		"other approval": func(r *hostsign.Record) {
			x := drDec
			r.Intent.ApprovalDigest = &x
		},
		"other decision": func(r *hostsign.Record) {
			x := drApp
			r.Intent.DecisionDigest = &x
		},
		"no status":      func(r *hostsign.Record) { r.Status = nil },
		"no body digest": func(r *hostsign.Record) { r.RequestBodySHA256 = nil },
		"another body": func(r *hostsign.Record) {
			x := sha([]byte("another"))
			r.RequestBodySHA256 = &x
		},
	}
	for name, m := range mut {
		r := good
		m(&r)
		assert.Error(t, wrUpdateJudge(true).Judge(d, wrEv(t, r)), name)
	}
	assert.Error(t, wrUpdateJudge(false).Judge(d, wrEv(t, good)), "a record the host does not hold")
	assert.Error(t, wrUpdateJudge(true).Judge(wrDec("update-vcn|", "EFFECTED"), wrEv(t, good)), "no object")
	assert.Error(t, wrUpdateJudge(true).Judge(wrDec("update-vcn|a/b", "EFFECTED"), wrEv(t, good)), "a path element in the object")
	// an object that names a path element is no object: even a record made for exactly that path decides nothing
	slashed := wrRecord("PUT", "/20160918/vcns/a/b", wrUpdateOp, "a/b", intp(200))
	assert.Error(t, wrUpdateJudge(true).Judge(wrDec("update-vcn|a/b", "EFFECTED"), wrEv(t, slashed)))
	assert.Error(t, wrUpdateJudge(true).Judge(wrDec("update-vcn|a@b", "EFFECTED"), wrEv(t, wrRecord("PUT", "/20160918/vcns/a@b", wrUpdateOp, "a@b", intp(200)))))
	assert.Error(t, wrUpdateJudge(true).Judge(wrDec("other|ocid1.vcn.x", "EFFECTED"), wrEv(t, good)), "another operation")
	assert.Error(t, wrCreateJudge(true).Judge(wrDec(wrUpdateT, "NOT_EFFECTED"), wrEv(t, good)), "an update target is not a create")
	assert.Error(t, wrUpdateJudge(true).Judge(nil, wrEv(t, good)))
	noBody := wrUpdateJudge(true)
	noBody.BodyOf = func(string) (string, bool) { return "", false }
	assert.Error(t, noBody.Judge(d, wrEv(t, good)), "no retained body to hold the record to")
	unbodied := wrUpdateJudge(true)
	unbodied.BodyOf = nil
	assert.Error(t, unbodied.Judge(d, wrEv(t, good)), "a judge without the retained body is not set")
	unset := wrUpdateJudge(true)
	unset.RefusedStatuses = nil
	assert.Error(t, unset.Judge(d, wrEv(t, good)), "an unpinned judge decides nothing")
	assert.Error(t, wrUpdateJudge(true).Judge(d, []byte(`{"kind":"CICWriteRequestEvidenceV0","interaction":{},"x":1}`)), "an unknown member")
	assert.Error(t, wrUpdateJudge(true).Judge(d, append(wrEv(t, good), []byte(" {}")...)), "data after the document")
	assert.Error(t, wrUpdateJudge(true).Judge(d, []byte(`{"kind":"CICDeleteRequestEvidenceV0","interaction":{}}`)), "another kind")
	dg, err := WriteRequestDigest(wrEv(t, good))
	require.NoError(t, err)
	assert.Contains(t, dg, "sha256:")
	_, err = WriteRequestDigest([]byte("{}"))
	assert.Error(t, err)
}
