package o1verify

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/hostsign"
)

const (
	rqInst  = "ocid1.instance.oc1.eu-frankfurt-1.aaaa"
	rqCompA = "ocid1.compartment.oc1..aaaa"
	rqCompB = "ocid1.compartment.oc1..bbbb"
)

func rqOp() hostsign.OperationPolicy {
	return hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vnicAttachments", Collection: true,
		QueryKeys: []string{"compartmentId", "instanceId"}, QueryBind: map[string]string{"instanceId": "resource_id"},
		QueryPin: map[string][]string{"compartmentId": {rqCompA}}}
}

func rqDigest(q map[string]string) string { return sha([]byte(hostsign.CanonicalQuery(q))) }

// TestRecordQueryReasonBindsTheQueryToTheAllowedRequest: a list read is about the object only when the record's query digest is
// the digest of the query the operation allows for that object.
func TestRecordQueryReasonBindsTheQueryToTheAllowedRequest(t *testing.T) {
	p := hostsign.Policy{RecordQuery: true}
	good := rqDigest(map[string]string{"compartmentId": rqCompA, "instanceId": rqInst})
	rec := func(v any) map[string]any { return map[string]any{"query_sha256": v} }
	assert.Equal(t, "", RecordQueryReason(p, rqOp(), rqInst, rec(good)), "positive control")
	for name, c := range map[string]struct {
		res string
		rec map[string]any
	}{
		"the digest of another instance's query": {rqInst, rec(rqDigest(map[string]string{"compartmentId": rqCompA, "instanceId": "ocid1.instance.oc1..zzzz"}))},
		"the digest of an unpinned compartment":  {rqInst, rec(rqDigest(map[string]string{"compartmentId": rqCompB, "instanceId": rqInst}))},
		"the digest of a wider query":            {rqInst, rec(rqDigest(map[string]string{"compartmentId": rqCompA}))},
		"the digest of an extra key":             {rqInst, rec(rqDigest(map[string]string{"compartmentId": rqCompA, "instanceId": rqInst, "limit": "1"}))},
		"the record is of another object":        {"ocid1.instance.oc1..zzzz", rec(good)},
		"no digest":                              {rqInst, map[string]any{}},
		"a digest that is not a digest":          {rqInst, rec("x")},
		"a digest that is not text":              {rqInst, rec(json.Number("1"))},
		"the digest of the empty query":          {rqInst, rec(sha([]byte("")))},
	} {
		assert.Equal(t, ReasonQueryMismatch, RecordQueryReason(p, rqOp(), c.res, c.rec), name)
	}
	t.Run("two pinned compartments: either is allowed, a third is not", func(t *testing.T) {
		op := rqOp()
		op.QueryPin = map[string][]string{"compartmentId": {rqCompA, rqCompB}}
		assert.Equal(t, "", RecordQueryReason(p, op, rqInst, rec(rqDigest(map[string]string{"compartmentId": rqCompB, "instanceId": rqInst}))))
		assert.Equal(t, ReasonQueryMismatch, RecordQueryReason(p, op, rqInst, rec(rqDigest(map[string]string{"compartmentId": "ocid1.compartment.oc1..cccc", "instanceId": rqInst}))))
	})
	t.Run("an operation whose queries cannot be listed is not checkable", func(t *testing.T) {
		free := hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/x/{resource_id}", QueryKeys: []string{"limit"}}
		assert.Equal(t, ReasonQueryMismatch, RecordQueryReason(p, free, rqInst, rec(rqDigest(map[string]string{"limit": "1"}))))
	})
	t.Run("a policy that does not record the query: none may be there", func(t *testing.T) {
		assert.Equal(t, "", RecordQueryReason(hostsign.Policy{}, rqOp(), rqInst, map[string]any{}))
		assert.Equal(t, ReasonQueryMismatch, RecordQueryReason(hostsign.Policy{}, rqOp(), rqInst, rec(good)))
		assert.Equal(t, ReasonQueryMismatch, RecordQueryReason(hostsign.Policy{}, rqOp(), rqInst, rec(json.Number("1"))))
	})
}

// TestInteractionsDigestCoversTheQueryDigest: a record without the member digests as before; with it the list digest covers the
// value and its form.
func TestInteractionsDigestCoversTheQueryDigest(t *testing.T) {
	mk := func(q any) (string, error) {
		r := map[string]any{"seq": json.Number("0"), "intent": map[string]any{"operation": "observe", "resource_id": "r", "binding_digest": "sha256:"}}
		if q != nil {
			r["query_sha256"] = q
		}
		return InteractionsDigest([]map[string]any{r})
	}
	none, err := mk(nil)
	require.NoError(t, err)
	assert.Equal(t, "sha256:a687c517f1a0b81acf3503852d63bc1ff9ab84d9e3212ee517f4d2b03ece98b5", none, "a record of form 1 digests as it always did")
	a, err := mk(sha([]byte("a=b")))
	require.NoError(t, err)
	b, _ := mk(sha([]byte("a=c")))
	assert.NotEqual(t, none, a)
	assert.NotEqual(t, a, b)
	_, err = mk("a=b")
	assert.Error(t, err)
	_, err = mk(json.Number("1"))
	assert.Error(t, err)
}

// TestTheVerifierAndTheHostDigestAFormTwoRecordAlike: the two implementations of the list digest (the host's, over its record,
// and the verifier's, over the record's JSON) agree on a record of form 2, with and without signed_at.
func TestTheVerifierAndTheHostDigestAFormTwoRecordAlike(t *testing.T) {
	q := sha([]byte(hostsign.CanonicalQuery(map[string]string{"compartmentId": rqCompA, "instanceId": rqInst})))
	at := "2026-12-12T10:30:00Z"
	status, rb := 200, sha([]byte("{}"))
	for name, mut := range map[string]func(*hostsign.Record){
		"form 1":               func(r *hostsign.Record) {},
		"form 2":               func(r *hostsign.Record) { r.QuerySHA256 = &q },
		"form 2 and signed_at": func(r *hostsign.Record) { r.QuerySHA256, r.SignedAt = &q, &at },
	} {
		r := hostsign.Record{InteractionID: "i-0001", Seq: 0, Decision: "allowed", Method: "GET", Host: "h.example", PathSHA256: sha([]byte("/p")),
			Status: &status, ResponseBodySHA256: &rb, PolicyDigest: sha([]byte("p")), ProfileDigest: sha([]byte("q")), SigningProfileDigest: sha([]byte("s")),
			Intent: hostsign.RecordIntent{Operation: "o", ResourceID: rqInst, BindingDigest: sha([]byte("b"))}}
		mut(&r)
		want, err := hostsign.InteractionsDigest([]hostsign.Record{r})
		require.NoError(t, err, name)
		raw, err := json.Marshal(r)
		require.NoError(t, err)
		doc, ok := document(raw)
		require.True(t, ok)
		got, err := InteractionsDigest([]map[string]any{doc})
		require.NoError(t, err, name)
		assert.Equal(t, want, got, name)
	}
}
