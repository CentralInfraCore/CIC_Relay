package hostsign

import (
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func baseRecord() Record {
	return Record{InteractionID: "i", Method: "GET", Host: testHost, PathSHA256: digD, PolicyDigest: digD, ProfileDigest: digD, SigningProfileDigest: digD,
		Intent: RecordIntent{Operation: "observe", ResourceID: resA, BindingDigest: digD}}
}

// TestRecordFormTwoIsAdditive: a record without the query digest has the bytes it had before the member existed; with it the
// digest covers the member, in a fixed position after signed_at.
func TestRecordFormTwoIsAdditive(t *testing.T) {
	r := baseRecord()
	b1, err := RecordBytes(r)
	require.NoError(t, err)
	assert.NotContains(t, string(b1), "query_sha256")
	q := sha([]byte("a=b"))
	r.QuerySHA256 = &q
	b2, err := RecordBytes(r)
	require.NoError(t, err)
	assert.True(t, strings.HasSuffix(string(b2), "query_sha256="+q+"\n"))
	assert.Equal(t, string(b1)+"query_sha256="+q+"\n", string(b2), "form 2 only appends")
	d1, _ := RecordDigest(baseRecord())
	d2, _ := RecordDigest(r)
	assert.NotEqual(t, d1, d2)
	other := sha([]byte("a=c"))
	r.QuerySHA256 = &other
	d3, _ := RecordDigest(r)
	assert.NotEqual(t, d2, d3, "the digest covers the value")
	// with signed_at too: signed_at first, then the query digest
	at := "2026-12-12T10:30:00Z"
	r.SignedAt, r.QuerySHA256 = &at, &q
	b, _ := RecordBytes(r)
	assert.Contains(t, string(b), "signed_at="+at+"\nquery_sha256="+q+"\n")
}

func TestCanonicalQueryIsTheTargetsQuery(t *testing.T) {
	q := map[string]string{"b": "x y", "a": "ocid1.x&y=z", "": ""}
	pr := PrepRequest{Path: "/p", Query: q}
	assert.Equal(t, "/p?"+CanonicalQuery(q), pr.Target())
	assert.Equal(t, "", CanonicalQuery(nil))
	assert.Equal(t, "=&a="+url.QueryEscape("ocid1.x&y=z")+"&b=x+y", CanonicalQuery(q))
	assert.Equal(t, "/p", PrepRequest{Path: "/p"}.Target())
}

func TestEngineWritesTheQueryDigestOnlyUnderTheFlag(t *testing.T) {
	mk := func() map[string]any {
		req := baseReq()
		rq := sub(req, "request")
		rq["path"] = "/20160918/vnicAttachments"
		rq["query"] = map[string]any{"compartmentId": compA, "instanceId": instA}
		req["intent"] = map[string]any{"operation": "observe-attachments", "resource_id": instA, "binding_digest": digD}
		return req
	}
	want := sha([]byte(CanonicalQuery(map[string]string{"compartmentId": compA, "instanceId": instA})))
	flagged := func(c *Config) { c.Policy = collectionPolicy(); c.Policy.RecordQuery = true }
	r := newRig(t, flagged)
	resp, _ := r.do(t, mk())
	require.Equal(t, "completed", resp.Outcome)
	rec := r.e.Log().Records()[0]
	require.NotNil(t, rec.QuerySHA256)
	assert.Equal(t, want, *rec.QuerySHA256)
	assert.NotContains(t, string(mustJSON(t, rec)), compA, "the query values are not in the record (the resource id is, as the intent)")
	// a refusal is recorded with the digest of what was asked, too
	req := mk()
	sub(sub(req, "request"), "query")["compartmentId"] = compB
	r2 := newRig(t, flagged)
	resp, _ = r2.do(t, req)
	require.Equal(t, "denied", resp.Outcome)
	rec2 := r2.e.Log().Records()[0]
	require.NotNil(t, rec2.QuerySHA256)
	assert.Equal(t, sha([]byte(CanonicalQuery(map[string]string{"compartmentId": compB, "instanceId": instA}))), *rec2.QuerySHA256)
	// a request with no query under the flag: the digest of the empty query, never absent
	r3 := newRig(t, func(c *Config) { c.Policy.RecordQuery = true })
	r3.do(t, baseReq())
	require.NotNil(t, r3.e.Log().Records()[0].QuerySHA256)
	assert.Equal(t, sha([]byte("")), *r3.e.Log().Records()[0].QuerySHA256)
	// without the flag the record is the old form
	r4 := newRig(t, func(c *Config) { c.Policy = collectionPolicy() })
	r4.do(t, mk())
	assert.Nil(t, r4.e.Log().Records()[0].QuerySHA256)
	// the flag changes the policy digest; a policy without it keeps its digest and bytes
	p := collectionPolicy()
	p2 := p
	p2.RecordQuery = true
	assert.NotEqual(t, p.Digest(), p2.Digest())
	assert.NotContains(t, string(p.Bytes()), "record_query")
}

func TestQueryDigestsEnumeratesTheAllowedQueries(t *testing.T) {
	p := collectionPolicy()
	op := p.Operations["observe-attachments"]
	ds, ok := op.QueryDigests(instA)
	require.True(t, ok)
	assert.Equal(t, []string{sha([]byte(CanonicalQuery(map[string]string{"compartmentId": compA, "instanceId": instA})))}, ds)
	// two pinned compartments: two candidates, each distinct
	op.QueryPin = map[string][]string{"compartmentId": {compA, compB}}
	ds, ok = op.QueryDigests(instA)
	require.True(t, ok)
	require.Len(t, ds, 2)
	assert.NotEqual(t, ds[0], ds[1])
	// the resource id decides the bound key
	other, _ := op.QueryDigests("ocid1.instance.oc1..zzzz")
	assert.NotContains(t, other, ds[0])
	// no query keys: exactly the empty query
	plain, ok := p.Operations["observe"].QueryDigests(resA)
	require.True(t, ok)
	assert.Equal(t, []string{sha([]byte(""))}, plain)
	// free values (a non-collection operation with query keys), or too many candidates: not checkable
	free := OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/x/{resource_id}", QueryKeys: []string{"limit"}}
	_, ok = free.QueryDigests(resA)
	assert.False(t, ok)
	many := op
	pins := make([]string, 17)
	for i := range pins {
		pins[i] = strings.Repeat("x", i+1)
	}
	many.QueryKeys = []string{"a", "b", "instanceId"}
	many.QueryPin = map[string][]string{"a": pins, "b": pins}
	_, ok = many.QueryDigests(instA)
	assert.False(t, ok, "17*17 > 256")
}
