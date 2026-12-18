package hostsign

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// formThree makes the reference rig write record form 3, naming one header and keeping the response.
func formThree(c *Config, col Collector) {
	retaining(c, col, true)
	c.Policy.RecordVersion = RecordFormHeaders
	c.Policy.RecordResponseHeaders = []string{"x-next-page"}
}

func headerDoc(t *testing.T, raw []byte) map[string]any {
	var d map[string]any
	require.NoError(t, json.Unmarshal(raw, &d))
	return d["headers"].(map[string]any)["x-next-page"].(map[string]any)
}

func TestTheHeadersDocumentSaysPresentAbsentOrUnobservable(t *testing.T) {
	names := []string{"x-next-page"}
	body := sha([]byte("b"))
	absent := ResponseHeadersDocument(names, http.Header{"Etag": {"e"}}, true, &body)
	assert.Equal(t, HeaderAbsent, headerDoc(t, absent)["state"])
	present := ResponseHeadersDocument(names, http.Header{"X-Next-Page": {"p2", "p3"}}, true, &body)
	d := headerDoc(t, present)
	assert.Equal(t, HeaderPresent, d["state"])
	assert.Equal(t, []any{"p2", "p3"}, d["values"])
	none := ResponseHeadersDocument(names, nil, false, nil)
	assert.Equal(t, HeaderUnobservable, headerDoc(t, none)["state"])
	assert.NotContains(t, string(none), HeaderAbsent, "no response observed: never 'absent'")
	// a header present with an empty value is present, not absent
	empty := ResponseHeadersDocument(names, http.Header{"X-Next-Page": {""}}, true, &body)
	assert.Equal(t, HeaderPresent, headerDoc(t, empty)["state"])
	// the response is named by its body digest; another body, another document
	other := sha([]byte("c"))
	assert.NotEqual(t, absent, ResponseHeadersDocument(names, http.Header{"Etag": {"e"}}, true, &other))
	// names are listed sorted whatever order the policy had, and the bytes are deterministic
	a := ResponseHeadersDocument([]string{"b-h", "a-h"}, http.Header{}, true, &body)
	b := ResponseHeadersDocument([]string{"a-h", "b-h"}, http.Header{}, true, &body)
	assert.Equal(t, a, b)
	assert.Equal(t, `{"headers":{"a-h":{"state":"absent"},"b-h":{"state":"absent"}},"kind":"CICResponseHeadersV1","response_body_sha256":"`+body+`"}`, string(a))
}

func TestFormThreeRecordsTheObservedHeadersOfTheRetainedResponse(t *testing.T) {
	for name, h := range map[string]struct {
		hdr   http.Header
		state string
	}{"absent": {http.Header{}, HeaderAbsent}, "present": {http.Header{"X-Next-Page": {"p2"}}, HeaderPresent}} {
		t.Run(name, func(t *testing.T) {
			col := &memCollector{room: 4}
			r := newRig(t, func(c *Config) { formThree(c, col) })
			r.dc.hdr = h.hdr
			resp, _ := r.do(t, baseReq())
			require.Equal(t, "completed", resp.Outcome)
			require.Len(t, col.objects, 4, "policy, context, body, headers")
			rec := r.e.Log().Records()[0]
			assert.Equal(t, RecordFormHeaders, rec.RecordVersion)
			require.NotNil(t, rec.ResponseHeadersSHA256)
			assert.Equal(t, sha(col.objects[3]), *rec.ResponseHeadersSHA256, "the record names the kept document")
			assert.Equal(t, h.state, headerDoc(t, col.objects[3])["state"])
			var doc map[string]any
			require.NoError(t, json.Unmarshal(col.objects[3], &doc))
			assert.Equal(t, *rec.ResponseBodySHA256, doc["response_body_sha256"], "the same response as the kept body")
			// the guest sees only the allowlisted headers; the document is the host's
			assert.NotContains(t, resp.HTTP.Headers, "x-next-page")
		})
	}
}

func TestFormThreeSaysUnobservableWhenNothingWasObserved(t *testing.T) {
	unobservable := sha(ResponseHeadersDocument([]string{"x-next-page"}, nil, false, nil))
	check := func(t *testing.T, r *rig) {
		rec := r.e.Log().Records()[0]
		require.NotNil(t, rec.ResponseHeadersSHA256)
		assert.Equal(t, unobservable, *rec.ResponseHeadersSHA256)
	}
	t.Run("a refused request", func(t *testing.T) {
		r := newRig(t, func(c *Config) { formThree(c, &memCollector{room: 4}) })
		req := baseReq()
		sub(req, "intent")["binding_digest"] = digOther
		resp, _ := r.do(t, req)
		require.Equal(t, "denied", resp.Outcome)
		check(t, r)
	})
	t.Run("a transport failure", func(t *testing.T) {
		r := newRig(t, func(c *Config) { formThree(c, &memCollector{room: 4}) })
		r.dc.err = assert.AnError
		resp, _ := r.do(t, baseReq())
		require.Equal(t, "failed", resp.Outcome)
		check(t, r)
	})
	t.Run("the headers could not be kept: the response is not delivered and its headers stay unobserved", func(t *testing.T) {
		r := newRig(t, func(c *Config) { formThree(c, &memCollector{room: 3}) })
		r.dc.hdr = http.Header{"X-Next-Page": {"p2"}}
		resp, _ := r.do(t, baseReq())
		require.Equal(t, "failed", resp.Outcome)
		assert.Equal(t, CodeEvidenceNotKept, resp.Failure.Code)
		check(t, r)
	})
	t.Run("a response that was too large", func(t *testing.T) {
		r := newRig(t, func(c *Config) { formThree(c, &memCollector{room: 4}) })
		r.dc.body = string(make([]byte, 2000))
		resp, _ := r.do(t, baseReq())
		require.Equal(t, "failed", resp.Outcome)
		check(t, r)
	})
}

func TestFormThreeIsItsPolicyAndItsMembersTogether(t *testing.T) {
	// the headers digest alone, or without the query, is not a record
	q, h := sha([]byte("")), sha([]byte("{}"))
	r := baseRecord()
	r.RecordVersion, r.QuerySHA256, r.ResponseHeadersSHA256 = RecordFormHeaders, &q, &h
	b, err := RecordBytes(r)
	require.NoError(t, err)
	assert.Contains(t, string(b), "record_version=3\nquery_sha256="+q+"\nresponse_headers_sha256="+h+"\n")
	for name, mut := range map[string]func(*Record){
		"form 3 without the headers":    func(r *Record) { r.ResponseHeadersSHA256 = nil },
		"form 3 without the query":      func(r *Record) { r.QuerySHA256 = nil },
		"form 2 with the headers":       func(r *Record) { r.RecordVersion = RecordFormQuery },
		"the headers without a version": func(r *Record) { r.RecordVersion = 0 },
	} {
		x := baseRecord()
		x.RecordVersion, x.QuerySHA256, x.ResponseHeadersSHA256 = RecordFormHeaders, &q, &h
		mut(&x)
		_, err := RecordBytes(x)
		assert.ErrorIs(t, err, ErrBadValue, name)
	}
	// policy: version 3 needs its headers, and only version 3 has them
	p := refPolicy()
	p.RecordVersion = RecordFormHeaders
	assert.Error(t, p.Validate(), "version 3 and no header")
	p.RecordResponseHeaders = []string{"x-next-page"}
	assert.NoError(t, p.Validate(), "positive control")
	p2 := p
	p2.RecordVersion = RecordFormQuery
	assert.Error(t, p2.Validate(), "headers under version 2")
	for _, bad := range []string{"Set-Cookie", "set-cookie", "authorization", "X-Next-Page", "", "a b"} {
		p3 := p
		p3.RecordResponseHeaders = []string{bad}
		assert.Error(t, p3.Validate(), bad)
	}
	p4 := p
	p4.RecordResponseHeaders = []string{"x-next-page", "x-next-page"}
	assert.Error(t, p4.Validate(), "a name twice")
	// a policy without the member keeps its digest
	assert.NotContains(t, string(refPolicy().Bytes()), "record_response_headers")
}
