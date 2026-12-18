package o1verify


import (
	"bytes"
	"encoding/json"
	"slices"

	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/strictjson"
)

// The reasons a header of a recorded response cannot be used.
const (
	// ReasonHeadersNotRecorded: the pinned policy does not record the header (or does not record headers at all, or the record does
	// not say it is of the form that does).
	ReasonHeadersNotRecorded = "HEADERS_NOT_RECORDED"
	// ReasonHeadersMismatch: the headers document is not the one of this interaction: another response, other names, or bytes that
	// are not the host's canonical form of what they say.
	ReasonHeadersMismatch = "HEADERS_MISMATCH"
)

// headerObservation is what the host saw of one header of one response.
type headerObservation struct {
	// State is hostsign.HeaderPresent, HeaderAbsent or HeaderUnobservable.
	State  string
	Values []string
}

// headerStates reads the headers document of a record of form 3 and returns the state of every header the pinned policy names.
// The document is the host's: the digest the record carries (and the record digest in the chain covers) names its bytes, the bytes
// are the host's canonical form of what they say, they list exactly the policy's names and they name the body digest of this
// record's own response. A record whose response was not observed carries the digest of the "nothing observed" document, which
// needs no retention: every header is then unobservable, and never absent.
func headerStates(opt Options, p hostsign.Policy, record map[string]any) (map[string]headerObservation, string) {
	if p.RecordVersion != hostsign.RecordFormHeaders {
		return nil, ReasonHeadersNotRecorded
	}
	digest, ok := record["response_headers_sha256"].(string)
	if !ok || !digestRE.MatchString(digest) {
		return nil, ReasonHeadersNotRecorded
	}
	out := map[string]headerObservation{}
	if digest == sha(hostsign.ResponseHeadersDocument(p.RecordResponseHeaders, nil, false, nil)) {
		for _, n := range p.RecordResponseHeaders {
			out[n] = headerObservation{State: hostsign.HeaderUnobservable}
		}
		return out, ""
	}
	raw, reason := retained(opt, digest)
	if reason != "" {
		return nil, reason
	}
	if strictjson.Unique(raw) != nil {
		return nil, ReasonHeadersMismatch
	}
	var doc struct {
		Kind    string               `json:"kind"`
		Body    *string              `json:"response_body_sha256"`
		Headers map[string]docHeader `json:"headers"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&doc) != nil || doc.Kind != hostsign.HeadersKind || doc.Body == nil || *doc.Body != str(record, "response_body_sha256") || len(doc.Headers) != len(p.RecordResponseHeaders) {
		return nil, ReasonHeadersMismatch
	}
	for _, n := range p.RecordResponseHeaders {
		h, listed := doc.Headers[n]
		if !listed || !slices.Contains([]string{hostsign.HeaderPresent, hostsign.HeaderAbsent, hostsign.HeaderUnobservable}, h.State) ||
			(h.State == hostsign.HeaderPresent) != (len(h.Values) != 0) {
			return nil, ReasonHeadersMismatch
		}
		out[n] = headerObservation{State: h.State, Values: h.Values}
	}
	// the bytes must be exactly what the host writes for these states: nothing hidden in spacing, order or extra members
	if !bytes.Equal(raw, canonicalHeaders(p.RecordResponseHeaders, out, *doc.Body)) {
		return nil, ReasonHeadersMismatch
	}
	return out, ""
}

// docHeader is one header of the document.
type docHeader struct {
	State  string   `json:"state"`
	Values []string `json:"values"`
}

// canonicalHeaders rebuilds the document the host writes for these states.
func canonicalHeaders(names []string, states map[string]headerObservation, body string) []byte {
	hs := map[string]any{}
	for _, n := range names {
		s := states[n]
		if s.State == hostsign.HeaderPresent {
			vals := make([]any, len(s.Values))
			for i, v := range s.Values {
				vals[i] = v
			}
			hs[n] = map[string]any{"state": s.State, "values": vals}
		} else {
			hs[n] = map[string]any{"state": s.State}
		}
	}
	b, _ := json.Marshal(map[string]any{"kind": hostsign.HeadersKind, "response_body_sha256": body, "headers": hs})
	return b
}
