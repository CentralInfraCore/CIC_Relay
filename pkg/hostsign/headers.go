package hostsign

import (
	"encoding/json"
	"net/http"
	"sort"
)

// HeadersKind is the kind of a response-headers document.
const HeadersKind = "CICResponseHeadersV1"

// The state of a header a policy names, as the host saw it.
const (
	// HeaderPresent: the response was observed and carries the header; its values are in the document.
	HeaderPresent = "present"
	// HeaderAbsent: the response was observed and does not carry the header. It is the host's statement about a response it read;
	// nothing else may make it.
	HeaderAbsent = "absent"
	// HeaderUnobservable: no response was observed (the request was refused, failed or its response was not read), so nothing can
	// be said about the header, and in particular not that it was absent.
	HeaderUnobservable = "unobservable"
)

// ResponseHeadersDocument is the canonical bytes of the response-headers document of one interaction: the body digest of the
// response it was read from (nil when no response was observed) and, for every header name the policy lists, its state. A nil
// observed marks "no response observed": every header is unobservable. Header names are matched case-insensitively and the
// document lists them lower-case, sorted; repeated header lines keep their order.
func ResponseHeadersDocument(names []string, observed http.Header, observedOK bool, bodySHA256 *string) []byte {
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	hs := map[string]any{}
	for _, n := range sorted {
		switch {
		case !observedOK:
			hs[n] = map[string]any{"state": HeaderUnobservable}
		case len(observed.Values(n)) == 0:
			hs[n] = map[string]any{"state": HeaderAbsent}
		default:
			vals := make([]any, 0, len(observed.Values(n)))
			for _, v := range observed.Values(n) {
				vals = append(vals, v)
			}
			hs[n] = map[string]any{"state": HeaderPresent, "values": vals}
		}
	}
	var body any
	if observedOK && bodySHA256 != nil {
		body = *bodySHA256
	}
	doc := map[string]any{"kind": HeadersKind, "response_body_sha256": body, "headers": hs}
	b, err := json.Marshal(doc) // keys sorted, no whitespace: the canonical form for strings, maps, arrays and null
	if err != nil {
		return nil // unreachable for strings, maps and nil
	}
	return b
}

// headersDigest is the digest of a response-headers document.
func headersDigest(doc []byte) string { return sha(doc) }
