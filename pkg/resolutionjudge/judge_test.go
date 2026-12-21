package resolutionjudge

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/hostsign"
)

const target = "create-vcn|create@scope-1/vcn-main"

var approvalDigest = "sha256:" + strings.Repeat("ab", 32)

var j = Judge{Operation: "create-vcn", NameField: "display-name", CorrelationField: "cic-approval", ReadOperation: "list-vcns", ReadPath: "/20160918/vcns",
	ScopeQueryKey: "compartmentId", NameQueryKey: "displayName", PagingHeader: "opc-next-page"}

func decision(outcome string) *approval.ResolutionDecision {
	return &approval.ResolutionDecision{Target: target, Outcome: outcome, UncertainApprovalDigest: approvalDigest}
}

func ours() string {
	return `{"display-name":"vcn-main","cic-approval":"` + approvalDigest + `"}`
}

// read is one list read the way the host records it: the form 3 record, the headers document it digests and the body.
type read struct {
	rec     hostsign.Record
	hdoc    []byte
	body    []byte
	scope   string
	name    string
	headers http.Header
}

func newRead(items string) *read {
	r := &read{scope: "scope-1", name: "vcn-main", body: []byte(items)}
	r.seal()
	return r
}

// seal recomputes the record and the headers document from the read's parts, as the host would have written them.
func (r *read) seal() {
	bodyDigest := sha(r.body)
	r.hdoc = hostsign.ResponseHeadersDocument([]string{"opc-next-page"}, r.headers, true, &bodyDigest)
	q := sha([]byte(hostsign.CanonicalQuery(map[string]string{"compartmentId": r.scope, "displayName": r.name})))
	hd, status := sha(r.hdoc), 200
	r.rec = hostsign.Record{InteractionID: "i-1", Decision: "allowed", Method: "GET", Host: "h", PathSHA256: sha([]byte("/20160918/vcns")), Status: &status,
		ResponseBodySHA256: &bodyDigest, PolicyDigest: sha([]byte("p")), ProfileDigest: sha([]byte("q")), SigningProfileDigest: sha([]byte("s")),
		RecordVersion: hostsign.RecordFormHeaders, QuerySHA256: &q, ResponseHeadersSHA256: &hd,
		Intent: hostsign.RecordIntent{Operation: "list-vcns", ResourceID: "r", BindingDigest: sha([]byte("b"))}}
}

func (r *read) evidence(t *testing.T) []byte {
	b, err := Assemble(r.scope, r.name, r.rec, r.hdoc, r.body)
	require.NoError(t, err)
	return b
}

func judge(t *testing.T, outcome string, r *read) error {
	return j.Judge(decision(outcome), r.evidence(t))
}

func TestAnObjectCarryingTheCorrelationOfThisCreateIsItsEffect(t *testing.T) {
	r := newRead(`[{"display-name":"other"},` + ours() + `]`)
	require.NoError(t, judge(t, "EFFECTED", r))
	d, err := ReadInteractionDigest(r.evidence(t))
	require.NoError(t, err)
	want, err := hostsign.RecordDigest(r.rec)
	require.NoError(t, err)
	assert.Equal(t, want, d, "the digest to find in the artifact's interaction list")
}

func TestPresenceAloneIsNotTheEffectOfThisCreate(t *testing.T) {
	other := "sha256:" + strings.Repeat("cd", 32)
	cases := map[string]string{
		"the name, no marker":        `[{"display-name":"vcn-main"}]`,
		"the name, another marker":   `[{"display-name":"vcn-main","cic-approval":"` + other + `"}]`,
		"the marker on another name": `[{"display-name":"other","cic-approval":"` + approvalDigest + `"}]`,
		"no element of the name":     `[{"display-name":"other"}]`,
		"an empty scope":             `[]`,
		"two of the name":            `[` + ours() + `,` + ours() + `]`,
		"ours and a foreign one":     `[` + ours() + `,{"display-name":"vcn-main"}]`,
	}
	for name, items := range cases {
		err := judge(t, "EFFECTED", newRead(items))
		require.Error(t, err, name)
		assert.True(t, errors.Is(err, ErrEvidence), name)
	}
	assert.ErrorContains(t, judge(t, "EFFECTED", newRead(`[{"display-name":"vcn-main"}]`)), "not shown to be its result")
	assert.ErrorContains(t, judge(t, "EFFECTED", newRead(`[]`)), "not shown to have taken effect")
	assert.ErrorContains(t, judge(t, "EFFECTED", newRead(`[`+ours()+`,`+ours()+`]`)), "2 elements carry the name")
}

func TestAbsenceNowDoesNotCloseTheRequest(t *testing.T) {
	for name, items := range map[string]string{"absent": `[{"display-name":"other"}]`, "empty": `[]`, "present": `[` + ours() + `]`} {
		err := judge(t, "NOT_EFFECTED", newRead(items))
		require.Error(t, err, name)
		assert.ErrorContains(t, err, "stays uncertain", name)
	}
	assert.ErrorContains(t, judge(t, "MAYBE", newRead(`[`+ours()+`]`)), "not one the judge knows")
}

// TestTheListingIsBoundToTheHostsRead: origin and completeness come from the form 3 record and its headers document, never from a claim.
func TestTheListingIsBoundToTheHostsRead(t *testing.T) {
	items := `[` + ours() + `]`
	mutate := map[string]func(r *read){
		"a denied read":                     func(r *read) { r.rec.Decision = "denied" },
		"a failed read":                     func(r *read) { r.rec.Decision = "failed" },
		"not a GET":                         func(r *read) { r.rec.Method = "POST" },
		"answered 404":                      func(r *read) { s := 404; r.rec.Status = &s },
		"no status":                         func(r *read) { r.rec.Status = nil },
		"another operation":                 func(r *read) { r.rec.Intent.Operation = "list-subnets" },
		"another path":                      func(r *read) { r.rec.PathSHA256 = sha([]byte("/20160918/subnets")) },
		"not form 3":                        func(r *read) { r.rec.RecordVersion = hostsign.RecordFormQuery },
		"no query digest":                   func(r *read) { r.rec.QuerySHA256 = nil },
		"no headers digest":                 func(r *read) { r.rec.ResponseHeadersSHA256 = nil },
		"another scope in the query":        func(r *read) { q := sha([]byte("compartmentId=scope-2&displayName=vcn-main")); r.rec.QuerySHA256 = &q },
		"another name in the query":         func(r *read) { q := sha([]byte("compartmentId=scope-1&displayName=other")); r.rec.QuerySHA256 = &q },
		"a body the record does not digest": func(r *read) { r.body = []byte(`[` + ours() + `,{"display-name":"x"}]`) },
		"no body digest":                    func(r *read) { r.rec.ResponseBodySHA256 = nil },
		"a headers document the record does not digest": func(r *read) { r.hdoc = append(r.hdoc, ' ') },
	}
	for name, mut := range mutate {
		r := newRead(items)
		mut(r)
		require.Error(t, judge(t, "EFFECTED", r), name)
	}
	// the headers document bound to another body, with the record following it: the pair is consistent, the binding to the body is not
	r := newRead(items)
	other := sha([]byte("another response"))
	r.hdoc = hostsign.ResponseHeadersDocument([]string{"opc-next-page"}, nil, true, &other)
	hd := sha(r.hdoc)
	r.rec.ResponseHeadersSHA256 = &hd
	assert.ErrorContains(t, judge(t, "EFFECTED", r), "another response body")
	// completeness: the paging header present, unobservable, not named, or the document of another kind
	r = newRead(items)
	r.headers = http.Header{"Opc-Next-Page": {"p2"}}
	r.seal()
	assert.ErrorContains(t, judge(t, "EFFECTED", r), "not verifiably absent")
	r = newRead(items)
	r.hdoc = hostsign.ResponseHeadersDocument([]string{"opc-next-page"}, nil, false, nil)
	hd = sha(r.hdoc)
	r.rec.ResponseHeadersSHA256 = &hd
	assert.Error(t, judge(t, "EFFECTED", r))
	r = newRead(items)
	r.hdoc = hostsign.ResponseHeadersDocument([]string{"etag"}, nil, true, ptr(sha(r.body)))
	hd = sha(r.hdoc)
	r.rec.ResponseHeadersSHA256 = &hd
	assert.ErrorContains(t, judge(t, "EFFECTED", r), "not verifiably absent")
	r = newRead(items)
	r.hdoc = []byte(`{"kind":"X"}`)
	hd = sha(r.hdoc)
	r.rec.ResponseHeadersSHA256 = &hd
	assert.ErrorContains(t, judge(t, "EFFECTED", r), "not a CICResponseHeadersV1")
	// the scope and the name of the document are the Decision's
	r = newRead(items)
	r.scope = "scope-2"
	r.seal()
	assert.ErrorContains(t, judge(t, "EFFECTED", r), "the Decision's target")
}

func ptr(s string) *string { return &s }

func TestTheJudgeRefusesWhatItCannotRead(t *testing.T) {
	good := newRead(`[` + ours() + `]`).evidence(t)
	require.NoError(t, j.Judge(decision("EFFECTED"), good))
	for name, ev := range map[string][]byte{
		"another kind":                     []byte(strings.Replace(string(good), Kind, "X", 1)),
		"an unknown member":                []byte(strings.Replace(string(good), `"kind"`, `"extra":1,"kind"`, 1)),
		"trailing data":                    append(append([]byte{}, good...), []byte(` {}`)...),
		"not json":                         []byte("vcn-main exists"),
		"a body that is not base64":        []byte(strings.Replace(string(good), `"body_b64":"`, `"body_b64":"!`, 1)),
		"a headers doc that is not base64": []byte(strings.Replace(string(good), `"headers_doc_b64":"`, `"headers_doc_b64":"!`, 1)),
	} {
		require.Error(t, j.Judge(decision("EFFECTED"), ev), name)
	}
	for name, r := range map[string]*read{
		"a body that is not an array": newRead(`{"items":[]}`),
		"a null body":                 newRead(`null`),
		"an element without a name":   newRead(`[{"id":"x"}]`),
		"a name that is a number":     newRead(`[{"display-name":7}]`),
		"a marker that is a number":   newRead(`[{"display-name":"vcn-main","cic-approval":7}]`),
		"an element that is not one":  newRead(`["vcn-main"]`),
	} {
		require.Error(t, judge(t, "EFFECTED", r), name)
	}
	sep := newRead(`[` + ours() + `]`)
	sep.name = "a/b"
	sep.seal()
	assert.ErrorContains(t, judge(t, "EFFECTED", sep), "carry no separator")
	unsets := []Judge{{}}
	for _, mut := range []func(*Judge){func(x *Judge) { x.Operation = "" }, func(x *Judge) { x.NameField = "" }, func(x *Judge) { x.CorrelationField = "" },
		func(x *Judge) { x.ReadOperation = "" }, func(x *Judge) { x.ReadPath = "" }, func(x *Judge) { x.ScopeQueryKey = "" },
		func(x *Judge) { x.NameQueryKey = "" }, func(x *Judge) { x.PagingHeader = "" }} {
		c := j
		mut(&c)
		unsets = append(unsets, c)
	}
	for _, u := range unsets {
		assert.Error(t, u.Judge(decision("EFFECTED"), good), "an unset judge decides nothing")
	}
	assert.Error(t, j.Judge(nil, good))
	_, err := ReadInteractionDigest([]byte("x"))
	assert.Error(t, err)
	badRec := newRead(`[]`)
	badRec.rec.RecordVersion = 9
	_, err = ReadInteractionDigest(badRec.evidence(t))
	assert.Error(t, err)
}

func TestTheOriginOfTheReadIsTheHostsOwnOrNothingIsDecided(t *testing.T) {
	r := newRead(`[` + ours() + `]`)
	ev := r.evidence(t)
	digest, err := ReadInteractionDigest(ev)
	require.NoError(t, err)
	held := func(d string) bool { return d == digest }
	require.NoError(t, Origin{Inner: j, Known: held}.Judge(decision("EFFECTED"), ev))
	for name, o := range map[string]Origin{
		"the host holds no such record": {Inner: j, Known: func(string) bool { return false }},
		"no log at all":                 {Inner: j},
		"no judge of the content":       {Known: held},
	} {
		require.Error(t, o.Judge(decision("EFFECTED"), ev), name)
	}
	assert.ErrorContains(t, Origin{Inner: j, Known: func(string) bool { return false }}.Judge(decision("EFFECTED"), ev), "not shown to be its own")
	assert.Error(t, Origin{Inner: j, Known: held}.Judge(decision("EFFECTED"), []byte("x")), "unreadable evidence")
	// the content is still judged: a held record of an unmarked listing decides nothing
	bad := newRead(`[{"display-name":"vcn-main"}]`)
	bd, err := ReadInteractionDigest(bad.evidence(t))
	require.NoError(t, err)
	assert.Error(t, Origin{Inner: j, Known: func(d string) bool { return d == bd }}.Judge(decision("EFFECTED"), bad.evidence(t)))
}

func TestTheCarriedRecordCanBeReadBack(t *testing.T) {
	r := newRead(`[]`)
	got, err := ReadRecord(r.evidence(t))
	require.NoError(t, err)
	want, err := hostsign.RecordDigest(r.rec)
	require.NoError(t, err)
	have, err := hostsign.RecordDigest(got)
	require.NoError(t, err)
	assert.Equal(t, want, have)
	_, err = ReadRecord([]byte("x"))
	assert.Error(t, err)
}

// The marker may sit inside an object member of the element (as a provider's tag map does): the correlation field is then a dotted
// path, and only a string at exactly that path is the marker.
func TestTheCorrelationMayBeAMemberOfANestedObject(t *testing.T) {
	jn := j
	jn.CorrelationField = "freeform-tags.cic-approval"
	run := func(items string) error {
		return jn.Judge(decision("EFFECTED"), newRead(items).evidence(t))
	}
	require.NoError(t, run(`[{"display-name":"vcn-main","freeform-tags":{"cic-approval":"`+approvalDigest+`"}}]`))
	other := "sha256:" + strings.Repeat("cd", 32)
	for name, items := range map[string]string{
		"another digest in the tags":  `[{"display-name":"vcn-main","freeform-tags":{"cic-approval":"` + other + `"}}]`,
		"the marker one level up":     `[{"display-name":"vcn-main","cic-approval":"` + approvalDigest + `"}]`,
		"the marker beside the tags":  `[{"display-name":"vcn-main","freeform-tags":{"x":{"cic-approval":"` + approvalDigest + `"}}}]`,
		"the tags are not an object":  `[{"display-name":"vcn-main","freeform-tags":"` + approvalDigest + `"}]`,
		"no tags at all":              `[{"display-name":"vcn-main"}]`,
		"a dotted member of the name": `[{"display-name":"vcn-main","freeform-tags.cic-approval":"` + approvalDigest + `"}]`,
	} {
		assert.Error(t, run(items), name)
	}
	assert.Error(t, run(`[{"display-name":"vcn-main","freeform-tags":{"cic-approval":7}}]`), "a marker that is not a string is unreadable, not a match")
}
