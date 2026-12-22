package resolutionjudge

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/hostsign"
)

const (
	depScope  = "scope-1"
	depParent = "ocid1.subnet.b"
)

var dj = DependentsJudge{ReadOperation: "list-instances", ReadPath: "/20160918/instances", ScopeQueryKey: "compartmentId", ParentQueryKey: "subnetId",
	PagingHeader: "opc-next-page", IDField: "id", ParentField: "subnet.id"}

// depRead is one dependents read the way the host records it.
type depRead struct {
	rec     hostsign.Record
	hdoc    []byte
	body    []byte
	scope   string
	parent  string
	headers http.Header
}

func newDepRead(items string) *depRead {
	r := &depRead{scope: depScope, parent: depParent, body: []byte(items)}
	r.seal()
	return r
}

// seal recomputes the record and the headers document from the read's parts.
func (r *depRead) seal() {
	bodyDigest := sha(r.body)
	r.hdoc = hostsign.ResponseHeadersDocument([]string{"opc-next-page"}, r.headers, true, &bodyDigest)
	q := sha([]byte(hostsign.CanonicalQuery(map[string]string{"compartmentId": r.scope, "subnetId": r.parent})))
	hd, status := sha(r.hdoc), 200
	r.rec = hostsign.Record{InteractionID: "i-d", Decision: "allowed", Method: "GET", Host: "h", PathSHA256: sha([]byte("/20160918/instances")), Status: &status,
		ResponseBodySHA256: &bodyDigest, PolicyDigest: sha([]byte("p")), ProfileDigest: sha([]byte("q")), SigningProfileDigest: sha([]byte("s")),
		RecordVersion: hostsign.RecordFormHeaders, QuerySHA256: &q, ResponseHeadersSHA256: &hd,
		Intent: hostsign.RecordIntent{Operation: "list-instances", ResourceID: "r", BindingDigest: sha([]byte("b"))}}
}

func (r *depRead) evidence(t *testing.T) []byte {
	b, err := AssembleDependents(r.scope, r.parent, r.rec, r.hdoc, r.body)
	require.NoError(t, err)
	return b
}

func depJudge(t *testing.T, r *depRead) ([]string, error) {
	return dj.Judge(depScope, depParent, r.evidence(t))
}

func child(id, parent string) string {
	return `{"id":"` + id + `","subnet":{"id":"` + parent + `"}}`
}

func TestAWholeEmptyReadShowsNoDependents(t *testing.T) {
	ids, err := depJudge(t, newDepRead(`[]`))
	require.NoError(t, err)
	assert.NotNil(t, ids)
	assert.Empty(t, ids)
}

func TestTheDependentsOfAWholeReadAreListedSorted(t *testing.T) {
	ids, err := depJudge(t, newDepRead(`[`+child("ocid1.instance.z", depParent)+`,`+child("ocid1.instance.a", depParent)+`]`))
	require.NoError(t, err)
	assert.Equal(t, []string{"ocid1.instance.a", "ocid1.instance.z"}, ids)
}

func TestTheDigestToFindInTheArtifactIsTheRecordDigest(t *testing.T) {
	r := newDepRead(`[]`)
	d, err := DependentsInteractionDigest(r.evidence(t))
	require.NoError(t, err)
	want, err := hostsign.RecordDigest(r.rec)
	require.NoError(t, err)
	assert.Equal(t, want, d)
	_, err = DependentsInteractionDigest([]byte("x"))
	assert.Error(t, err)
	bad := newDepRead(`[]`)
	bad.rec.RecordVersion = 9
	_, err = DependentsInteractionDigest(bad.evidence(t))
	assert.Error(t, err)
}

func TestADependentsReadIsBoundToTheHostsRecord(t *testing.T) {
	mutate := map[string]func(r *depRead){
		"a denied read":     func(r *depRead) { r.rec.Decision = "denied" },
		"a failed read":     func(r *depRead) { r.rec.Decision = "failed" },
		"not a GET":         func(r *depRead) { r.rec.Method = "POST" },
		"answered 404":      func(r *depRead) { s := 404; r.rec.Status = &s },
		"answered 500":      func(r *depRead) { s := 500; r.rec.Status = &s },
		"no status":         func(r *depRead) { r.rec.Status = nil },
		"another operation": func(r *depRead) { r.rec.Intent.Operation = "list-subnets" },
		"another path":      func(r *depRead) { r.rec.PathSHA256 = sha([]byte("/20160918/subnets")) },
		"not form 3":        func(r *depRead) { r.rec.RecordVersion = hostsign.RecordFormQuery },
		"no query digest":   func(r *depRead) { r.rec.QuerySHA256 = nil },
		"no headers digest": func(r *depRead) { r.rec.ResponseHeadersSHA256 = nil },
		"another scope in the query": func(r *depRead) {
			q := sha([]byte("compartmentId=scope-2&subnetId=" + depParent))
			r.rec.QuerySHA256 = &q
		},
		"another parent in the query": func(r *depRead) {
			q := sha([]byte("compartmentId=scope-1&subnetId=ocid1.subnet.c"))
			r.rec.QuerySHA256 = &q
		},
		"an extra query key": func(r *depRead) {
			q := sha([]byte("compartmentId=scope-1&lifecycleState=RUNNING&subnetId=" + depParent))
			r.rec.QuerySHA256 = &q
		},
		"a body the record does not digest":             func(r *depRead) { r.body = []byte(`[` + child("ocid1.instance.x", depParent) + `]`) },
		"no body digest":                                func(r *depRead) { r.rec.ResponseBodySHA256 = nil },
		"a headers document the record does not digest": func(r *depRead) { r.hdoc = append(r.hdoc, ' ') },
	}
	for name, mut := range mutate {
		r := newDepRead(`[]`)
		mut(r)
		_, err := depJudge(t, r)
		require.Error(t, err, name)
		assert.ErrorIs(t, err, ErrEvidence, name)
	}
}

func TestAPagedOrUnobservableDependentsReadIsNotWhole(t *testing.T) {
	r := newDepRead(`[]`)
	r.headers = http.Header{"Opc-Next-Page": {"p2"}}
	r.seal()
	_, err := depJudge(t, r)
	assert.ErrorContains(t, err, "not verifiably absent")
	r = newDepRead(`[]`)
	r.hdoc = hostsign.ResponseHeadersDocument([]string{"opc-next-page"}, nil, false, nil)
	hd := sha(r.hdoc)
	r.rec.ResponseHeadersSHA256 = &hd
	_, err = depJudge(t, r)
	assert.Error(t, err)
	r = newDepRead(`[]`)
	r.hdoc = hostsign.ResponseHeadersDocument([]string{"etag"}, nil, true, ptr(sha(r.body)))
	hd = sha(r.hdoc)
	r.rec.ResponseHeadersSHA256 = &hd
	_, err = depJudge(t, r)
	assert.ErrorContains(t, err, "not verifiably absent")
	r = newDepRead(`[]`)
	other := sha([]byte("another response"))
	r.hdoc = hostsign.ResponseHeadersDocument([]string{"opc-next-page"}, nil, true, &other)
	hd = sha(r.hdoc)
	r.rec.ResponseHeadersSHA256 = &hd
	_, err = depJudge(t, r)
	assert.ErrorContains(t, err, "another response body")
}

func TestAnAmbiguousDependentsListingDecidesNothing(t *testing.T) {
	for name, items := range map[string]string{
		"a body that is not an array":          `{"items":[]}`,
		"a null body":                          `null`,
		"an element that is not an object":     `["ocid1.instance.a"]`,
		"an element without an identifier":     `[{"subnet":{"id":"` + depParent + `"}}]`,
		"an identifier that is a number":       `[{"id":7,"subnet":{"id":"` + depParent + `"}}]`,
		"an empty identifier":                  `[{"id":"","subnet":{"id":"` + depParent + `"}}]`,
		"an element that names no parent":      `[{"id":"ocid1.instance.a"}]`,
		"an element that names another parent": `[` + child("ocid1.instance.a", "ocid1.subnet.c") + `]`,
		"a parent that is a number":            `[{"id":"ocid1.instance.a","subnet":{"id":7}}]`,
		"a parent that is not an object":       `[{"id":"ocid1.instance.a","subnet":"x"}]`,
		"a repeated identifier":                `[` + child("ocid1.instance.a", depParent) + `,` + child("ocid1.instance.a", depParent) + `]`,
		"one good element and one foreign":     `[` + child("ocid1.instance.a", depParent) + `,` + child("ocid1.instance.b", "ocid1.subnet.c") + `]`,
	} {
		_, err := depJudge(t, newDepRead(items))
		require.Error(t, err, name)
		assert.ErrorIs(t, err, ErrEvidence, name)
	}
}

func TestTheDependentsEvidenceMustBeOfThisParentAndScope(t *testing.T) {
	r := newDepRead(`[]`)
	_, err := dj.Judge("scope-2", depParent, r.evidence(t))
	assert.ErrorContains(t, err, "not of")
	_, err = dj.Judge(depScope, "ocid1.subnet.c", r.evidence(t))
	assert.ErrorContains(t, err, "not of")
}

func TestTheDependentsJudgeRefusesWhatItCannotRead(t *testing.T) {
	good := newDepRead(`[]`).evidence(t)
	_, err := dj.Judge(depScope, depParent, good)
	require.NoError(t, err)
	for name, ev := range map[string][]byte{
		"another kind":                     []byte(strings.Replace(string(good), DependentsKind, "X", 1)),
		"the resolution kind":              []byte(strings.Replace(string(good), DependentsKind, Kind, 1)),
		"an unknown member":                []byte(strings.Replace(string(good), `"kind"`, `"extra":1,"kind"`, 1)),
		"trailing data":                    append(append([]byte{}, good...), []byte(` {}`)...),
		"not json":                         []byte("no dependents"),
		"empty":                            nil,
		"a body that is not base64":        []byte(strings.Replace(string(good), `"body_b64":"`, `"body_b64":"!`, 1)),
		"a headers doc that is not base64": []byte(strings.Replace(string(good), `"headers_doc_b64":"`, `"headers_doc_b64":"!`, 1)),
	} {
		_, err := dj.Judge(depScope, depParent, ev)
		require.Error(t, err, name)
	}
	for _, mut := range []func(*DependentsJudge){func(x *DependentsJudge) { x.ReadOperation = "" }, func(x *DependentsJudge) { x.ReadPath = "" },
		func(x *DependentsJudge) { x.ParentQueryKey = "" }, func(x *DependentsJudge) { x.PagingHeader = "" },
		func(x *DependentsJudge) { x.IDField = "" }, func(x *DependentsJudge) { x.ParentField = "" }} {
		c := dj
		mut(&c)
		_, err := c.Judge(depScope, depParent, good)
		assert.Error(t, err, "an unset judge decides nothing")
	}
	_, err = dj.Judge("", depParent, good)
	assert.Error(t, err)
	_, err = dj.Judge(depScope, "", good)
	assert.Error(t, err)
}

func TestADependentsReadIsAcceptedOnlyOfTheHostsOwnRecord(t *testing.T) {
	r := newDepRead(`[]`)
	ev := r.evidence(t)
	digest, err := DependentsInteractionDigest(ev)
	require.NoError(t, err)
	known := func(d string) bool { return d == digest }
	ids, err := DependentsOrigin{Inner: dj, Known: known}.Judge(depScope, depParent, ev)
	require.NoError(t, err)
	assert.Empty(t, ids)
	_, err = DependentsOrigin{Inner: dj}.Judge(depScope, depParent, ev)
	assert.ErrorContains(t, err, "not shown to be its own")
	_, err = DependentsOrigin{Inner: dj, Known: func(string) bool { return false }}.Judge(depScope, depParent, ev)
	assert.ErrorContains(t, err, "not shown to be its own")
	_, err = DependentsOrigin{Inner: dj, Known: known}.Judge(depScope, depParent, []byte("x"))
	assert.Error(t, err)
	// the content is still judged: a known record whose body lies is refused
	r2 := newDepRead(`[` + child("ocid1.instance.a", "ocid1.subnet.c") + `]`)
	ev2 := r2.evidence(t)
	d2, err := DependentsInteractionDigest(ev2)
	require.NoError(t, err)
	_, err = DependentsOrigin{Inner: dj, Known: func(d string) bool { return d == d2 }}.Judge(depScope, depParent, ev2)
	assert.ErrorIs(t, err, ErrEvidence)
}

// A mutation of any single byte of a valid evidence is refused, or it is the same decision (an empty answer stays empty).
func TestNoSingleByteChangeOfADependentsEvidenceChangesTheAnswerToEmpty(t *testing.T) {
	good := newDepRead(`[` + child("ocid1.instance.a", depParent) + `]`).evidence(t)
	ids, err := dj.Judge(depScope, depParent, good)
	require.NoError(t, err)
	require.Equal(t, []string{"ocid1.instance.a"}, ids)
	for i := range good {
		for _, b := range []byte{'0', 'x', '"', '}'} {
			if good[i] == b {
				continue
			}
			bad := append([]byte{}, good...)
			bad[i] = b
			got, err := dj.Judge(depScope, depParent, bad)
			if err == nil {
				assert.Equal(t, ids, got, "byte %d changed to %q gave another answer", i, b)
			}
		}
	}
}

func TestAnIdentifierThatIsNotValidUTF8IsNotTakenForAnother(t *testing.T) {
	r := newDepRead(`[{"id":"` + "\xc8" + `","subnet":{"id":"` + depParent + `"}}]`)
	_, err := depJudge(t, r)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrEvidence)
	assert.Contains(t, err.Error(), "UTF-8")
}

// A provider that filters by the parent alone is read with a query that is the parent only: the judge without a scope key accepts exactly
// that query, and the judge with one does not accept it (and the other way round).
func TestAReadThatCarriesNoScopeIsJudgedByItsParentOnlyQuery(t *testing.T) {
	scopeless := dj
	scopeless.ScopeQueryKey = ""
	r := newDepRead(`[]`)
	parentOnly := sha([]byte(hostsign.CanonicalQuery(map[string]string{"subnetId": depParent})))
	r.rec.QuerySHA256 = &parentOnly
	ids, err := scopeless.Judge(depScope, depParent, r.evidence(t))
	require.NoError(t, err)
	assert.Empty(t, ids)
	_, err = dj.Judge(depScope, depParent, r.evidence(t))
	require.Error(t, err, "a judge that expects the scope in the query refuses a parent-only read")
	_, err = scopeless.Judge(depScope, depParent, newDepRead(`[]`).evidence(t))
	require.Error(t, err, "a judge that expects the parent alone refuses a read that carried the scope")
	_, err = scopeless.Judge(depScope, "other", r.evidence(t))
	require.Error(t, err, "and the parent is still the one the evidence names")
}
