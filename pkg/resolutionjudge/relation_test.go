package resolutionjudge

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/hostsign"
)

const (
	relInstance = "ocid1.instance.oc1..i1"
	relSubnet   = "ocid1.subnet.oc1..s1"
)

const relProfileDoc = `{"kind":"CICEffectiveConfigProfileV1","resource_kind":"synthetic:instance","operations":["observe"],"projection":["displayName"],"derivations":[` +
	`{"field":"subnetId","rule":"select-unique","read":"observe-attachments","where":{"instanceId":"$resource_id","lifecycleState":"ATTACHED"},"require":{"nicIndex":0},` +
	`"pick":"subnetId","pattern":"^ocid1\\.subnet\\.","single_page_header":"opc-next-page"}]}`

// relPin is the pin of the relation of a synthetic instance: the profile's rule, the read that is granted under the name list_attachments.
func relPin() RelationPin {
	return RelationPin{Profile: json.RawMessage(relProfileDoc), Field: "subnetId", ReadPath: "/20160918/vnicAttachments", ScopeQueryKey: "compartmentId",
		NameQueryKey: "instanceId", GrantOperation: "list_attachments"}
}

// relRead is one read of the attachments of an instance as the host records it (form 3), with the parts a test may alter.
type relRead struct {
	body, host, binding, resource, scope, object string
	headers                                      http.Header
	observed                                     bool
}

func newRelRead(items string) *relRead {
	return &relRead{body: items, host: "h", binding: sha([]byte("b")), resource: relInstance, scope: "scope-1", object: relInstance, observed: true}
}

func (r *relRead) evidence(t *testing.T) ([]byte, string) {
	bodyDigest := sha([]byte(r.body))
	hdoc := hostsign.ResponseHeadersDocument([]string{"opc-next-page"}, r.headers, r.observed, &bodyDigest)
	q := sha([]byte(hostsign.CanonicalQuery(map[string]string{"compartmentId": r.scope, "instanceId": r.object})))
	hd, status := sha(hdoc), 200
	rec := hostsign.Record{InteractionID: "i-2", Decision: "allowed", Method: "GET", Host: r.host, PathSHA256: sha([]byte("/20160918/vnicAttachments")), Status: &status,
		ResponseBodySHA256: &bodyDigest, PolicyDigest: sha([]byte("p")), ProfileDigest: sha([]byte("q")), SigningProfileDigest: sha([]byte("s")),
		RecordVersion: hostsign.RecordFormHeaders, QuerySHA256: &q, ResponseHeadersSHA256: &hd,
		Intent: hostsign.RecordIntent{Operation: "list_attachments", ResourceID: r.resource, BindingDigest: r.binding}}
	ev, err := Assemble(r.scope, r.object, rec, hdoc, []byte(r.body))
	require.NoError(t, err)
	d, err := hostsign.RecordDigest(rec)
	require.NoError(t, err)
	return ev, d
}

func attachment(state string, nic int, subnet string) string {
	b, _ := json.Marshal(map[string]any{"id": "a-" + state, "instanceId": relInstance, "lifecycleState": state, "nicIndex": nic, "subnetId": subnet})
	return string(b)
}

// A relation is derived from the host's own whole read of the other resource by the profile's rule, for this object, by this host and binding;
// whatever is less - a read the host does not hold, one of another host, binding, object or scope, a paged or unobserved answer, a repeated
// member, an ambiguous or not primary or not live element, a value of another form - derives nothing.
func TestARelationIsDerivedOnlyFromTheHostsWholeReadOfThisObject(t *testing.T) {
	rel, err := relPin().Parse()
	require.NoError(t, err)
	derive := func(r *relRead, known bool, scope, object, host, binding string) (string, error) {
		ev, d := r.evidence(t)
		return rel.Derive(ev, scope, object, host, binding, func(x string) bool { return known && x == d })
	}
	good := newRelRead("[" + attachment("ATTACHED", 0, relSubnet) + "]")
	got, err := derive(good, true, "scope-1", relInstance, "h", good.binding)
	require.NoError(t, err)
	assert.Equal(t, relSubnet, got)

	other := newRelRead("[" + attachment("ATTACHED", 0, relSubnet) + "]")
	other.host = "another-host"
	foreignBinding := newRelRead(good.body)
	foreignBinding.binding = sha([]byte("another binding"))
	foreignObject := newRelRead(good.body)
	foreignObject.resource = "ocid1.instance.oc1..other"
	foreignScope := newRelRead(good.body)
	foreignScope.scope = "scope-2"
	paged := newRelRead(good.body)
	paged.headers = http.Header{"Opc-Next-Page": {"p2"}}
	unobserved := newRelRead(good.body)
	unobserved.observed = false
	for name, tc := range map[string]struct {
		r     *relRead
		known bool
	}{
		"a read the host does not hold":    {good, false},
		"a read of another host":           {other, true},
		"a read under another binding":     {foreignBinding, true},
		"a read made for another object":   {foreignObject, true},
		"a read of another scope":          {foreignScope, true},
		"a paged answer":                   {paged, true},
		"headers the host did not observe": {unobserved, true},
		"a repeated member":                {newRelRead(`[{"instanceId":"` + relInstance + `","lifecycleState":"ATTACHED","nicIndex":0,"subnetId":"` + relSubnet + `","subnetId":"ocid1.subnet.oc1..s2"}]`), true},
		"two live attachments":             {newRelRead("[" + attachment("ATTACHED", 0, relSubnet) + "," + attachment("ATTACHED", 1, relSubnet) + "]"), true},
		"the live one is not the primary":  {newRelRead("[" + attachment("ATTACHED", 1, relSubnet) + "]"), true},
		"no live attachment":               {newRelRead("[" + attachment("DETACHING", 0, relSubnet) + "]"), true},
		"no attachment":                    {newRelRead("[]"), true},
		"a value that is not a subnet":     {newRelRead("[" + attachment("ATTACHED", 0, "ocid1.vcn.oc1..v") + "]"), true},
		"not a list":                       {newRelRead(`{"a":1}`), true},
	} {
		if name == "a read of another host" {
			// the read of the object itself was made at "h"; this one at another host
			_, err = derive(tc.r, tc.known, "scope-1", relInstance, "h", tc.r.binding)
		} else if name == "a read under another binding" {
			_, err = derive(tc.r, tc.known, "scope-1", relInstance, "h", good.binding)
		} else {
			_, err = derive(tc.r, tc.known, "scope-1", relInstance, "h", tc.r.binding)
		}
		assert.Error(t, err, name)
	}
	// the object asked for is the object read: a read made for another one, offered for this one
	_, err = derive(good, true, "scope-1", "ocid1.instance.oc1..other", "h", good.binding)
	assert.Error(t, err, "the object asked for is not the object read")
	_, err = derive(good, true, "scope-2", relInstance, "h", good.binding)
	assert.Error(t, err, "the scope asked for is not the scope read")
}

// The evidence of an adoption that rests on a relation read bundles the read of the object with the read of the other resource; every digest
// is found, the list read first; evidence without a bundle is the list read as it was.
func TestTheEvidenceOfAnAdoptionBundlesTheReadsAndNamesEveryRecord(t *testing.T) {
	list := newRead(`[{"id":"` + relInstance + `","display-name":"vcn-main"}]`)
	relRead := newRelRead("[" + attachment("ATTACHED", 0, relSubnet) + "]")
	rev, rd := relRead.evidence(t)
	lev := list.evidence(t)
	plain, err := AssembleAdoption(lev, nil)
	require.NoError(t, err)
	assert.Equal(t, lev, plain)
	bundle, err := AssembleAdoption(lev, map[string][]byte{"subnet": rev})
	require.NoError(t, err)
	l, rel, err := SplitAdoption(bundle)
	require.NoError(t, err)
	assert.Equal(t, lev, l)
	assert.Equal(t, rev, rel["subnet"])
	ld, err := hostsign.RecordDigest(list.rec)
	require.NoError(t, err)
	digests, err := ReadInteractionDigests(bundle)
	require.NoError(t, err)
	assert.Equal(t, []string{ld, rd}, digests)
	one, err := ReadInteractionDigest(bundle)
	require.NoError(t, err)
	assert.Equal(t, ld, one, "the digest of a bundle is the list read's")
	_, _, err = SplitAdoption([]byte(`{"kind":"CICAdoptionEvidenceV0","list":{},"related":{},"extra":1}`))
	assert.Error(t, err)

	// the judge finds the parent from the relation read, and only from a read it was pinned for
	j := AdoptJudge{Judge: Judge{NameField: "display-name", ReadOperation: "list-vcns", ReadPath: "/20160918/vcns", ScopeQueryKey: "compartmentId", NameQueryKey: "displayName", PagingHeader: "opc-next-page"},
		IDField: "id", Scopes: []string{"scope-1"}, Known: func(x string) bool { return x == ld || x == rd }}
	d := adoptDecisionOf(relInstance)
	relation, err := relPin().Parse()
	require.NoError(t, err)
	relRead.binding = list.rec.Intent.BindingDigest
	relRead.host = list.rec.Host
	rev, rd = relRead.evidence(t)
	j.Known = func(x string) bool { return x == ld || x == rd }
	bundle, err = AssembleAdoption(lev, map[string][]byte{"subnet": rev})
	require.NoError(t, err)
	j.Relations = map[string]Relation{"subnet": relation}
	ids, err := j.ParentsOf(d, bundle)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"subnet": relSubnet}, ids)
	noPin := j
	noPin.Relations = map[string]Relation{}
	_, err = noPin.ParentsOf(d, bundle)
	assert.Error(t, err, "a relation read the operator did not pin")
	_, err = j.ParentsOf(d, lev)
	assert.Error(t, err, "no read that shows the relation")
	assert.NoError(t, j.JudgeAdopt(d, bundle), "the adoption of the object itself rests on the list read")
}

// A profile of version 2 keeps the select-unique rules of version 1 with their meaning: the relation is read from it the same, whatever further
// rules (select-related, with its own members) it carries; a profile of another kind, or a member the form does not have, is refused.
func TestARelationIsReadFromAProfileOfVersionOneOrTwoOnly(t *testing.T) {
	pin := func(profile string) RelationPin {
		p := relPin()
		p.Profile = json.RawMessage(profile)
		return p
	}
	_, err := pin(relProfileDoc).Parse()
	require.NoError(t, err)
	v2 := strings.Replace(relProfileDoc, "ProfileV1", "ProfileV2", 1)
	_, err = pin(v2).Parse()
	require.NoError(t, err, "version 2")
	related := strings.Replace(v2, `"derivations":[`, `"derivations":[{"field":"bootVolume","rule":"select-related","read":"r","where":{"a":"b"},"pick":"p","pattern":"^x","single_page_header":"h","then_read":"t","then_id":"id","then_pick":"s"},`, 1)
	_, err = pin(related).Parse()
	require.NoError(t, err, "a version 2 profile with a select-related rule")
	for name, doc := range map[string]string{"version 9": strings.Replace(relProfileDoc, "ProfileV1", "ProfileV9", 1), "an unknown member": strings.Replace(relProfileDoc, `"derivations":[`, `"note":"x","derivations":[`, 1)} {
		_, err = pin(doc).Parse()
		require.Error(t, err, name)
	}
}
