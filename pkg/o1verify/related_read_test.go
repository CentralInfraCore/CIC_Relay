package o1verify

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/hostsign"
)

const (
	relSubnet = "ocid1.subnet.oc1.eu-frankfurt-1.aaaa"
	relPath   = "/20160918/vnicAttachments"
)

const relProfile = `{"kind":"CICEffectiveConfigProfileV1","resource_kind":"synthetic:instance","operations":["observe"],"projection":["displayName","mtu"],"derivations":[` +
	`{"field":"subnetId","rule":"select-unique","read":"observe-attachments","where":{"instanceId":"$resource_id","lifecycleState":"ATTACHED"},"require":{"nicIndex":0},` +
	`"pick":"subnetId","pattern":"^ocid1\\.subnet\\.","single_page_header":"opc-next-page"}]}`

func relList(instance, state string, nic int, subnet string) string {
	b, _ := json.Marshal(map[string]any{"id": "a-" + state, "instanceId": instance, "lifecycleState": state, "nicIndex": nic, "subnetId": subnet})
	return string(b)
}

// relCase is a read of an object (the policy's "observe") and a list read of its attachments in the same step, under a policy of
// record form 3 that names the header announcing a further page. headers is what the host observed of the list's response, or nil
// for a response it did not observe.
func relCase(t *testing.T, listBody string, headers http.Header, observed bool) *originCase {
	c := goodOrigin()
	c.policy.RecordVersion = hostsign.RecordFormHeaders
	c.policy.RecordResponseHeaders = []string{"opc-next-page"}
	c.policy.Operations["observe-attachments"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: relPath, Collection: true, RetainResponse: true,
		QueryKeys: []string{"compartmentId", "instanceId"}, QueryBind: map[string]string{"instanceId": "resource_id", "compartmentId": "scope"}}
	// the read of the object itself
	empty := sha([]byte(""))
	objBodyDigest := sha([]byte(c.body))
	c.record["record_version"], c.record["query_sha256"] = json.Number("3"), empty
	c.record["response_headers_sha256"] = sha(hostsign.ResponseHeadersDocument(c.policy.RecordResponseHeaders, http.Header{}, true, &objBodyDigest))
	c.body = originBody
	c.result = `{"state":` + originBody + `,"effective_config":{"displayName":"prod","mtu":9000,"subnetId":"` + relSubnet + `"},"provider_metadata":{"resource_id":"x"}}`
	// the list read
	listDigest := sha([]byte(listBody))
	doc := hostsign.ResponseHeadersDocument(c.policy.RecordResponseHeaders, headers, observed, &listDigest)
	q := sha([]byte(hostsign.CanonicalQuery(map[string]string{"compartmentId": originScope, "instanceId": originRes})))
	list := map[string]any{"decision": "allowed", "method": "GET", "host": originHost, "status": json.Number("200"), "request_body_sha256": nil,
		"path_sha256": sha([]byte(relPath)), "response_body_sha256": listDigest, "record_version": json.Number("3"), "query_sha256": q,
		"response_headers_sha256": sha(doc), "intent": map[string]any{"operation": "observe-attachments", "resource_id": originRes, "binding_digest": originBind}}
	c.more = []map[string]any{list}
	c.profiles = [][]byte{[]byte(relProfile)}
	c.after = func(c *originCase, ev originEvidence) {
		list["policy_digest"] = c.policy.Digest()
		ev[listDigest] = []byte(listBody)
		ev[sha(doc)] = doc
	}
	return c
}

func onePage() http.Header { return http.Header{"Etag": {"e"}} }

func TestASubnetFromASinglePageListIsDerivedAndChecked(t *testing.T) {
	body := `[` + relList(originRes, "DETACHED", 0, "ocid1.subnet.oc1..old") + `,` + relList(originRes, "ATTACHED", 0, relSubnet) + `,` +
		relList("ocid1.instance.oc1..other", "ATTACHED", 0, "ocid1.subnet.oc1..other") + `]`
	got := relCase(t, body, onePage(), true).run()
	assert.Empty(t, got.reason)
	assert.True(t, got.effective.checked)
	assert.Empty(t, got.effective.reason, "the one ATTACHED nic-0 attachment of this instance names the subnet")
}

func TestARelatedValueIsOnlyAsGoodAsTheProofOfTheWholeList(t *testing.T) {
	good := `[` + relList(originRes, "ATTACHED", 0, relSubnet) + `]`
	for name, c := range map[string]struct {
		build func() *originCase
		want  string
	}{
		"a further page is announced": {func() *originCase {
			return relCase(t, good, http.Header{"Opc-Next-Page": {"p2"}}, true)
		}, ReasonListNotComplete},
		"the headers were not observed": {func() *originCase { return relCase(t, good, nil, false) }, ReasonHeaderUnobservable},
		"the module's subnet is not the list's": {func() *originCase {
			c := relCase(t, good, onePage(), true)
			c.result = strings.Replace(c.result, relSubnet, "ocid1.subnet.oc1..forged", 1)
			return c
		}, ReasonEffectiveConfigMismatch},
		"a subnet derived from a list with no match": {func() *originCase {
			c := relCase(t, `[`+relList(originRes, "DETACHED", 0, relSubnet)+`]`, onePage(), true)
			return c
		}, ReasonEffectiveConfigMismatch},
		"a subnet derived from two matches": {func() *originCase {
			// the module names the last (and, in another case, the first) of the matches: neither is derived
			c := relCase(t, `[`+relList(originRes, "ATTACHED", 0, "ocid1.subnet.oc1..one")+`,`+relList(originRes, "ATTACHED", 0, "ocid1.subnet.oc1..two")+`]`, onePage(), true)
			c.result = strings.Replace(c.result, relSubnet, "ocid1.subnet.oc1..two", 1)
			return c
		}, ReasonEffectiveConfigMismatch},
		"the one live attachment is not the primary one": {func() *originCase {
			return relCase(t, `[`+relList(originRes, "ATTACHED", 1, relSubnet)+`]`, onePage(), true)
		}, ReasonEffectiveConfigMismatch},
		"a matching element whose subnet is not one": {func() *originCase {
			return relCase(t, `[`+relList(originRes, "ATTACHED", 0, "not-an-ocid")+`]`, onePage(), true)
		}, ReasonEffectiveConfigMismatch},
		"a list that is no list": {func() *originCase { return relCase(t, `{"a":1}`, onePage(), true) }, ReasonTargetMismatch},
		"a list with a key twice": {func() *originCase {
			return relCase(t, `[{"subnetId":"a","subnetId":"b"}]`, onePage(), true)
		}, ReasonDuplicateKey},
		"no list read at all": {func() *originCase {
			c := relCase(t, good, onePage(), true)
			c.more = nil
			return c
		}, ReasonRelatedReadNotBound},
		"the list read was of another instance": {func() *originCase {
			c := relCase(t, good, onePage(), true)
			c.more[0]["intent"].(map[string]any)["resource_id"] = "ocid1.instance.oc1..other"
			return c
		}, ReasonRelatedReadNotBound},
		"the list's query is another scope's": {func() *originCase {
			c := relCase(t, good, onePage(), true)
			c.more[0]["query_sha256"] = sha([]byte(hostsign.CanonicalQuery(map[string]string{"compartmentId": "ocid1.compartment.oc1..zzzz", "instanceId": originRes})))
			return c
		}, ReasonQueryMismatch},
		"the list's record carries no headers digest": {func() *originCase {
			c := relCase(t, good, onePage(), true)
			delete(c.more[0], "response_headers_sha256")
			return c
		}, ReasonQueryMismatch},
		"the headers document is not retained": {func() *originCase {
			c := relCase(t, good, onePage(), true)
			inner := c.after
			c.after = func(c *originCase, ev originEvidence) {
				inner(c, ev)
				delete(ev, c.more[0]["response_headers_sha256"].(string))
			}
			return c
		}, ReasonEvidenceNotRetained},
		"the headers document is of another response": {func() *originCase {
			c := relCase(t, good, onePage(), true)
			other := sha([]byte("another body"))
			doc := hostsign.ResponseHeadersDocument([]string{"opc-next-page"}, onePage(), true, &other)
			inner := c.after
			c.after = func(c *originCase, ev originEvidence) {
				inner(c, ev)
				c.more[0]["response_headers_sha256"] = sha(doc)
				ev[sha(doc)] = doc
			}
			return c
		}, ReasonHeadersMismatch},
		"a headers document with an extra header": {func() *originCase {
			c := relCase(t, good, onePage(), true)
			bd := sha([]byte(good))
			doc := hostsign.ResponseHeadersDocument([]string{"opc-next-page", "x-other"}, onePage(), true, &bd)
			inner := c.after
			c.after = func(c *originCase, ev originEvidence) {
				inner(c, ev)
				c.more[0]["response_headers_sha256"] = sha(doc)
				ev[sha(doc)] = doc
			}
			return c
		}, ReasonHeadersMismatch},
		"a headers document written with spacing": {func() *originCase {
			c := relCase(t, good, onePage(), true)
			bd := sha([]byte(good))
			doc := []byte(strings.Replace(string(hostsign.ResponseHeadersDocument([]string{"opc-next-page"}, onePage(), true, &bd)), `,"`, `, "`, 1))
			inner := c.after
			c.after = func(c *originCase, ev originEvidence) {
				inner(c, ev)
				c.more[0]["response_headers_sha256"] = sha(doc)
				ev[sha(doc)] = doc
			}
			return c
		}, ReasonHeadersMismatch},
		"a policy that does not record headers": {func() *originCase {
			c := relCase(t, good, onePage(), true)
			c.policy.RecordVersion, c.policy.RecordResponseHeaders = hostsign.RecordFormQuery, nil
			return c
		}, ReasonQueryMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			got := c.build().run()
			if name == "a policy that does not record headers" {
				assert.Equal(t, c.want, got.reason, "the object's own record is already of another form")
				return
			}
			if c.want == ReasonQueryMismatch || c.want == ReasonRelatedReadNotBound || c.want == ReasonEvidenceNotRetained {
				assert.Equal(t, c.want, got.effective.reason)
				return
			}
			assert.Empty(t, got.reason)
			assert.Equal(t, c.want, got.effective.reason)
		})
	}
	t.Run("positive control", func(t *testing.T) {
		got := relCase(t, good, onePage(), true).run()
		assert.Empty(t, got.reason)
		assert.Empty(t, got.effective.reason)
	})
	t.Run("an instance with no attachment has no subnet, and says none", func(t *testing.T) {
		c := relCase(t, `[]`, onePage(), true)
		c.result = strings.Replace(c.result, `,"subnetId":"`+relSubnet+`"`, "", 1)
		got := c.run()
		assert.Empty(t, got.effective.reason)
	})
}

func TestTheHeaderStatesAreDistinguished(t *testing.T) {
	p := hostsign.Policy{RecordVersion: hostsign.RecordFormHeaders, RecordResponseHeaders: []string{"opc-next-page", "etag"}}
	body := sha([]byte("b"))
	rec := func(doc []byte) map[string]any {
		return map[string]any{"response_headers_sha256": sha(doc), "response_body_sha256": body}
	}
	ev := originEvidence{}
	add := func(doc []byte) map[string]any { ev[sha(doc)] = doc; return rec(doc) }
	opt := Options{Evidence: ev}
	st, reason := headerStates(opt, p, add(hostsign.ResponseHeadersDocument(p.RecordResponseHeaders, http.Header{"Etag": {"e1"}}, true, &body)))
	require.Empty(t, reason)
	assert.Equal(t, hostsign.HeaderAbsent, st["opc-next-page"].State)
	assert.Equal(t, hostsign.HeaderPresent, st["etag"].State)
	assert.Equal(t, []string{"e1"}, st["etag"].Values)
	// no response observed: the document needs no retention and nothing is absent
	none := hostsign.ResponseHeadersDocument(p.RecordResponseHeaders, nil, false, nil)
	st, reason = headerStates(Options{}, p, map[string]any{"response_headers_sha256": sha(none)})
	require.Empty(t, reason)
	assert.Equal(t, hostsign.HeaderUnobservable, st["opc-next-page"].State)
	assert.Equal(t, hostsign.HeaderUnobservable, st["etag"].State)
	// a policy of another form records nothing
	_, reason = headerStates(opt, hostsign.Policy{RecordVersion: hostsign.RecordFormQuery}, rec(none))
	assert.Equal(t, ReasonHeadersNotRecorded, reason)
	_, reason = headerStates(opt, p, map[string]any{})
	assert.Equal(t, ReasonHeadersNotRecorded, reason)
	_, reason = headerStates(opt, p, map[string]any{"response_headers_sha256": "x"})
	assert.Equal(t, ReasonHeadersNotRecorded, reason)
	// a present header with no value, or a value with no presence, is no document of the host's
	bad := []byte(strings.Replace(string(hostsign.ResponseHeadersDocument(p.RecordResponseHeaders, http.Header{"Etag": {"e1"}}, true, &body)), `"state":"present","values":["e1"]`, `"state":"present"`, 1))
	_, reason = headerStates(opt, p, add(bad))
	assert.Equal(t, ReasonHeadersMismatch, reason)
	// an unknown member
	extra := []byte(strings.Replace(string(hostsign.ResponseHeadersDocument(p.RecordResponseHeaders, http.Header{}, true, &body)), `{"headers"`, `{"note":"x","headers"`, 1))
	_, reason = headerStates(opt, p, add(extra))
	assert.Equal(t, ReasonHeadersMismatch, reason)
}

func TestInteractionsDigestOfFormThree(t *testing.T) {
	mk := func(version, q, h any) (string, error) {
		r := map[string]any{"seq": json.Number("0"), "intent": map[string]any{"operation": "o", "resource_id": "r", "binding_digest": "sha256:"}}
		for k, v := range map[string]any{"record_version": version, "query_sha256": q, "response_headers_sha256": h} {
			if v != nil {
				r[k] = v
			}
		}
		return InteractionsDigest([]map[string]any{r})
	}
	d := sha([]byte("x"))
	f2, err := mk(json.Number("2"), d, nil)
	require.NoError(t, err)
	f3, err := mk(json.Number("3"), d, sha([]byte("h")))
	require.NoError(t, err)
	assert.NotEqual(t, f2, f3)
	f3b, _ := mk(json.Number("3"), d, sha([]byte("h2")))
	assert.NotEqual(t, f3, f3b, "the digest covers the headers digest")
	for name, c := range map[string][3]any{
		"form 3 without headers":     {json.Number("3"), d, nil},
		"form 2 with headers":        {json.Number("2"), d, sha([]byte("h"))},
		"headers without a version":  {nil, nil, sha([]byte("h"))},
		"headers that are no digest": {json.Number("3"), d, "h"},
		"another version":            {json.Number("4"), d, sha([]byte("h"))},
	} {
		_, err := mk(c[0], c[1], c[2])
		assert.Error(t, err, name)
	}
}

func TestTheSelectUniqueRuleIsParsedStrictly(t *testing.T) {
	const head = `{"kind":"CICEffectiveConfigProfileV1","operations":["observe"],"projection":["a"],"derivations":[`
	rule := func(extra string) string {
		return head + `{"field":"f","rule":"select-unique","read":"r","where":{"k":"v"},"pick":"p","single_page_header":"h"` + extra + `}]}`
	}
	_, ok := parseProfile([]byte(rule("")))
	require.True(t, ok, "positive control")
	for name, extra := range map[string]string{
		"a pattern that is no pattern": `,"pattern":"("`,
		"a require that is an object":  `,"require":{"k":{"a":1}}`,
		"a require that is null":       `,"require":{"k":null}`,
		"a require with an empty key":  `,"require":{"":"v"}`,
		"a from":                       `,"from":"x"`,
	} {
		_, ok := parseProfile([]byte(rule(extra)))
		assert.False(t, ok, name)
	}
	_, ok = parseProfile([]byte(strings.Replace(rule(""), `"where":{"k":"v"},`, ``, 1)))
	assert.False(t, ok, "no where")
	_, ok = parseProfile([]byte(strings.Replace(rule(""), `"single_page_header":"h"`, `"single_page_header":""`, 1)))
	assert.False(t, ok, "no paging header")
	// a state rule may not carry the members of a related read
	_, ok = parseProfile([]byte(head + `{"field":"f","from":"a","rule":"rename","require":{"k":"v"}}]}`))
	assert.False(t, ok, "a state rule with a require")
	_, ok = parseProfile([]byte(head + `{"field":"f","from":"a","rule":"rename"}]}`))
	assert.True(t, ok, "a state rule alone")
}

// The module's correspondence documents (cic-module-oracle-cloud, module/correspondence), copied byte for byte. The module's own
// test holds the same two digests: a document changed on one side only fails that side's test.
const (
	moduleVCNProfileDigest      = "sha256:81d5c26b320b1d9cb80714a0eaee958d2e2595e1fb91d4f2b2a96592889b5e65"
	moduleInstanceProfileDigest = "sha256:bf445bef3b1d82d0722063bebcf16dc003cd6d6438be2c6ef9928608a353da1b"
)

func moduleProfile(t *testing.T, name string) []byte {
	raw, err := os.ReadFile("testdata/module-profiles/" + name + ".json")
	require.NoError(t, err)
	return raw
}

func TestTheModulesCorrespondenceDocumentsAreTheProfilesTheOperatorPins(t *testing.T) {
	for name, digest := range map[string]string{"vcn": moduleVCNProfileDigest, "instance": moduleInstanceProfileDigest} {
		raw := moduleProfile(t, name)
		assert.Equal(t, digest, sha(raw), name+": the copy is not the module's document, or the pin is stale")
		p, ok := parseProfile(raw)
		require.True(t, ok, name+" is a profile the verifier reads")
		assert.Equal(t, []string{"observe"}, p.Operations)
		assert.NotEmpty(t, p.ResourceKind)
		assert.NotEmpty(t, p.Projection)
	}
}

func TestTheModulesInstanceProfileDerivesTheSubnetFromAProvenSinglePage(t *testing.T) {
	list := `[` + relList(originRes, "ATTACHING", 1, "ocid1.subnet.oc1..new") + `,` + relList(originRes, "ATTACHED", 0, relSubnet) + `]`
	build := func(headers http.Header, observed bool, subnet string) *originCase {
		c := relCase(t, list, headers, observed)
		// the module's profile also derives the boot volume: its two reads are in the same step
		b := bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvID)
		c.policy.ResponseHeaderAllowlist = b.policy.ResponseHeaderAllowlist
		for _, name := range []string{"observe-boot-attachments", "observe-boot-volume"} {
			c.policy.Operations[name] = b.policy.Operations[name]
		}
		c.more = append(c.more, b.more...)
		inner := c.after
		c.after = func(c *originCase, ev originEvidence) {
			inner(c, ev)
			b.policy = c.policy
			b.after(b, ev)
		}
		c.profiles = [][]byte{moduleProfile(t, "instance")}
		c.result = `{"state":` + originBody + `,"effective_config":{"compartmentId":"` + originScope + `","displayName":"prod","bootVolume":{"id":"` + bvID + `","sizeInGBs":50}` + subnet + `},"provider_metadata":{"resource_id":"x"}}`
		return c
	}
	with := `,"subnetId":"` + relSubnet + `"`
	got := build(onePage(), true, with).run()
	assert.Empty(t, got.effective.reason, "the module's own rule, applied by the verifier to the recorded list")
	assert.True(t, got.effective.checked)
	assert.Equal(t, ReasonEffectiveConfigMismatch, build(onePage(), true, "").run().effective.reason, "a module that left the proven subnet out")
	assert.Equal(t, ReasonListNotComplete, build(http.Header{"Opc-Next-Page": {"p2"}}, true, with).run().effective.reason)
	assert.Equal(t, ReasonHeaderUnobservable, build(nil, false, with).run().effective.reason)
}
