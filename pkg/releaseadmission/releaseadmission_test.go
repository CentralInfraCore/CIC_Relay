package releaseadmission

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The reference model (Python, scratch, non-normative) is the differential oracle: testdata/reference-results.json holds, for
// every shared vector, the outcome the reference computes (codes, claims, content and artifact digests, the advanced state), made
// by testdata/../golden.py-style harness over the same vector files. The Go package must reproduce all of it.

func readDoc(t *testing.T, name string) doc {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	v, err := Decode(raw)
	require.NoError(t, err)
	return v.(doc)
}

// abstractVerifier is the reference model's abstract signature: the vector says whether the signature value verifies. It exists
// only to replay the shared vectors; it is not a verifier anyone could use in production.
type abstractVerifier struct{}

func (abstractVerifier) Verify(sig Signature, _ string) bool { return string(sig.Value) == "ok" }

func list(v any) []any { l, _ := v.([]any); return l }

func ts(t *testing.T, s string) time.Time {
	tm, err := ParseTS(s)
	require.NoError(t, err)
	return tm
}

func hours(t *testing.T, v any) time.Duration {
	f, err := v.(json.Number).Float64()
	require.NoError(t, err)
	return time.Duration(f * float64(time.Hour))
}

func stateOf(t *testing.T, v any) State {
	n, _ := getInt(v, "high_water_sequence")
	root, _ := getStr(v, "high_water_root")
	return State{HighWaterSequence: n, HighWaterRoot: root}
}

func byID(t *testing.T, name, key string) map[string]doc {
	out := map[string]doc{}
	for _, r := range list(readDoc(t, name)[key]) {
		out[r.(doc)["id"].(string)] = r.(doc)
	}
	return out
}

// the 21 ReleaseStatus / head vectors, with the reference's head code, applicability and advanced state
func TestStatusVectorsMatchTheReference(t *testing.T) {
	vectors := list(readDoc(t, "status-vectors.json")["vectors"])
	ref := byID(t, "reference-results.json", "status")
	require.Len(t, vectors, 21)
	anyAdmit, anyRefuse := false, false
	for _, v := range vectors {
		c := v.(doc)
		id := c["id"].(string)
		t.Run(id, func(t *testing.T) {
			pol := Policy{MaxAge: hours(t, c["policy"].(doc)["max_age_hours"])}
			pol.MinimumHeadSequence, _ = getInt(c["policy"], "minimum_head_sequence")
			now, _ := getStr(c, "now")
			hr := CheckHead(c["head"], list(c["records"]), stateOf(t, c["state"]), pol, ts(t, now), func(rec any) bool {
				cap, _ := getStr(rec, "issuer", "capability")
				return cap == RequiredCapability
			})
			schema, _ := getStr(c["probe"], "schema")
			digest, _ := getStr(c["probe"], "content_digest")
			admit := Applicability(schema, digest, hr, list(c["records"]))

			assert.Equal(t, ref[id]["head"], hr.Code, "head code")
			assert.Equal(t, ref[id]["admit"], admit, "applicability")
			assert.Equal(t, ref[id]["state"].(doc)["high_water_sequence"].(json.Number).String(), json.Number(itoa(hr.State.HighWaterSequence)).String())
			root, _ := ref[id]["state"].(doc)["high_water_root"].(string)
			assert.Equal(t, root, hr.State.HighWaterRoot, "the advanced state")
			assert.Equal(t, c["expect_head"], hr.Code)
			assert.Equal(t, c["expect_admit"], admit)
			anyAdmit = anyAdmit || admit == "ADMIT"
			anyRefuse = anyRefuse || strings.HasPrefix(admit, "REFUSE") || strings.HasPrefix(admit, "FAIL_CLOSED")
		})
	}
	assert.True(t, anyAdmit && anyRefuse, "the vector set exercises both outcomes")
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func inputOf(t *testing.T, c doc) Input {
	art := c["artifact"].(doc)
	a := Artifact{Payload: art["payload"].(string)}
	for _, s := range list(art["signatures"]) {
		sg := s.(doc)
		var chain []string
		for _, x := range list(sg["chain"]) {
			chain = append(chain, x.(string))
		}
		ok, _ := sg["sig_ok"].(bool)
		value := []byte("bad")
		if ok {
			value = []byte("ok")
		}
		a.Signatures = append(a.Signatures, Signature{Role: sg["role"].(string), Signer: sg["signer"].(string), Chain: chain, Signs: sg["signs"].(string),
			Value: value, CertNotAfter: sg["cert_not_after"].(string)})
	}
	b, err := ParseBundle(c["bundle"])
	require.NoError(t, err)
	pin, _ := getStr(c["operator"], "pinned_bundle_digest")
	minV, _ := getInt(c["operator"], "minimum_bundle_version")
	now, _ := getStr(c, "now")
	var evidence map[string]string
	if ev, ok := c["time_evidence"].(doc); ok {
		evidence = map[string]string{}
		for k, v := range ev {
			evidence[k] = v.(string)
		}
	}
	schema, _ := getStr(c, "schema")
	return Input{Artifact: a, Verifier: abstractVerifier{}, Schema: schema, Records: list(c["records"]), Head: c["head"], Bundle: b, Operator: Operator{pin, minV},
		State: stateOf(t, c["state"]), Policy: Policy{MaxAge: hours(t, c["policy"].(doc)["max_age_hours"])}, Now: ts(t, now), TimeEvidence: evidence}
}

// the 37 admission vectors: verdict, code, every claim, both digests and the advanced state against the reference
func TestAdmissionVectorsMatchTheReference(t *testing.T) {
	vectors := list(readDoc(t, "admission-vectors.json")["admission"])
	ref := byID(t, "reference-results.json", "admission")
	require.Len(t, vectors, 37)
	codes := map[string]bool{}
	for _, v := range vectors {
		c := v.(doc)
		id := c["id"].(string)
		t.Run(id, func(t *testing.T) {
			res := Admit(inputOf(t, c))
			want := ref[id]
			assert.Equal(t, want["admitted"], res.Admitted)
			assert.Equal(t, want["code"], res.Code)
			for claim, w := range want["claims"].(doc) {
				assert.Equal(t, w, res.Claims[claim], claim)
			}
			if cd, ok := want["content_digest"].(string); ok {
				assert.Equal(t, cd, res.ContentDigest, "content digest")
			} else {
				assert.Empty(t, res.ContentDigest, "undetermined content digest")
			}
			assert.Equal(t, want["artifact_digest"], res.ArtifactDigest)
			rootWant, _ := want["state"].(doc)["high_water_root"].(string)
			assert.Equal(t, rootWant, res.State.HighWaterRoot)
			seqWant, _ := getInt(want["state"], "high_water_sequence")
			assert.Equal(t, seqWant, res.State.HighWaterSequence)
			// the vector's own expectation is the same thing
			assert.Equal(t, c["expect"].(doc)["code"], res.Code)
			codes[res.Code] = true
		})
	}
	assert.Greater(t, len(codes), 12, "the vectors cover many distinct outcomes")
}

func TestRotationVectorsMatchTheReference(t *testing.T) {
	vectors := list(readDoc(t, "admission-vectors.json")["rotation"])
	ref := byID(t, "reference-results.json", "rotation")
	require.Len(t, vectors, 9)
	for _, v := range vectors {
		c := v.(doc)
		id := c["id"].(string)
		t.Run(id, func(t *testing.T) {
			cur, err := ParseBundle(c["current"])
			require.NoError(t, err)
			rot := c["rotation"].(doc)
			next, err := ParseBundle(rot["new_bundle"])
			require.NoError(t, err)
			ok, _ := rot["sig_ok"].(bool)
			by, _ := getStr(rot, "authorized_by")
			signs, _ := getStr(rot, "signs")
			value := []byte("bad")
			if ok {
				value = []byte("ok")
			}
			got := AcceptRotation(cur, next, Rotation{AuthorizedBy: by, Signs: signs, Signature: Signature{Role: RotationCapability, Signer: by, Value: value}}, abstractVerifier{})
			assert.Equal(t, ref[id]["code"], got)
			assert.Equal(t, c["expect"], got)
		})
	}
}

// the invariants of the common semantics, over every admission vector
func TestInvariants(t *testing.T) {
	for _, v := range list(readDoc(t, "admission-vectors.json")["admission"]) {
		c := v.(doc)
		res := Admit(inputOf(t, c))
		all := true
		var first string
		for _, k := range ClaimOrder {
			if res.Claims[k] != "OK" {
				all = false
				if first == "" {
					first = res.Claims[k]
				}
			}
		}
		assert.Equal(t, all, res.Admitted, c["id"], "admitted only if every claim is OK")
		assert.Equal(t, res.Admitted, res.Code == "ADMIT", c["id"])
		if !res.Admitted {
			assert.Equal(t, first, res.Code, c["id"], "the code is the highest-priority failing claim")
		}
		assert.Len(t, res.Claims, len(ClaimOrder), c["id"], "every claim is evaluated, even after an earlier failure")
	}
}

func TestCanonicalFormIsPythonsSortedCompactJSON(t *testing.T) {
	d, err := CanonicalDigest(doc{"b": json.Number("1"), "a": []any{"é", "x\"y", "\n", nil, true}})
	require.NoError(t, err)
	var b strings.Builder
	b.WriteString(`{"a":["é","x\"y","\n",null,true],"b":1}`)
	d2, err := CanonicalDigest(mustDecode(t, b.String()))
	require.NoError(t, err)
	assert.Equal(t, d, d2, "key order and whitespace do not change the digest")
	_, err = CanonicalDigest(doc{"f": 1.5})
	assert.Error(t, err, "a float has no canonical form here")
	e1, _ := CanonicalDigest("a\x01b")
	e2, _ := CanonicalDigest("a\u0001b")
	assert.Equal(t, e1, e2)
	assert.NotEqual(t, e1, mustDigest(t, "ab"))
}

func mustDecode(t *testing.T, s string) any {
	v, err := Decode([]byte(s))
	require.NoError(t, err)
	return v
}

func mustDigest(t *testing.T, v any) string {
	d, err := CanonicalDigest(v)
	require.NoError(t, err)
	return d
}

// --- inputs the shared vectors do not exercise: malformed material fails closed with a named reason ---

func rec(t *testing.T, mut func(m doc)) any {
	v := mustDecode(t, `{"kind":"ReleaseStatus","subject":{"content":{"schema":"s","content_version":"v0.1.0","content_digest":"sha256:`+strings.Repeat("a", 64)+`"},`+
		`"artifact":{"file":"f","artifact_digest":"sha256:`+strings.Repeat("b", 64)+`","build_hash":"x"}},"status":"applicable","effective_from":"2026-12-01T00:00:00Z",`+
		`"sequence":1,"supersedes":null,"issuer":{"key":"k-status"}}`).(doc)
	if mut != nil {
		mut(v)
	}
	return v
}

func issuerK(rec any) bool { k, _ := getStr(rec, "issuer", "key"); return k == "k-status" }

func TestRecordValidationNamesItsFailure(t *testing.T) {
	assert.Equal(t, "", validateRecord(rec(t, nil), issuerK), "positive control")
	for name, mut := range map[string]func(m doc){
		"wrong kind":                          func(m doc) { m["kind"] = "Other" },
		"no kind":                             func(m doc) { delete(m, "kind") },
		"unknown status":                      func(m doc) { m["status"] = "maybe" },
		"no status":                           func(m doc) { delete(m, "status") },
		"restricted without reason":           func(m doc) { m["status"] = "restricted" },
		"not-applicable with an empty reason": func(m doc) { m["status"] = "not-applicable"; m["reason"] = doc{} },
		"short content digest":                func(m doc) { m["subject"].(doc)["content"].(doc)["content_digest"] = "sha256:ab" },
		"content digest not sha256":           func(m doc) { m["subject"].(doc)["content"].(doc)["content_digest"] = "md5:" + strings.Repeat("a", 67) },
		"no artifact digest":                  func(m doc) { delete(m["subject"].(doc)["artifact"].(doc), "artifact_digest") },
		"sequence zero":                       func(m doc) { m["sequence"] = mustDecode(t, "0") },
		"sequence not a number":               func(m doc) { m["sequence"] = "1" },
		"no effective_from":                   func(m doc) { delete(m, "effective_from") },
		"effective_from with a fraction":      func(m doc) { m["effective_from"] = "2026-12-01T00:00:00.5Z" },
		"effective_from with an offset":       func(m doc) { m["effective_from"] = "2026-12-01T00:00:00+01:00" },
	} {
		assert.Equal(t, "INVALID_RECORD", validateRecord(rec(t, mut), issuerK), name)
	}
	assert.Equal(t, "INVALID_ISSUER", validateRecord(rec(t, func(m doc) { m["issuer"] = doc{"key": "k-other"} }), issuerK))
	assert.Equal(t, "INVALID_RECORD", validateRecord("not an object", issuerK))
	// a reason that is present and non-empty
	assert.Equal(t, "", validateRecord(rec(t, func(m doc) { m["status"] = "restricted"; m["reason"] = doc{"class": "security-finding"} }), issuerK))
	assert.Equal(t, "", validateRecord(rec(t, func(m doc) { m["status"] = "restricted"; m["reason"] = "text" }), issuerK))
	assert.Equal(t, "INVALID_RECORD", validateRecord(rec(t, func(m doc) { m["status"] = "restricted"; m["reason"] = "" }), issuerK))
	assert.Equal(t, "INVALID_RECORD", validateRecord(rec(t, func(m doc) { m["status"] = "restricted"; m["reason"] = []any{} }), issuerK))
	assert.Equal(t, "", validateRecord(rec(t, func(m doc) { m["status"] = "restricted"; m["reason"] = []any{"x"} }), issuerK))
}

func TestStrictTimestamps(t *testing.T) {
	for _, ok := range []string{"2026-12-05T12:00:00Z", "1999-01-31T00:00:00Z"} {
		_, err := ParseTS(ok)
		assert.NoError(t, err, ok)
	}
	for _, bad := range []string{"", "2026-12-05", "2026-12-05T12:00:00", "2026-12-05T12:00:00.1Z", "2026-12-05 12:00:00Z", "2026-13-05T12:00:00Z", "2026-12-05T25:00:00Z", " 2026-12-05T12:00:00Z"} {
		_, err := ParseTS(bad)
		assert.Error(t, err, bad)
	}
}

func goodHead(t *testing.T, records []any) doc {
	root, err := RootDigest(records)
	require.NoError(t, err)
	return mustDecode(t, `{"kind":"ReleaseStatusHead","sequence":9,"root_digest":"`+root+`","record_count":`+itoa(int64(len(records)))+
		`,"issued_at":"2026-12-05T06:00:00Z","valid_until":"2026-12-07T12:00:00Z"}`).(doc)
}

func TestHeadChecksAreFailClosed(t *testing.T) {
	now := ts(t, "2026-12-05T12:00:00Z")
	pol := Policy{MaxAge: 168 * time.Hour, MinimumHeadSequence: 5}
	records := []any{rec(t, nil)}
	check := func(h any, st State, p Policy) string { return CheckHead(h, records, st, p, now, issuerK).Code }

	assert.Equal(t, "OK", check(goodHead(t, records), State{}, pol), "positive control")
	assert.Equal(t, "UNVERIFIED_FRESHNESS", check(nil, State{}, pol), "no head")
	mut := func(f func(h doc)) any { h := goodHead(t, records); f(h); return h }
	assert.Equal(t, "INVALID_HEAD", check(mut(func(h doc) { delete(h, "issued_at") }), State{}, pol))
	assert.Equal(t, "INVALID_HEAD", check(mut(func(h doc) { h["valid_until"] = "tomorrow" }), State{}, pol))
	assert.Equal(t, "INVALID_HEAD", check(mut(func(h doc) { delete(h, "sequence") }), State{}, pol))
	assert.Equal(t, "INVALID_HEAD", check(mut(func(h doc) { h["root_digest"] = 7 }), State{}, pol))
	assert.Equal(t, "INVALID_HEAD", check(mut(func(h doc) { h["record_count"] = "1" }), State{}, pol))
	assert.Equal(t, "ROOT_MISMATCH", check(mut(func(h doc) { h["record_count"] = mustDecode(t, "2") }), State{}, pol))
	assert.Equal(t, "ROOT_MISMATCH", check(mut(func(h doc) { h["root_digest"] = "sha256:" + strings.Repeat("0", 64) }), State{}, pol))
	assert.Equal(t, "NOT_YET_VALID", check(mut(func(h doc) { h["issued_at"] = "2026-12-05T12:06:00Z" }), State{}, pol))
	assert.Equal(t, "OK", check(mut(func(h doc) { h["issued_at"] = "2026-12-05T12:05:00Z" }), State{}, pol), "inside the skew")
	assert.Equal(t, "STALE_EXPIRED", check(mut(func(h doc) { h["valid_until"] = "2026-12-05T11:59:59Z" }), State{}, pol))
	assert.Equal(t, "OK", check(mut(func(h doc) { h["valid_until"] = "2026-12-05T12:00:00Z" }), State{}, pol), "valid until now, inclusive")
	assert.Equal(t, "STALE_AGE", check(goodHead(t, records), State{}, Policy{MaxAge: 5*time.Hour + 59*time.Minute, MinimumHeadSequence: 5}))
	assert.Equal(t, "OK", check(goodHead(t, records), State{}, Policy{MaxAge: 6 * time.Hour, MinimumHeadSequence: 5}), "exactly the maximum age")
	// replay, fork and the first-admission anchor
	assert.Equal(t, "REPLAY", check(goodHead(t, records), State{HighWaterSequence: 10, HighWaterRoot: "x"}, pol))
	assert.Equal(t, "FORK", check(goodHead(t, records), State{HighWaterSequence: 9, HighWaterRoot: "sha256:" + strings.Repeat("1", 64)}, pol))
	root, _ := RootDigest(records)
	assert.Equal(t, "OK", check(goodHead(t, records), State{HighWaterSequence: 9, HighWaterRoot: root}, pol), "the same head again")
	assert.Equal(t, "OK", check(goodHead(t, records), State{HighWaterSequence: 8, HighWaterRoot: "x"}, pol), "a newer head")
	assert.Equal(t, "UNVERIFIED_FRESHNESS", check(goodHead(t, records), State{}, Policy{MaxAge: pol.MaxAge, MinimumHeadSequence: 10}))
	assert.Equal(t, "OK", check(goodHead(t, records), State{}, Policy{MaxAge: pol.MaxAge, MinimumHeadSequence: 9}), "exactly the minimum")
	// the state advances only on success
	assert.Equal(t, State{HighWaterSequence: 9, HighWaterRoot: root}, CheckHead(goodHead(t, records), records, State{}, pol, now, issuerK).State)
	assert.Equal(t, State{HighWaterSequence: 10, HighWaterRoot: "x"}, CheckHead(goodHead(t, records), records, State{HighWaterSequence: 10, HighWaterRoot: "x"}, pol, now, issuerK).State)
}

func TestChainRules(t *testing.T) {
	r1 := rec(t, nil)
	d1 := mustDigest(t, r1)
	r2 := rec(t, func(m doc) {
		m["sequence"] = mustDecode(t, "2")
		m["supersedes"] = d1
		m["status"] = "restricted"
		m["reason"] = doc{"class": "security-finding"}
	})
	assert.Equal(t, "", checkChain([]any{r1, r2}, issuerK))
	assert.Equal(t, "", checkChain([]any{r2, r1}, issuerK), "order in the list does not matter")
	assert.Equal(t, "BAD_CHAIN", checkChain([]any{r2}, issuerK), "a chain must start at sequence 1")
	r3 := rec(t, func(m doc) { m["sequence"] = mustDecode(t, "3"); m["supersedes"] = mustDigest(t, r2) })
	assert.Equal(t, "BAD_CHAIN", checkChain([]any{r1, r3}, issuerK), "a gap")
	wrongPrev := rec(t, func(m doc) { m["sequence"] = mustDecode(t, "2"); m["supersedes"] = "sha256:" + strings.Repeat("0", 64) })
	assert.Equal(t, "BAD_CHAIN", checkChain([]any{r1, wrongPrev}, issuerK), "supersedes is not the previous record")
	assert.Equal(t, "BAD_CHAIN", checkChain([]any{rec(t, func(m doc) { m["supersedes"] = "sha256:" + strings.Repeat("0", 64) })}, issuerK), "the first record supersedes nothing")
	assert.Equal(t, "BAD_CHAIN", checkChain([]any{rec(t, func(m doc) { delete(m, "supersedes") })}, issuerK), "supersedes must be present")
	assert.Equal(t, "INVALID_ISSUER", checkChain([]any{rec(t, func(m doc) { m["issuer"] = doc{"key": "x"} })}, issuerK))
	// a different content has a chain of its own
	other := rec(t, func(m doc) {
		m["subject"].(doc)["content"].(doc)["content_digest"] = "sha256:" + strings.Repeat("c", 64)
	})
	assert.Equal(t, "", checkChain([]any{r1, other}, issuerK))
	// the latest record of a content decides, the first of equal sequences
	hr := HeadResult{Code: "OK"}
	cd := "sha256:" + strings.Repeat("a", 64)
	assert.Equal(t, "REFUSE:restricted", Applicability("s", cd, hr, []any{r1, r2}))
	assert.Equal(t, "ADMIT", Applicability("s", cd, hr, []any{r1}))
	assert.Equal(t, "ADMIT", Applicability("s", cd, hr, nil), "no record under a valid head: no restriction")
	assert.Equal(t, "ADMIT", Applicability("other", cd, hr, []any{r2}), "another schema")
	assert.Equal(t, "ADMIT", Applicability("s", "sha256:"+strings.Repeat("9", 64), hr, []any{r2}), "another content")
	assert.Equal(t, "FAIL_CLOSED:REPLAY", Applicability("s", cd, HeadResult{Code: "REPLAY"}, nil))
	assert.Equal(t, "REFUSE:unknown", Applicability("s", cd, hr, []any{rec(t, func(m doc) { m["status"] = "weird" })}))
}

func TestBundleParsingAndTheNilBundle(t *testing.T) {
	good := `{"kind":"TrustBundle","version":5,"anchors":["r"],"authorities":[{"key_id":"k","roles":["artifact:sign"]}],"required_roles":["artifact:sign"],"initial_checkpoint":{"min_head_sequence":5}}`
	b, err := ParseBundle(mustDecode(t, good))
	require.NoError(t, err)
	assert.EqualValues(t, 5, b.Version)
	assert.True(t, b.Anchors["r"])
	assert.True(t, b.holds("k", "artifact:sign"))
	assert.False(t, b.holds("k", "artifact:countersign"))
	assert.False(t, b.holds("other", "artifact:sign"))
	d1, err := b.Digest()
	require.NoError(t, err)
	withDigest := strings.Replace(good, `"version":5`, `"version":5,"digest":"sha256:ignored"`, 1)
	b2, err := ParseBundle(mustDecode(t, withDigest))
	require.NoError(t, err)
	d2, _ := b2.Digest()
	assert.Equal(t, d1, d2, "the bundle's own digest member is not part of its digest")

	for name, bad := range map[string]string{
		"not an object":              `[]`,
		"no version":                 strings.Replace(good, `"version":5,`, ``, 1),
		"string version":             strings.Replace(good, `"version":5`, `"version":"5"`, 1),
		"no anchors":                 strings.Replace(good, `"anchors":["r"],`, ``, 1),
		"anchors not strings":        strings.Replace(good, `["r"]`, `[1]`, 1),
		"anchors not a list":         strings.Replace(good, `"anchors":["r"]`, `"anchors":"r"`, 1),
		"no authorities":             strings.Replace(good, `"authorities":[{"key_id":"k","roles":["artifact:sign"]}],`, ``, 1),
		"authority roles not a list": strings.Replace(good, `"roles":["artifact:sign"]}],"required`, `"roles":"artifact:sign"}],"required`, 1),
		"no required roles":          strings.Replace(good, `"required_roles":["artifact:sign"],`, ``, 1),
		"no checkpoint":              strings.Replace(good, `,"initial_checkpoint":{"min_head_sequence":5}`, ``, 1),
	} {
		_, err := ParseBundle(mustDecode(t, bad))
		assert.Error(t, err, name)
	}
	res := Admit(Input{})
	assert.False(t, res.Admitted)
	assert.Equal(t, "BUNDLE_NOT_PINNED", res.Code, "no bundle at all is not a bundle that vouches for itself")
}

func TestIdentityOfTheSpec(t *testing.T) {
	cases := map[string]struct {
		payload string
		ok      bool
	}{
		"plain":                {"spec:\n  a: 1\n  b: [x, z]\n", true},
		"no spec":              {"metadata:\n  version: v1\n", false},
		"not yaml":             {"spec: [unclosed", false},
		"root is a list":       {"- spec\n", false},
		"a float":              {"spec:\n  a: 1.5\n", false},
		"a timestamp":          {"spec:\n  a: 2026-12-05T12:00:00Z\n", false},
		"a non-string key":     {"spec:\n  1: a\n", false},
		"nested float in list": {"spec:\n  a: [1, 2.5]\n", false},
		"null spec":            {"spec:\n", true},
		"a yaml 1.1 bool word": {"spec:\n  a: yes\n", false},
		"bools and nulls":      {"spec:\n  a: true\n  b: null\n", true},
	}
	for name, c := range cases {
		content, artifact, code := identityClaim(Artifact{Payload: c.payload})
		assert.Equal(t, sha(c.payload), artifact, name)
		if c.ok {
			assert.Equal(t, "OK", code, name)
			assert.Regexp(t, `^sha256:[0-9a-f]{64}$`, content, name)
		} else {
			assert.Equal(t, "CONTENT_DIGEST_UNDETERMINED", code, name)
			assert.Empty(t, content, name)
		}
	}
	// the same content in another representation has the same content identity and another artifact identity
	a1, _, _ := identityClaim(Artifact{Payload: "spec:\n  a: 1\n  b: [x, z]\n"})
	a2, art2, _ := identityClaim(Artifact{Payload: "spec: {b: [x, z], a: 1}\n"})
	assert.Equal(t, a1, a2)
	assert.NotEqual(t, sha("spec:\n  a: 1\n  b: [x, z]\n"), art2)
}

func TestTheFirstOfEqualSequencesDecidesApplicability(t *testing.T) {
	// Applicability is exported: with equal sequences (which a valid chain never has) the reference's max() takes the first
	first := rec(t, func(m doc) { m["status"] = "restricted"; m["reason"] = "x" })
	second := rec(t, func(m doc) { m["status"] = "not-applicable"; m["reason"] = "x" })
	cd := "sha256:" + strings.Repeat("a", 64)
	assert.Equal(t, "REFUSE:restricted", Applicability("s", cd, HeadResult{Code: "OK"}, []any{first, second}))
	assert.Equal(t, "BAD_CHAIN", checkChain([]any{first, second}, issuerK), "and a chain with two records of one sequence is refused")
}

func TestBundleVersionBoundary(t *testing.T) {
	raw := `{"kind":"TrustBundle","version":5,"anchors":["r"],"authorities":[],"required_roles":[],"initial_checkpoint":{"min_head_sequence":0}}`
	b, err := ParseBundle(mustDecode(t, raw))
	require.NoError(t, err)
	pin, _ := b.Digest()
	assert.Equal(t, "OK", bundleClaim(b, Operator{PinnedBundleDigest: pin, MinimumBundleVersion: 5}), "exactly the minimum")
	assert.Equal(t, "OK", bundleClaim(b, Operator{PinnedBundleDigest: pin, MinimumBundleVersion: 4}))
	assert.Equal(t, "BUNDLE_STALE", bundleClaim(b, Operator{PinnedBundleDigest: pin, MinimumBundleVersion: 6}))
	assert.Equal(t, "BUNDLE_NOT_PINNED", bundleClaim(b, Operator{PinnedBundleDigest: "sha256:" + strings.Repeat("0", 64), MinimumBundleVersion: 1}), "not pinned wins over any version")
	assert.Equal(t, "BUNDLE_NOT_PINNED", bundleClaim(b, Operator{}))
}

// The strict YAML profile CICYAMLv1: the independent Python implementation and this one agree on every case of the corpus, in
// the category of each refusal and in each accepted case's digest. Neither library's defaults decide anything.
func TestStrictYAMLProfileAgreesWithTheIndependentPythonImplementation(t *testing.T) {
	corpus := list(readDoc(t, "yaml-corpus.json")["cases"])
	raw, err := os.ReadFile("testdata/yaml-corpus-python-results.json")
	require.NoError(t, err)
	resDoc, err := Decode(raw)
	require.NoError(t, err)
	ref := map[string]doc{}
	for _, r := range list(resDoc) {
		ref[r.(doc)["id"].(string)] = r.(doc)
	}
	require.Len(t, corpus, 71)
	accepted, refused := 0, 0
	for _, c := range corpus {
		cd := c.(doc)
		id := cd["id"].(string)
		got, err := ContentDigest(cd["yaml"].(string))
		want := ref[id]
		if code, isRef := want["refused"].(string); isRef {
			var r *Refusal
			require.ErrorAs(t, err, &r, "%s %s", id, cd["description"])
			assert.Equal(t, code, r.Code, "%s %s", id, cd["description"])
			refused++
			continue
		}
		require.NoError(t, err, "%s %s", id, cd["description"])
		assert.Equal(t, want["digest"], got, "%s %s", id, cd["description"])
		accepted++
	}
	assert.Equal(t, 28, accepted)
	assert.Equal(t, 43, refused)
}

// the owner's table, as explicit expectations (independent of the Python results file)
func TestStrictYAMLProfileTheOwnersCorpus(t *testing.T) {
	d := func(y string) (string, error) { return ContentDigest(y) }
	same := func(a, b string) {
		da, ea := d(a)
		db, eb := d(b)
		require.NoError(t, ea, a)
		require.NoError(t, eb, b)
		assert.Equal(t, da, db, "%q and %q are one identity", a, b)
	}
	differ := func(a, b string) {
		da, _ := d(a)
		db, _ := d(b)
		assert.NotEqual(t, da, db, "%q and %q are not one identity", a, b)
	}
	code := func(y string) string {
		_, err := d(y)
		var r *Refusal
		if assert.ErrorAs(t, err, &r, y) {
			return r.Code
		}
		return ""
	}
	for _, w := range []string{"yes", "no", "on", "off", "Yes", "NO", "On", "OFF", "y", "n", "True", "FALSE", "Null", "NULL"} {
		assert.Equal(t, "AMBIGUOUS_SCALAR", code("spec:\n  a: "+w+"\n"), w)
	}
	assert.Equal(t, "AMBIGUOUS_SCALAR", code("spec:\n  yes: 1\n"), "a key yes")
	differ("spec:\n  a: \"yes\"\n", "spec:\n  a: true\n")
	differ("spec:\n  a: \"1\"\n", "spec:\n  a: 1\n")
	same("spec:\n  a: 1\n", "spec:\n  a: 1\n")
	assert.Equal(t, "AMBIGUOUS_SCALAR", code("spec:\n  a: 01\n"))
	assert.Equal(t, "AMBIGUOUS_SCALAR", code("spec:\n  a: 1.0\n"))
	same("spec:\n  a: null\n", "spec:\n  a: ~\n")
	same("spec:\n  a: ~\n", "spec:\n  a:\n")
	differ("spec:\n  a: null\n", "spec:\n  a: \"null\"\n")
	assert.Equal(t, "AMBIGUOUS_SCALAR", code("spec:\n  d: 2026-12-05\n"))
	same("spec:\n  d: \"2026-12-05\"\n", "spec:\n  d: '2026-12-05'\n")
	assert.Equal(t, "DUPLICATE_KEY", code("spec:\n  a: 1\n  a: 2\n"))
	assert.Equal(t, "ANCHOR", code("spec:\n  a: &x 1\n"))
	assert.Equal(t, "NON_STRING_KEY", code("spec:\n  1: a\n"))
	assert.Equal(t, "NON_STRING_KEY", code("spec:\n  true: a\n"))
	same("spec:\n  a: 1\n  b: 2\n", "spec:\n  b: 2\n  a: 1\n")
	same("spec:\n  a: 1\n  b: [x, z]\n", "spec: {b: [x, z], a: 1}\n")
	differ("spec:\n  a: 1\n", "spec:\n  a: 2\n")
}

// A refusal of the strict YAML profile is a DIAGNOSTIC: whoever sees only the error string has to be able to tell which profile
// refused the content and under which category. The refusal travels out of the production entry point ContentDigest as a plain
// error, so this checks the rendering on the value ContentDigest really returns, not on a hand-built Refusal.
func TestARefusalRendersTheProfileAndItsCategory(t *testing.T) {
	// positive control: content the profile accepts has no error to render
	_, err := ContentDigest("spec:\n  a: 1\n")
	require.NoError(t, err)

	for _, c := range []struct{ yaml, code string }{
		{"spec:\n  a: yes\n", "AMBIGUOUS_SCALAR"},
		{"spec:\n  a: 1\n  a: 2\n", "DUPLICATE_KEY"},
		{"spec:\n  a: &x 1\n", "ANCHOR"},
		{"spec:\n  1: a\n", "NON_STRING_KEY"},
	} {
		_, err := ContentDigest(c.yaml)
		var r *Refusal
		require.ErrorAs(t, err, &r, c.code)
		assert.Equal(t, c.code, r.Code)
		// the rendered message names the profile AND the category; neither may be dropped
		assert.Equal(t, "CICYAMLv1: "+c.code, err.Error(), c.code)
		assert.Equal(t, "CICYAMLv1: "+c.code, r.Error(), c.code)
	}
}
