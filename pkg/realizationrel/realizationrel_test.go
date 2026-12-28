package realizationrel

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"sort"
	"strings"
	"testing"
)

// reached records every refusal code a test saw, so TestMain can fail when a code in the closed set has no test.
var reached = map[Code]bool{}

func expect(t *testing.T, err error, want Code) {
	t.Helper()
	got := CodeOf(err)
	if got != want {
		t.Fatalf("want %s, got %q (err=%v)", want, got, err)
	}
	reached[want] = true
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected refusal: %v", err)
	}
}

func TestMain(m *testing.M) {
	code := m.Run()
	// The guard needs the whole suite: not with -test.run (a part of it), and not with -test.list, which runs no test at
	// all (a tool that lists the tests, such as go-mutants' coverage-guided selection, would otherwise see a failure).
	if code == 0 && flag.Lookup("test.run").Value.String() == "" && flag.Lookup("test.list").Value.String() == "" {
		var missing []string
		for _, c := range AllCodes {
			if !reached[c] {
				missing = append(missing, string(c))
			}
		}
		if len(missing) > 0 {
			fmt.Fprintf(os.Stderr, "refusal codes with no test that reaches them: %v\n", missing)
			code = 1
		}
	}
	os.Exit(code)
}

// ---- synthetic fixtures: nothing here names a provider or a resource type ----

func baseDoc() map[string]any {
	return map[string]any{
		"kind": KindContract, "contract_id": "synthetic-rr", "version": "1.0.0", "serializer_id": SerializerCanonicalV1,
		"measured": MeasuredSynthetic,
		"members": []any{
			map[string]any{"body_member": "labels", "covers": []any{"tags.*"}, "semantics": SemReplaceWholeMap, "unchanged": UnchangedCarry,
				"mutable": []any{"labels.env"}, "carried": []any{"labels.*"}, "reserved": []any{"labels.managed"}, "volatile": []any{"tags.stamp"}},
			map[string]any{"body_member": "options", "covers": []any{"opts.*"}, "semantics": SemMergeKeys, "unchanged": UnchangedOmit,
				"mutable": []any{"options.*"}, "carried": []any{}, "reserved": []any{"options.locked"}, "volatile": []any{}},
			map[string]any{"body_member": "size", "covers": []any{"capacity"}, "semantics": SemReplaceScalar, "unchanged": UnchangedOmit,
				"mutable": []any{"size"}, "carried": []any{}, "reserved": []any{}, "volatile": []any{}},
		},
	}
}

func mem(d map[string]any, name string) map[string]any {
	for _, m := range d["members"].([]any) {
		if mm := m.(map[string]any); mm["body_member"] == name {
			return mm
		}
	}
	panic("no member " + name)
}

func marshal(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func pinOf(t testing.TB, raw []byte) []string {
	t.Helper()
	d, err := DigestOf(raw)
	if err != nil {
		t.Fatal(err)
	}
	return []string{d}
}

func admit(t testing.TB, d map[string]any) *Admitted {
	t.Helper()
	raw := marshal(t, d)
	a, err := Admit(raw, pinOf(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func baseObserved() map[string]any {
	return map[string]any{
		"tags.env": "drift", "tags.team": "net", "tags.extra": "x", "tags.stamp": "t1",
		"opts.a": 1, "opts.c": 3, "opts.locked": "L", "capacity": 10, "other.unrelated": "u",
	}
}

// carriedLabels is the labels member as the contract's "carry" emits it when the labels have no change.
const carriedLabels = `"labels":{"env":"drift","extra":"x","stamp":"t1","team":"net"}`

// pres adds the preserve entries for every carried key of baseObserved to s (carried is a subset of preserve).
func pres(s *SCS) *SCS {
	if s.Preserve == nil {
		s.Preserve = map[string]any{}
	}
	s.Preserve["tags.team"], s.Preserve["tags.extra"], s.Preserve["tags.stamp"] = "net", "x", "t1"
	return s
}

func scsEnv() *SCS {
	return &SCS{Changes: map[string]Change{"tags.env": {From: "drift", HasFrom: true, To: "prod", HasTo: true}}, Preserve: map[string]any{"tags.team": "net", "tags.extra": "x", "tags.stamp": "t1"}}
}

func derive(t testing.TB, a *Admitted, obs map[string]any, s *SCS) *ExpectedRequest {
	t.Helper()
	e, err := Derive(a, obs, s)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func bodyString(e *ExpectedRequest) string { return string(e.CanonicalBytes) }

// ---- admission ----

func TestAdmissionRefusalsWithPositiveControl(t *testing.T) {
	type tc struct {
		name  string
		code  Code
		bad   func(d map[string]any)
		fixed func(d map[string]any) // the same edit with only the defect repaired; nil means the base document
		raw   func(b []byte) []byte  // raw-byte edit instead of a document edit
	}
	set := func(m map[string]any, k string, v any) { m[k] = v }
	cases := []tc{
		{name: "unknown top-level key", code: CodeContractMalformed, bad: func(d map[string]any) { d["extra"] = 1 }},
		{name: "unknown member key", code: CodeContractMalformed, bad: func(d map[string]any) { mem(d, "size")["note"] = "x" }},
		{name: "wrong kind", code: CodeContractMalformed, bad: func(d map[string]any) { d["kind"] = "CICMemberContractV9" }},
		{name: "wrong type: members is an object", code: CodeContractMalformed, bad: func(d map[string]any) { d["members"] = map[string]any{} }},
		{name: "wrong type: covers is a string", code: CodeContractMalformed, bad: func(d map[string]any) { mem(d, "size")["covers"] = "capacity" }},
		{name: "null list", code: CodeContractMalformed, bad: func(d map[string]any) { mem(d, "size")["reserved"] = nil }},
		{name: "missing required member key", code: CodeContractMalformed, bad: func(d map[string]any) { delete(mem(d, "size"), "volatile") }},
		{name: "superseded kind V1", code: CodeContractSuperseded, bad: func(d map[string]any) { d["kind"] = KindContractV1 }},
		{name: "unchanged missing", code: CodeContractMalformed, bad: func(d map[string]any) { delete(mem(d, "size"), "unchanged") },
			fixed: func(d map[string]any) {}},
		{name: "unchanged is null", code: CodeContractMalformed, bad: func(d map[string]any) { mem(d, "size")["unchanged"] = nil }},
		{name: "unchanged has an unknown value", code: CodeContractMalformed, bad: func(d map[string]any) { mem(d, "size")["unchanged"] = "default" }},
		{name: "unchanged is not a string", code: CodeContractMalformed, bad: func(d map[string]any) { mem(d, "size")["unchanged"] = true }},
		{name: "whole-map member with unchanged omit", code: CodeContractOmitUnsafe, bad: func(d map[string]any) { mem(d, "labels")["unchanged"] = UnchangedOmit },
			fixed: func(d map[string]any) { mem(d, "labels")["unchanged"] = UnchangedCarry }},
		{name: "unknown semantics", code: CodeContractMalformed, bad: func(d map[string]any) { set(mem(d, "size"), "semantics", "append") }},
		{name: "bad version", code: CodeContractMalformed, bad: func(d map[string]any) { d["version"] = "1.0" }},
		{name: "bad measured marker", code: CodeContractMalformed, bad: func(d map[string]any) { d["measured"] = "guessed" }},
		{name: "no members", code: CodeContractMalformed, bad: func(d map[string]any) { d["members"] = []any{} }},
		{name: "duplicate body_member", code: CodeContractMalformed, bad: func(d map[string]any) {
			d["members"] = append(d["members"].([]any), map[string]any{"body_member": "size", "covers": []any{"cap2"}, "semantics": SemReplaceScalar, "unchanged": UnchangedOmit,
				"mutable": []any{"size"}, "carried": []any{}, "reserved": []any{}, "volatile": []any{}})
		}},
		{name: "mutable path outside its body member", code: CodeContractMalformed, bad: func(d map[string]any) { mem(d, "labels")["mutable"] = []any{"options.env"} }},
		{name: "scalar member with wildcard cover", code: CodeContractMalformed, bad: func(d map[string]any) { mem(d, "size")["covers"] = []any{"capacity.*"} }},
		{name: "two covers in one member", code: CodeContractMalformed, bad: func(d map[string]any) { mem(d, "size")["covers"] = []any{"capacity", "cap2"} }},
		{name: "path listed twice in one class", code: CodeContractMalformed, bad: func(d map[string]any) { mem(d, "labels")["carried"] = []any{"labels.*", "labels.*"} }},
		{name: "synthetic contract with evidence", code: CodeContractMalformed, bad: func(d map[string]any) { d["measurement_evidence_digest"] = "sha256:" + strings.Repeat("a", 64) }},
		{name: "evidence digest malformed", code: CodeContractMalformed, bad: func(d map[string]any) {
			d["measured"] = MeasuredProviderMeasured
			d["measurement_evidence_digest"] = "sha256:ABC"
		}, fixed: func(d map[string]any) {
			d["measured"] = MeasuredProviderMeasured
			d["measurement_evidence_digest"] = "sha256:" + strings.Repeat("a", 64)
		}},
		{name: "duplicate key", code: CodeContractMalformed, raw: func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"version":"1.0.0"`), []byte(`"version":"1.0.0","version":"1.0.0"`), 1)
		}},
		{name: "trailing data", code: CodeContractMalformed, raw: func(b []byte) []byte { return append(b, []byte(" {}")...) }},
		{name: "key spelled in another case", code: CodeContractMalformed, raw: func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"version"`), []byte(`"Version"`), 1)
		}},
		{name: "unmeasured semantics", code: CodeContractUnmeasured, bad: func(d map[string]any) { set(mem(d, "options"), "semantics", SemUnmeasured) }},
		{name: "provider-measured without evidence", code: CodeContractNoEvidence, bad: func(d map[string]any) { d["measured"] = MeasuredProviderMeasured },
			fixed: func(d map[string]any) {
				d["measured"] = MeasuredProviderMeasured
				d["measurement_evidence_digest"] = "sha256:" + strings.Repeat("b", 64)
			}},
		{name: "unknown serializer", code: CodeContractSerializer, bad: func(d map[string]any) { d["serializer_id"] = "cic-canonical-json-v2" }},
		{name: "covers overlap: exact path inside a wildcard", code: CodeContractCoversOverlap,
			bad: func(d map[string]any) { mem(d, "size")["covers"] = []any{"tags.env"} }},
		{name: "covers overlap: identical wildcard", code: CodeContractCoversOverlap,
			bad: func(d map[string]any) { mem(d, "options")["covers"] = []any{"tags.*"} }},
		{name: "class overlap: same exact path mutable and carried", code: CodeContractClassOverlap,
			bad: func(d map[string]any) { mem(d, "labels")["carried"] = []any{"labels.*", "labels.env"} }},
		{name: "class overlap: same wildcard mutable and carried", code: CodeContractClassOverlap,
			bad: func(d map[string]any) { mem(d, "labels")["mutable"] = []any{"labels.env", "labels.*"} }},
		{name: "class overlap: reserved and mutable exact", code: CodeContractClassOverlap,
			bad: func(d map[string]any) { mem(d, "labels")["reserved"] = []any{"labels.managed", "labels.env"} }},
		{name: "scalar member in two classes", code: CodeContractClassOverlap,
			bad: func(d map[string]any) { mem(d, "size")["reserved"] = []any{"size"} }},
	}
	// The control: the base document, and for each case the document with only that defect repaired, is admitted.
	rawBase := marshal(t, baseDoc())
	if _, err := Admit(rawBase, pinOf(t, rawBase)); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.fixed != nil {
				d := baseDoc()
				c.fixed(d)
				raw := marshal(t, d)
				if _, err := Admit(raw, pinOf(t, raw)); err != nil {
					t.Fatalf("positive control (repaired document) refused: %v", err)
				}
			}
			d := baseDoc()
			var raw []byte
			if c.bad != nil {
				c.bad(d)
				raw = marshal(t, d)
			} else {
				raw = c.raw(marshal(t, d))
			}
			pins := []string(nil)
			if dg, err := DigestOf(raw); err == nil {
				pins = []string{dg} // pinned, so the refusal below is the defect itself and not the missing pin
			}
			_, err := Admit(raw, pins)
			expect(t, err, c.code)
		})
	}
}

func TestPinning(t *testing.T) {
	raw := marshal(t, baseDoc())
	good := pinOf(t, raw)
	_, err := Admit(raw, good)
	ok(t, err)
	for name, pins := range map[string][]string{
		"no pins": nil, "empty pins": {}, "another digest": {"sha256:" + strings.Repeat("0", 64)}, "malformed pin": {"x"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Admit(raw, pins)
			expect(t, err, CodeContractNotPinned)
		})
	}
	// Tampering: a member's class moved (the carried wildcard becomes mutable) changes the digest, so the pin of the original does not admit it.
	d := baseDoc()
	mem(d, "labels")["carried"] = []any{}
	mem(d, "labels")["mutable"] = []any{"labels.env", "labels.*"}
	_, err = Admit(marshal(t, d), good)
	expect(t, err, CodeContractNotPinned)
	// Tampering: one scalar flipped (the reserved path dropped).
	d = baseDoc()
	mem(d, "labels")["reserved"] = []any{}
	_, err = Admit(marshal(t, d), good)
	expect(t, err, CodeContractNotPinned)
	// The digest is of the canonical form: another spelling of the same contract is the same pinned contract.
	var sp bytes.Buffer
	_ = json.Indent(&sp, raw, "", "   ")
	a, err := Admit(sp.Bytes(), good)
	ok(t, err)
	if a.Digest() != good[0] {
		t.Fatal("indented spelling changed the digest")
	}
	// The Decision's member_contract_digest.
	ok(t, a.MatchesDecision(good[0]))
	expect(t, a.MatchesDecision("sha256:"+strings.Repeat("1", 64)), CodeContractDigestMismatch)
}

// ---- derivation: the three semantics, each with a worked example ----

func TestWorkedExamples(t *testing.T) {
	a := admit(t, baseDoc())
	t.Run("replace-whole-map keeps team and extra", func(t *testing.T) {
		e := derive(t, a, baseObserved(), scsEnv())
		want := `{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"net"}}`
		if bodyString(e) != want {
			t.Fatalf("got %s", bodyString(e))
		}
	})
	t.Run("merge-keys carries only the changed keys", func(t *testing.T) {
		s := pres(&SCS{Changes: map[string]Change{
			"opts.a": {From: 1, HasFrom: true, To: 2, HasTo: true},
			"opts.b": {To: "new", HasTo: true}, // adds a key
		}})
		e := derive(t, a, baseObserved(), s)
		if got, want := bodyString(e), `{`+carriedLabels+`,"options":{"a":2,"b":"new"}}`; got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	})
	t.Run("replace-scalar carries the new scalar", func(t *testing.T) {
		s := pres(&SCS{Changes: map[string]Change{"capacity": {From: 10, HasFrom: true, To: 20, HasTo: true}}})
		e := derive(t, a, baseObserved(), s)
		if got, want := bodyString(e), `{`+carriedLabels+`,"size":20}`; got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	})
	t.Run("replace-whole-map removes a key", func(t *testing.T) {
		s := pres(&SCS{Changes: map[string]Change{"tags.env": {From: "drift", HasFrom: true}}})
		// the env key is mutable and removable; the others stay
		e := derive(t, a, baseObserved(), s)
		if got, want := bodyString(e), `{"labels":{"extra":"x","stamp":"t1","team":"net"}}`; got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	})
	t.Run("all three together; uncovered observed paths are not in the body", func(t *testing.T) {
		s := scsEnv()
		s.Changes["opts.a"] = Change{From: 1, HasFrom: true, To: 2, HasTo: true}
		s.Changes["capacity"] = Change{From: 10, HasFrom: true, To: 20, HasTo: true}
		e := derive(t, a, baseObserved(), s)
		want := `{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"net"},"options":{"a":2},"size":20}`
		if bodyString(e) != want {
			t.Fatalf("got %s", bodyString(e))
		}
		if !strings.HasPrefix(e.CanonicalPRRDigest, "sha256:") || len(e.CanonicalPRRDigest) != 71 {
			t.Fatal("digest form")
		}
	})
	t.Run("a nested and integer value is carried byte-identical", func(t *testing.T) {
		obs := baseObserved()
		obs["tags.team"] = map[string]any{"z": []any{int64(1), "b", nil, true}, "a": int64(-5)}
		e := derive(t, a, obs, scsEnv2(obs))
		if !strings.Contains(bodyString(e), `"team":{"a":-5,"z":[1,"b",null,true]}`) {
			t.Fatalf("got %s", bodyString(e))
		}
	})
}

func scsEnv2(obs map[string]any) *SCS {
	s := pres(&SCS{Changes: map[string]Change{"tags.env": {From: obs["tags.env"], HasFrom: true, To: "prod", HasTo: true}}})
	s.Preserve["tags.team"] = obs["tags.team"]
	return s
}

func TestDeriveRefusalsWithPositiveControl(t *testing.T) {
	a := admit(t, baseDoc())
	type tc struct {
		name string
		code Code
		obs  func(o map[string]any)
		scs  func(s *SCS)
		adm  func(d map[string]any)
	}
	cases := []tc{
		{name: "no changes", code: CodeDeriveNoChanges, scs: func(s *SCS) { s.Changes = map[string]Change{} }},
		{name: "change path is carried, not mutable", code: CodeDeriveNotMutable,
			scs: func(s *SCS) { s.Changes["tags.team"] = Change{From: "net", HasFrom: true, To: "ops", HasTo: true} }},
		{name: "change path is reserved", code: CodeDeriveNotMutable,
			obs: func(o map[string]any) {},
			scs: func(s *SCS) { s.Changes["tags.managed"] = Change{To: "y", HasTo: true} }},
		{name: "change path uncovered by any member", code: CodeDerivePathUncovered,
			scs: func(s *SCS) { s.Changes["other.unrelated"] = Change{From: "u", HasFrom: true, To: "v", HasTo: true} }},
		{name: "stale observation: from differs", code: CodeDeriveStale,
			scs: func(s *SCS) { s.Changes["tags.env"] = Change{From: "other", HasFrom: true, To: "prod", HasTo: true} }},
		{name: "stale observation: from absent but observed", code: CodeDeriveStale,
			scs: func(s *SCS) { s.Changes["tags.env"] = Change{To: "prod", HasTo: true} }},
		{name: "stale observation: from present but not observed", code: CodeDeriveStale,
			obs: func(o map[string]any) { delete(o, "tags.env") }},
		{name: "change that changes nothing", code: CodeDeriveNoop,
			scs: func(s *SCS) { s.Changes["tags.env"] = Change{From: "drift", HasFrom: true, To: "drift", HasTo: true} }},
		{name: "preserve value differs from observed", code: CodeDerivePreserveMismatch,
			scs: func(s *SCS) { s.Preserve["tags.team"] = "other" }},
		{name: "preserve path not observed", code: CodeDerivePreserveMismatch,
			scs: func(s *SCS) { s.Preserve["tags.nothere"] = "x" }},
		{name: "preserve on an uncovered path", code: CodeDerivePathUncovered,
			scs: func(s *SCS) { s.Preserve["other.unrelated"] = "u" }},
		{name: "path both changed and preserved", code: CodeDerivePreserveConflict,
			scs: func(s *SCS) { s.Preserve["tags.env"] = "drift" }},
		{name: "reserved key observed under a whole-map member", code: CodeDeriveReservedInBody,
			obs: func(o map[string]any) { o["tags.managed"] = "sys" }},
		{name: "observed key in no class", code: CodeDeriveUnclassified,
			adm: func(d map[string]any) { mem(d, "labels")["carried"] = []any{"labels.team"} }},
		{name: "merge-keys cannot remove a key", code: CodeDeriveUnrepresentable,
			scs: func(s *SCS) { s.Changes["opts.a"] = Change{From: 1, HasFrom: true} }},
		{name: "scalar cannot be removed", code: CodeDeriveUnrepresentable,
			scs: func(s *SCS) { s.Changes = map[string]Change{"capacity": {From: 10, HasFrom: true}} }},
		{name: "observed value is a float", code: CodeNumberProfile, obs: func(o map[string]any) { o["tags.team"] = 1.5 }},
		{name: "observed path is not a concrete path", code: CodeObservedMalformed, obs: func(o map[string]any) { o["tags.*"] = "x" }},
		{name: "SCS change has neither from nor to", code: CodeSCSMalformed, scs: func(s *SCS) { s.Changes["tags.env"] = Change{} }},
		{name: "SCS path invalid", code: CodeSCSMalformed, scs: func(s *SCS) { s.Changes["tags..env"] = Change{To: "x", HasTo: true} }},
		{name: "SCS value of an unsupported type", code: CodeSCSMalformed, scs: func(s *SCS) { s.Preserve["tags.team"] = struct{}{} }},
	}
	// The control: the base observation and SCS derive.
	derive(t, a, baseObserved(), scsEnv())
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			obs, s := baseObserved(), scsEnv()
			ad := a
			if c.adm != nil {
				d := baseDoc()
				c.adm(d)
				// the control for an admission-side edit is the unedited contract with the same input
				if _, err := Derive(a, obs, s); err != nil {
					t.Fatal(err)
				}
				ad = admit(t, d)
			}
			if c.obs != nil {
				c.obs(obs)
			}
			if c.scs != nil {
				c.scs(s)
			}
			_, err := Derive(ad, obs, s)
			expect(t, err, c.code)
			// positive control: undoing only the edit (a fresh, unedited input) derives.
			if c.adm == nil {
				if _, err := Derive(a, baseObserved(), scsEnv()); err != nil {
					t.Fatalf("control: %v", err)
				}
			}
		})
	}
}

func TestShuffledOrderDeterminism(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	raw := marshal(t, baseDoc())
	pins := pinOf(t, raw)
	obs := baseObserved()
	s := scsEnv()
	s.Changes["opts.a"] = Change{From: 1, HasFrom: true, To: 2, HasTo: true}
	s.Changes["opts.b"] = Change{To: "n", HasTo: true}
	s.Changes["capacity"] = Change{From: 10, HasFrom: true, To: 20, HasTo: true}
	s.Preserve["tags.extra"] = "x"
	s.Preserve["opts.c"] = 3
	a0, err := Admit(raw, pins)
	ok(t, err)
	e0 := derive(t, a0, obs, s)
	for i := 0; i < 300; i++ {
		d := baseDoc()
		ms := d["members"].([]any)
		rng.Shuffle(len(ms), func(i, j int) { ms[i], ms[j] = ms[j], ms[i] })
		for _, m := range ms {
			for _, k := range []string{"covers", "mutable", "carried", "reserved", "volatile"} {
				l := m.(map[string]any)[k].([]any)
				rng.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })
			}
		}
		b := shuffledJSON(rng, d)
		a, err := Admit(b, pins)
		if err != nil {
			t.Fatalf("iteration %d: %v\n%s", i, err, b)
		}
		if a.Digest() != a0.Digest() {
			t.Fatalf("iteration %d: contract digest depends on listing order", i)
		}
		// SCS and observed re-read from shuffled JSON, then derived from a fresh Go map each time
		sb := shuffledJSON(rng, map[string]any{"kind": KindSCS,
			"changes": map[string]any{
				"tags.env": map[string]any{"from": "drift", "to": "prod"}, "opts.a": map[string]any{"from": 1, "to": 2},
				"opts.b": map[string]any{"to": "n"}, "capacity": map[string]any{"from": 10, "to": 20}},
			"preserve": map[string]any{"tags.team": "net", "tags.extra": "x", "tags.stamp": "t1", "opts.c": 3}})
		ps, err := ParseSCS(sb)
		ok(t, err)
		if dg, _ := ps.Digest(); dg != mustDigest(t, s) {
			t.Fatalf("iteration %d: scs digest differs", i)
		}
		ob, err := ParseObserved(shuffledJSON(rng, obs))
		ok(t, err)
		e, err := Derive(a, ob, ps)
		ok(t, err)
		if e.CanonicalPRRDigest != e0.CanonicalPRRDigest || !bytes.Equal(e.CanonicalBytes, e0.CanonicalBytes) {
			t.Fatalf("iteration %d: derived body depends on order", i)
		}
	}
}

func mustDigest(t *testing.T, s *SCS) string {
	d, err := s.Digest()
	ok(t, err)
	return d
}

// shuffledJSON writes v with every object's members in a random order.
func shuffledJSON(rng *rand.Rand, v any) []byte {
	var b bytes.Buffer
	var w func(v any)
	w = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			rng.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
			b.WriteByte('{')
			for i, k := range keys {
				if i > 0 {
					b.WriteByte(',')
				}
				kb, _ := json.Marshal(k)
				b.Write(kb)
				b.WriteByte(':')
				w(t[k])
			}
			b.WriteByte('}')
		case []any:
			b.WriteByte('[')
			for i, e := range t {
				if i > 0 {
					b.WriteByte(',')
				}
				w(e)
			}
			b.WriteByte(']')
		default:
			eb, _ := json.Marshal(t)
			b.Write(eb)
		}
	}
	w(v)
	return b.Bytes()
}

// ---- SCS wire ----

func TestSCSWire(t *testing.T) {
	good := `{"kind":"CICSCSV1","changes":{"tags.env":{"from":"drift","to":"prod"}},"preserve":{"tags.team":"net"}}`
	_, err := ParseSCS([]byte(good))
	ok(t, err)
	for name, raw := range map[string]string{
		"duplicate key":          `{"kind":"CICSCSV1","kind":"CICSCSV1","changes":{},"preserve":{}}`,
		"duplicate path":         `{"kind":"CICSCSV1","changes":{"a":{"to":1},"a":{"to":2}},"preserve":{}}`,
		"unknown key":            `{"kind":"CICSCSV1","changes":{},"preserve":{},"x":1}`,
		"wrong kind":             `{"kind":"CICSCSV2","changes":{},"preserve":{}}`,
		"change with a stranger": `{"kind":"CICSCSV1","changes":{"a":{"to":1,"by":2}},"preserve":{}}`,
		"change not an object":   `{"kind":"CICSCSV1","changes":{"a":1},"preserve":{}}`,
		"bad path":               `{"kind":"CICSCSV1","changes":{"a b":{"to":1}},"preserve":{}}`,
		"trailing data":          good + ` 1`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseSCS([]byte(raw))
			expect(t, err, CodeSCSMalformed)
		})
	}
	_, err = ParseObserved([]byte(`{"a":1,"a":2}`))
	expect(t, err, CodeObservedMalformed)
	_, err = ParseObserved([]byte(`[1]`))
	expect(t, err, CodeObservedMalformed)
	// the digest does not depend on the spelling
	s1, _ := ParseSCS([]byte(good))
	s2, _ := ParseSCS([]byte(`{ "preserve" : {"tags.team":"net"}, "changes":{"tags.env":{"to":"prod","from":"drift"}}, "kind":"CICSCSV1" }`))
	if mustDigest(t, s1) != mustDigest(t, s2) {
		t.Fatal("scs digest depends on spelling")
	}
	// from and to are distinguishable from absent
	s3, _ := ParseSCS([]byte(`{"kind":"CICSCSV1","changes":{"a":{"to":null}},"preserve":{}}`))
	s4, _ := ParseSCS([]byte(`{"kind":"CICSCSV1","changes":{"a":{}},"preserve":{}}`))
	if s3 == nil {
		t.Fatal("null to is a value")
	}
	if s4 != nil {
		t.Fatal("a change with neither from nor to must be refused")
	}
}

// ---- comparison ----

func TestCompareCandidates(t *testing.T) {
	a := admit(t, baseDoc())
	e := derive(t, a, baseObserved(), scsEnv())
	type tc struct {
		name string
		body string
		code Code // "" = accepted
	}
	cases := []tc{
		{"exact derived body", `{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"net"}}`, ""},
		{"non-canonical but equal: spacing, key order, escaped key", "{ \"labels\" : { \"team\":\"net\",\n \"\\u0065nv\":\"prod\", \"stamp\":\"t1\", \"extra\":\"x\" } }", ""},
		{"drops team", `{"labels":{"env":"prod","extra":"x","stamp":"t1"}}`, CodeCompareMissingKey},
		{"adds a key", `{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"net","zzz":"1"}}`, CodeCompareExtraKey},
		{"changes another key", `{"labels":{"env":"prod","extra":"CHANGED","stamp":"t1","team":"net"}}`, CodeCompareValueDiffers},
		{"leaves env unchanged", `{"labels":{"env":"drift","extra":"x","stamp":"t1","team":"net"}}`, CodeCompareValueDiffers},
		{"value of another type", `{"labels":{"env":1,"extra":"x","stamp":"t1","team":"net"}}`, CodeCompareValueDiffers},
		{"includes a reserved path", `{"labels":{"env":"prod","extra":"x","managed":"y","stamp":"t1","team":"net"}}`, CodeCompareReservedPath},
		{"reserved path wins over a missing key", `{"labels":{"env":"prod","managed":"y"}}`, CodeCompareReservedPath},
		{"member of no contract entry", `{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"net"},"displayName":"n"}`, CodeCompareUnknownMember},
		{"member without an approved change", `{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"net"},"size":10}`, CodeCompareExtraKey},
		{"merge-shaped body for a whole-map member", `{"labels":{"env":"prod"}}`, CodeCompareWrongSemantics},
		{"scalar for a map member", `{"labels":"prod"}`, CodeCompareWrongSemantics},
		{"empty body", `{}`, CodeCompareMissingKey},
		{"duplicate key", `{"labels":{"env":"prod","env":"prod","extra":"x","stamp":"t1","team":"net"}}`, CodeCompareMalformed},
		{"duplicate key in another place", `{"labels":{"env":"prod"},"labels":{"env":"prod"}}`, CodeCompareMalformed},
		{"float value", `{"labels":{"env":"prod","extra":1.0,"stamp":"t1","team":"net"}}`, CodeNumberProfile},
		{"not an object", `["labels"]`, CodeCompareMalformed},
		{"trailing data", `{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"net"}} {}`, CodeCompareMalformed},
		{"invalid UTF-8", "{\"labels\":{\"env\":\"pr\xffod\",\"extra\":\"x\",\"stamp\":\"t1\",\"team\":\"net\"}}", CodeCompareMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sd, err := Compare(a, e, []byte(c.body))
			if c.code == "" {
				ok(t, err)
				// what would be sent is the host's serialization of the derived value, not the module's spelling
				if !bytes.Equal(sd.Bytes, e.CanonicalBytes) {
					t.Fatalf("sendable %s", sd.Bytes)
				}
				if c.body != string(sd.Bytes) && bytes.Equal(sd.Bytes, []byte(c.body)) {
					t.Fatal("module bytes were sent")
				}
				want, _, _ := ComputeDigests(a, e.Value)
				if sd.Digests != want || sd.Digests.SerializerID != SerializerCanonicalV1 {
					t.Fatalf("digests %+v", sd.Digests)
				}
				return
			}
			if sd != nil {
				t.Fatal("a refused candidate must not yield bytes")
			}
			expect(t, err, c.code)
		})
	}
}

func TestCompareMergeAndScalar(t *testing.T) {
	a := admit(t, baseDoc())
	s := pres(&SCS{Changes: map[string]Change{
		"opts.a":   {From: 1, HasFrom: true, To: 2, HasTo: true},
		"capacity": {From: 10, HasFrom: true, To: 20, HasTo: true}}})
	L := carriedLabels + `,`
	e := derive(t, a, baseObserved(), s)
	for _, c := range []struct {
		name, body string
		code       Code
	}{
		{"exact", `{` + L + `"options":{"a":2},"size":20}`, ""},
		{"merge body carrying an unchanged key", `{` + L + `"options":{"a":2,"c":3},"size":20}`, CodeCompareWrongSemantics},
		{"merge body with an unobserved extra key", `{` + L + `"options":{"a":2,"zz":3},"size":20}`, CodeCompareExtraKey},
		{"merge body with a reserved key", `{` + L + `"options":{"a":2,"locked":"L"},"size":20}`, CodeCompareReservedPath},
		{"merge body missing the changed key", `{` + L + `"options":{},"size":20}`, CodeCompareMissingKey},
		{"merge body with the old value", `{` + L + `"options":{"a":1},"size":20}`, CodeCompareValueDiffers},
		{"scalar with the wrong value", `{` + L + `"options":{"a":2},"size":21}`, CodeCompareValueDiffers},
		{"scalar missing", `{` + L + `"options":{"a":2}}`, CodeCompareMissingKey},
		{"scalar as an object", `{` + L + `"options":{"a":2},"size":{"v":20}}`, CodeCompareWrongSemantics},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Compare(a, e, []byte(c.body))
			if c.code == "" {
				ok(t, err)
				return
			}
			expect(t, err, c.code)
		})
	}
	// a reserved scalar member in a candidate
	d := baseDoc()
	mem(d, "size")["mutable"] = []any{}
	mem(d, "size")["reserved"] = []any{"size"}
	ra := admit(t, d)
	re := &ExpectedRequest{Value: map[string]any{}, meta: map[string]*derivedMember{}}
	re.CanonicalBytes, _ = canonicalBytes(re.Value)
	re.CanonicalPRRDigest = canonicalPRRDigest(re.CanonicalBytes)
	_, err := Compare(ra, re, []byte(`{"size":5}`))
	expect(t, err, CodeCompareReservedPath)
}

// ---- serializer and the two digests ----

func TestSerializerAndDigests(t *testing.T) {
	a := admit(t, baseDoc())
	e := derive(t, a, baseObserved(), scsEnv())
	d, sent, err := ComputeDigests(a, e.Value)
	ok(t, err)
	if string(sent) != string(e.CanonicalBytes) {
		t.Fatal("the canonical serializer's bytes are the canonical bytes")
	}
	if d.CanonicalPRR == d.RequestBodySHA256 {
		t.Fatal("the two digests are one value: the canonical one lost its domain")
	}
	if d.CanonicalPRR != e.CanonicalPRRDigest || d.SerializerID != SerializerCanonicalV1 || d.RequestBodySHA256 != sha(sent) {
		t.Fatalf("%+v", d)
	}
	ok(t, VerifySent(a, e.CanonicalPRRDigest, sent, d))

	t.Run("M63: bytes that are not the serialization of the canonical value", func(t *testing.T) {
		spaced := []byte(strings.Replace(string(sent), ",", ", ", -1))
		rec := d
		rec.RequestBodySHA256 = sha(spaced)
		expect(t, VerifySent(a, e.CanonicalPRRDigest, spaced, rec), CodeSentNotSerialization)
		reordered := []byte(`{"labels":{"team":"net","stamp":"t1","extra":"x","env":"prod"}}`)
		rec.RequestBodySHA256 = sha(reordered)
		expect(t, VerifySent(a, e.CanonicalPRRDigest, reordered, rec), CodeSentNotSerialization)
	})
	t.Run("M64: the recorded serializer is not the pinned one", func(t *testing.T) {
		rec := d
		rec.SerializerID = "cic-canonical-json-v2"
		expect(t, VerifySent(a, e.CanonicalPRRDigest, sent, rec), CodeSerializerMismatch)
		rec.SerializerID = ""
		expect(t, VerifySent(a, e.CanonicalPRRDigest, sent, rec), CodeSerializerMismatch)
		b := *a
		b.c.SerializerID = "cic-canonical-json-v2" // an Admitted cannot be built like this outside the package; this is the host-side guard
		_, err := Serialize(&b, e.Value)
		expect(t, err, CodeSerializerMismatch)
	})
	t.Run("sent bytes are another body than the derived one", func(t *testing.T) {
		other := []byte(`{"labels":{"env":"prod2","extra":"x","stamp":"t1","team":"net"}}`)
		rec := d
		rec.RequestBodySHA256 = sha(other)
		expect(t, VerifySent(a, e.CanonicalPRRDigest, other, rec), CodeCompareDigestMismatch)
	})
	t.Run("a recorded digest is wrong", func(t *testing.T) {
		rec := d
		rec.RequestBodySHA256 = sha([]byte("x"))
		expect(t, VerifySent(a, e.CanonicalPRRDigest, sent, rec), CodeRecordMismatch)
		rec = d
		rec.CanonicalPRR = sha([]byte("x"))
		expect(t, VerifySent(a, e.CanonicalPRRDigest, sent, rec), CodeRecordMismatch)
	})
	t.Run("sent bytes that do not parse", func(t *testing.T) {
		expect(t, VerifySent(a, e.CanonicalPRRDigest, []byte(`{"a":1,"a":2}`), d), CodeCompareMalformed)
	})
	t.Run("Go's escaping is part of the serializer id", func(t *testing.T) {
		b, err := Serialize(a, map[string]any{"k": "<&>\u2028é\t\x01"})
		ok(t, err)
		if string(b) != "{\"k\":\"\\u003c\\u0026\\u003e\\u2028é\\t\\u0001\"}" {
			t.Fatalf("%q", b)
		}
	})
}

// ---- post-state (A6) ----

func TestPostState(t *testing.T) {
	a := admit(t, baseDoc())
	s := scsEnv()
	obs1 := baseObserved()
	obs2 := func(edit func(o map[string]any)) map[string]any {
		o := baseObserved()
		o["tags.env"] = "prod"
		edit(o)
		return o
	}
	ok(t, PostStateMatches(a, obs1, obs2(func(o map[string]any) {}), s))
	t.Run("volatile and uncovered paths may change", func(t *testing.T) {
		ok(t, PostStateMatches(a, obs1, obs2(func(o map[string]any) { o["tags.stamp"] = "t2"; o["other.unrelated"] = "z" }), s))
	})
	for _, c := range []struct {
		name string
		edit func(o map[string]any)
	}{
		{"the change was not applied", func(o map[string]any) { o["tags.env"] = "drift" }},
		{"a different value was applied", func(o map[string]any) { o["tags.env"] = "other" }},
		{"a carried key changed", func(o map[string]any) { o["tags.team"] = "ops" }},
		{"a carried key vanished", func(o map[string]any) { delete(o, "tags.extra") }},
		{"a key appeared", func(o map[string]any) { o["tags.new"] = "n" }},
		{"another member's mutable value changed", func(o map[string]any) { o["capacity"] = 11 }},
		{"another member's key appeared", func(o map[string]any) { o["opts.zz"] = 1 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			expect(t, PostStateMatches(a, obs1, obs2(c.edit), s), CodePostStateMismatch)
		})
	}
	t.Run("a reserved path is only checked when it is preserved", func(t *testing.T) {
		o1 := baseObserved()
		o1["tags.managed"] = "sys"
		o2 := obs2(func(o map[string]any) { o["tags.managed"] = "changed" })
		ok(t, PostStateMatches(a, o1, o2, s)) // not in the projection: an honest limit
		sp := scsEnv()
		sp.Preserve["tags.managed"] = "sys"
		expect(t, PostStateMatches(a, o1, o2, sp), CodePostStateMismatch)
		o3 := obs2(func(o map[string]any) { o["tags.managed"] = "sys" })
		ok(t, PostStateMatches(a, o1, o3, sp))
	})
	t.Run("a removal is applied", func(t *testing.T) {
		sr := &SCS{Changes: map[string]Change{"tags.env": {From: "drift", HasFrom: true}}}
		o2 := baseObserved()
		delete(o2, "tags.env")
		ok(t, PostStateMatches(a, obs1, o2, sr))
		expect(t, PostStateMatches(a, obs1, baseObserved(), sr), CodePostStateMismatch)
	})
	t.Run("observe#1 must agree with the SCS, exactly as for the derivation", func(t *testing.T) {
		bad := scsEnv()
		bad.Changes["tags.env"] = Change{From: "stale", HasFrom: true, To: "prod", HasTo: true}
		expect(t, PostStateMatches(a, obs1, obs2(func(o map[string]any) {}), bad), CodeDeriveStale)
	})
}

func TestClosedCodeSet(t *testing.T) {
	seen := map[Code]bool{}
	for _, c := range AllCodes {
		if seen[c] || c == "" {
			t.Fatalf("code %q repeated or empty", c)
		}
		seen[c] = true
	}
	if CodeOf(nil) != "" || CodeOf(fmt.Errorf("x")) != "" {
		t.Fatal("CodeOf of a foreign error")
	}
}

func TestPathMatchingIsOneSegmentDeep(t *testing.T) {
	for _, c := range []struct {
		pat, path string
		want      bool
	}{
		{"tags.*", "tags.a", true}, {"tags.*", "tags.a.b", false}, {"tags.*", "tags", false}, {"tags.*", "xtags.a", false},
		{"tags.a", "tags.a", true}, {"tags.a", "tags.b", false}, {"a.b.*", "a.b.c", true}, {"a.b.*", "a.c", false},
	} {
		if got := matches(c.pat, c.path); got != c.want {
			t.Errorf("matches(%q,%q)=%v", c.pat, c.path, got)
		}
	}
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"tags.*", "tags.a", true}, {"tags.*", "tags.*", true}, {"tags.*", "tags.a.*", false}, {"tags.a", "tags.b", false},
		{"tags.a", "tags.a", true}, {"tags.*", "tags.a.b", false},
	} {
		if overlap(c.a, c.b) != c.want || overlap(c.b, c.a) != c.want {
			t.Errorf("overlap(%q,%q) != %v", c.a, c.b, c.want)
		}
	}
	a := admit(t, baseDoc())
	obs := baseObserved()
	obs["tags.team.deep"] = "d" // two segments below the cover: not the member's key
	e := derive(t, a, obs, scsEnv())
	if strings.Contains(bodyString(e), "deep") {
		t.Fatalf("a path two segments deep entered the body: %s", bodyString(e))
	}
	s := scsEnv()
	s.Changes["tags.team.deep"] = Change{From: "d", HasFrom: true, To: "e", HasTo: true}
	_, err := Derive(a, obs, s)
	expect(t, err, CodeDerivePathUncovered)
	// disjoint covers (a wildcard and the wildcard one level below an exact name) are admitted
	d := baseDoc()
	mem(d, "options")["covers"] = []any{"tags.team.*"}
	admit(t, d)
}
