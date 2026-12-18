package realizationrel

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// ---- WP3b: carried is a subset of preserve, the contract's unchanged mode, the numeric profile ----

// matrixDoc is a contract whose members differ in semantics and in what they carry; pivot is the member that always changes,
// so that every other member is "unchanged".
func matrixDoc(labelsU, optionsU, sizeU, zoneU string) map[string]any {
	return map[string]any{
		"kind": KindContract, "contract_id": "synthetic-matrix", "version": "1.0.0", "serializer_id": SerializerCanonicalV1,
		"measured": MeasuredSynthetic,
		"members": []any{
			map[string]any{"body_member": "labels", "covers": []any{"tags.*"}, "semantics": SemReplaceWholeMap, "unchanged": labelsU,
				"mutable": []any{"labels.env"}, "carried": []any{"labels.team"}, "reserved": []any{"labels.managed"}, "volatile": []any{}},
			map[string]any{"body_member": "options", "covers": []any{"opts.*"}, "semantics": SemMergeKeys, "unchanged": optionsU,
				"mutable": []any{"options.m"}, "carried": []any{"options.keep"}, "reserved": []any{}, "volatile": []any{}},
			map[string]any{"body_member": "size", "covers": []any{"capacity"}, "semantics": SemReplaceScalar, "unchanged": sizeU,
				"mutable": []any{}, "carried": []any{"size"}, "reserved": []any{}, "volatile": []any{}},
			map[string]any{"body_member": "zone", "covers": []any{"area"}, "semantics": SemReplaceScalar, "unchanged": zoneU,
				"mutable": []any{"zone"}, "carried": []any{}, "reserved": []any{}, "volatile": []any{}},
			map[string]any{"body_member": "pivot", "covers": []any{"pv"}, "semantics": SemReplaceScalar, "unchanged": UnchangedOmit,
				"mutable": []any{"pivot"}, "carried": []any{}, "reserved": []any{}, "volatile": []any{}},
		},
	}
}

func matrixObserved() map[string]any {
	return map[string]any{"tags.env": "drift", "tags.team": "net", "opts.keep": "k", "opts.m": 1, "capacity": 10, "area": "z", "pv": 0}
}

func matrixSCS() *SCS {
	return &SCS{
		Changes:  map[string]Change{"pv": {From: 0, HasFrom: true, To: 1, HasTo: true}},
		Preserve: map[string]any{"tags.team": "net", "opts.keep": "k", "capacity": 10},
	}
}

func TestUnchangedModeMatrix(t *testing.T) {
	C, O := UnchangedCarry, UnchangedOmit
	for _, c := range []struct {
		name                        string
		labels, options, size, zone string
		want                        string
	}{
		{"all carry: whole-map keeps every key (no data loss), merge and scalar their carried values, a mutable scalar nothing", C, C, C, C,
			`{"labels":{"env":"drift","team":"net"},"options":{"keep":"k"},"pivot":1,"size":10}`},
		{"merge omit and scalar omit: left out", C, O, O, O, `{"labels":{"env":"drift","team":"net"},"pivot":1}`},
		{"merge carry only", C, C, O, O, `{"labels":{"env":"drift","team":"net"},"options":{"keep":"k"},"pivot":1}`},
		{"scalar carry only", C, O, C, O, `{"labels":{"env":"drift","team":"net"},"pivot":1,"size":10}`},
		{"a carried mutable scalar adds nothing", C, O, O, C, `{"labels":{"env":"drift","team":"net"},"pivot":1}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, err := Derive(admit(t, matrixDoc(c.labels, c.options, c.size, c.zone)), matrixObserved(), matrixSCS())
			ok(t, err)
			if bodyString(e) != c.want {
				t.Fatalf("got %s want %s", bodyString(e), c.want)
			}
		})
	}
	t.Run("unchanged mode does not touch a changed member", func(t *testing.T) {
		// the mode of pivot (omit) and of labels (carry) is irrelevant once they have a change
		s := matrixSCS()
		s.Changes["tags.env"] = Change{From: "drift", HasFrom: true, To: "prod", HasTo: true}
		e, err := Derive(admit(t, matrixDoc(C, O, O, O)), matrixObserved(), s)
		ok(t, err)
		if got, want := bodyString(e), `{"labels":{"env":"prod","team":"net"},"pivot":1}`; got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	})
	t.Run("whole-map carry repeats an unchanged mutable key: the map is never silently shrunk", func(t *testing.T) {
		e, err := Derive(admit(t, matrixDoc(C, O, O, O)), matrixObserved(), matrixSCS())
		ok(t, err)
		if !strings.Contains(bodyString(e), `"env":"drift"`) {
			t.Fatalf("unchanged key lost: %s", bodyString(e))
		}
	})
	t.Run("an unchanged whole-map member with a reserved key is refused, as for a changed one", func(t *testing.T) {
		o := matrixObserved()
		o["tags.managed"] = "sys"
		_, err := Derive(admit(t, matrixDoc(C, O, O, O)), o, matrixSCS())
		expect(t, err, CodeDeriveReservedInBody)
	})
	t.Run("an unchanged whole-map member with an unclassified key is refused", func(t *testing.T) {
		o := matrixObserved()
		o["tags.other"] = "x"
		_, err := Derive(admit(t, matrixDoc(C, O, O, O)), o, matrixSCS())
		expect(t, err, CodeDeriveUnclassified)
	})
	t.Run("a carry whole-map member with nothing observed under it is an empty map", func(t *testing.T) {
		o := map[string]any{"pv": 0}
		s := matrixSCS()
		s.Preserve = map[string]any{}
		e, err := Derive(admit(t, matrixDoc(C, O, O, O)), o, s)
		ok(t, err)
		if got, want := bodyString(e), `{"labels":{},"pivot":1}`; got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	})
}

func TestUnchangedModeInCompare(t *testing.T) {
	a := admit(t, matrixDoc(UnchangedCarry, UnchangedOmit, UnchangedOmit, UnchangedOmit))
	e, err := Derive(a, matrixObserved(), matrixSCS())
	ok(t, err)
	for _, c := range []struct {
		name, body string
		code       Code
	}{
		{"exact", `{"labels":{"env":"drift","team":"net"},"pivot":1}`, ""},
		{"a carry member left out", `{"pivot":1}`, CodeCompareMissingKey},
		{"an omit member sent anyway", `{"labels":{"env":"drift","team":"net"},"options":{"keep":"k"},"pivot":1}`, CodeCompareExtraKey},
		{"a whole-map carry member shrunk to nothing", `{"labels":{},"pivot":1}`, CodeCompareMissingKey},
		{"a whole-map carry member shrunk to its carried key", `{"labels":{"team":"net"},"pivot":1}`, CodeCompareMissingKey},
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
}

func TestCarriedIsSubsetOfPreserve(t *testing.T) {
	C, O := UnchangedCarry, UnchangedOmit
	type tc struct {
		name   string
		doc    map[string]any
		strip  string // preserve path removed from the SCS
		refuse bool
	}
	for _, c := range []tc{
		{"whole-map carried key not preserved", matrixDoc(C, O, O, O), "tags.team", true},
		{"merge-keys unchanged carried key not preserved", matrixDoc(C, C, O, O), "opts.keep", true},
		{"scalar unchanged carried value not preserved", matrixDoc(C, O, C, O), "capacity", true},
		// controls: the same removal is harmless when the member is not emitted with that value
		{"merge-keys carried key, member omitted: preserve not needed", matrixDoc(C, O, O, O), "opts.keep", false},
		{"scalar carried value, member omitted: preserve not needed", matrixDoc(C, O, O, O), "capacity", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := admit(t, c.doc)
			_, err := Derive(a, matrixObserved(), matrixSCS()) // the control: complete preserve derives
			ok(t, err)
			s := matrixSCS()
			delete(s.Preserve, c.strip)
			_, err = Derive(a, matrixObserved(), s)
			if c.refuse {
				expect(t, err, CodeDeriveCarriedNotPres)
			} else {
				ok(t, err)
			}
		})
	}
	t.Run("whole-map member with a change still carries the other carried keys", func(t *testing.T) {
		a := admit(t, matrixDoc(C, O, O, O))
		s := matrixSCS()
		s.Changes["tags.env"] = Change{From: "drift", HasFrom: true, To: "prod", HasTo: true}
		_, err := Derive(a, matrixObserved(), s)
		ok(t, err)
		delete(s.Preserve, "tags.team")
		_, err = Derive(a, matrixObserved(), s)
		expect(t, err, CodeDeriveCarriedNotPres)
	})
	t.Run("a mutable unchanged key needs no preserve (only carried values do)", func(t *testing.T) {
		a := admit(t, matrixDoc(C, O, O, O))
		_, err := Derive(a, matrixObserved(), matrixSCS()) // tags.env is carried into the body but is mutable, not in preserve
		ok(t, err)
	})
	t.Run("the converse is not required: preserve need not be forwarded", func(t *testing.T) {
		a := admit(t, matrixDoc(C, O, O, O))
		s := matrixSCS()
		s.Preserve["opts.m"] = 1 // preserved, but the options member is omitted
		e, err := Derive(a, matrixObserved(), s)
		ok(t, err)
		if strings.Contains(bodyString(e), "options") {
			t.Fatal("preserved value forwarded")
		}
	})
	t.Run("a preserve entry that differs from the observation keeps its own refusal", func(t *testing.T) {
		a := admit(t, matrixDoc(C, O, O, O))
		s := matrixSCS()
		s.Preserve["tags.team"] = "other"
		_, err := Derive(a, matrixObserved(), s)
		expect(t, err, CodeDerivePreserveMismatch)
	})
	t.Run("the check is on the derivation inputs: the module's body is not consulted", func(t *testing.T) {
		a := admit(t, matrixDoc(C, O, O, O))
		s := matrixSCS()
		delete(s.Preserve, "tags.team")
		e, err := Derive(a, matrixObserved(), s)
		if e != nil || CodeOf(err) != CodeDeriveCarriedNotPres {
			t.Fatalf("no ExpectedRequest may exist for an unpreserved carry: %v", err)
		}
	})
}

// ---- numeric profile: the original token text is inspected, before any canonicalisation ----

func TestNumericProfileRawTokens(t *testing.T) {
	bad := []string{"1.0", "0.0", "1e3", "1E3", "1e+3", "1e-3", "-0", "-0.0", "9007199254740992", "-9007199254740992",
		"123456789012345678901234567890", "01", "-01", "00", "1.", "-Infinity", "1.5", "-1.5"}
	good := []string{"0", "1", "-1", "9007199254740991", "-9007199254740991", "10"}
	wrap := map[string]func(num string) (error, bool){
		"observed value": func(num string) (error, bool) {
			_, err := ParseObserved([]byte(`{"a":` + num + `}`))
			return err, false
		},
		"observed value in a list": func(num string) (error, bool) {
			_, err := ParseObserved([]byte(`{"a":[ ` + num + ` , 2]}`))
			return err, false
		},
		"SCS preserve": func(num string) (error, bool) {
			_, err := ParseSCS([]byte(`{"kind":"CICSCSV1","changes":{},"preserve":{"a":` + num + `}}`))
			return err, false
		},
		"SCS change from": func(num string) (error, bool) {
			_, err := ParseSCS([]byte(`{"kind":"CICSCSV1","changes":{"a":{"from":` + num + `,"to":1}},"preserve":{}}`))
			return err, false
		},
		"SCS change to": func(num string) (error, bool) {
			_, err := ParseSCS([]byte(`{"kind":"CICSCSV1","changes":{"a":{"to":{"n":` + num + `}}},"preserve":{}}`))
			return err, false
		},
		"module body": func(num string) (error, bool) {
			a := admit(t, baseDoc())
			e := derive(t, a, baseObserved(), scsEnv())
			_, err := Compare(a, e, []byte(`{"labels":{"env":"prod","extra":`+num+`,"stamp":"t1","team":"net"}}`))
			return err, true
		},
		"sent bytes": func(num string) (error, bool) {
			a := admit(t, baseDoc())
			e := derive(t, a, baseObserved(), scsEnv())
			d, _, _ := ComputeDigests(a, e.Value)
			return VerifySent(a, e.CanonicalPRRDigest, []byte(`{"labels":{"extra":`+num+`}}`), d), true
		},
	}
	for name, f := range wrap {
		for _, n := range bad {
			t.Run(name+"/"+n, func(t *testing.T) {
				err, _ := f(n)
				expect(t, err, CodeNumberProfile)
			})
		}
		for _, n := range good {
			t.Run(name+"/control "+n, func(t *testing.T) {
				err, isBody := f(n)
				if CodeOf(err) == CodeNumberProfile {
					t.Fatalf("a plain integer was refused by the numeric profile: %v", err)
				}
				if !isBody && err != nil {
					t.Fatalf("control refused: %v", err)
				}
			})
		}
	}
	t.Run("digits inside strings are not numbers", func(t *testing.T) {
		_, err := ParseObserved([]byte(`{"a":"1.5e3","b":"x\"1.5 \\","c":["-0","01"]}`))
		ok(t, err)
	})
	t.Run("a number-like word that is not JSON is refused as malformed, not accepted", func(t *testing.T) {
		for _, raw := range []string{`{"a":NaN}`, `{"a":+1}`, `{"a":.5}`, `{"a":0x10}`} {
			if _, err := ParseObserved([]byte(raw)); CodeOf(err) != CodeObservedMalformed && CodeOf(err) != CodeNumberProfile {
				t.Fatalf("%s: %v", raw, err)
			}
		}
		_, err := ParseObserved([]byte(`{"a":NaN}`))
		expect(t, err, CodeObservedMalformed)
	})
}

func TestNumericProfileProgrammaticValues(t *testing.T) {
	a := admit(t, baseDoc())
	for name, v := range map[string]any{
		"float64 1.5": 1.5, "float64 integral 1.0": float64(1), "float32": float32(2), "NaN": math.NaN(), "+Inf": math.Inf(1), "-Inf": math.Inf(-1),
		"int64 2^53": int64(1) << 53, "int64 -2^53": -(int64(1) << 53), "int 2^53": 1 << 53,
		"json.Number 1.0": json.Number("1.0"), "json.Number 1e3": json.Number("1e3"), "json.Number -0": json.Number("-0"),
		"json.Number 01": json.Number("01"), "json.Number NaN": json.Number("NaN"), "json.Number empty": json.Number(""),
		"json.Number beyond int64": json.Number("99999999999999999999"),
		"nested in a list":         []any{1, []any{1.5}}, "nested in a map": map[string]any{"k": map[string]any{"j": math.NaN()}},
	} {
		t.Run("observed "+name, func(t *testing.T) {
			o := baseObserved()
			o["tags.team"] = v
			_, err := Derive(a, o, scsEnv())
			expect(t, err, CodeNumberProfile)
		})
		t.Run("SCS change "+name, func(t *testing.T) {
			s := scsEnv()
			s.Changes["tags.env"] = Change{From: "drift", HasFrom: true, To: v, HasTo: true}
			_, err := Derive(a, baseObserved(), s)
			expect(t, err, CodeNumberProfile)
		})
		t.Run("Serialize "+name, func(t *testing.T) {
			_, err := Serialize(a, map[string]any{"k": v})
			expect(t, err, CodeNumberProfile)
		})
	}
	for name, v := range map[string]any{
		"int 0": 0, "int64 max safe": int64(1)<<53 - 1, "int64 min safe": -(int64(1)<<53 - 1),
		"json.Number 5": json.Number("5"), "json.Number -7": json.Number("-7"),
	} {
		t.Run("control "+name, func(t *testing.T) {
			o := baseObserved()
			o["tags.team"] = v
			s := scsEnv()
			s.Preserve["tags.team"] = v
			_, err := Derive(a, o, s)
			ok(t, err)
		})
	}
}

func TestUnchangedModeIsPinned(t *testing.T) {
	raw := marshal(t, matrixDoc(UnchangedCarry, UnchangedOmit, UnchangedOmit, UnchangedOmit))
	pins := pinOf(t, raw)
	_, err := Admit(raw, pins)
	ok(t, err)
	// flipping one member's unchanged mode changes the digest, so the original pin does not admit it
	flipped := marshal(t, matrixDoc(UnchangedCarry, UnchangedCarry, UnchangedOmit, UnchangedOmit))
	_, err = Admit(flipped, pins)
	expect(t, err, CodeContractNotPinned)
	// and a V1 contract (no unchanged) is refused whatever is pinned
	d := matrixDoc(UnchangedCarry, UnchangedOmit, UnchangedOmit, UnchangedOmit)
	d["kind"] = KindContractV1
	v1 := marshal(t, d)
	_, err = Admit(v1, pins)
	expect(t, err, CodeContractSuperseded)
}

func TestUnchangedCarryWithNothingToCarryEmitsNothing(t *testing.T) {
	a := admit(t, matrixDoc(UnchangedCarry, UnchangedCarry, UnchangedCarry, UnchangedCarry))
	// nothing observed under options and size: a carry member has nothing to say, so it is not in the body
	o := map[string]any{"tags.env": "drift", "tags.team": "net", "opts.m": 1, "pv": 0}
	s := matrixSCS()
	delete(s.Preserve, "opts.keep")
	delete(s.Preserve, "capacity")
	e, err := Derive(a, o, s)
	ok(t, err)
	if got, want := bodyString(e), `{"labels":{"env":"drift","team":"net"},"pivot":1}`; got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}
