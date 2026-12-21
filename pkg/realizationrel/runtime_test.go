package realizationrel

import (
	"strings"
	"testing"
)

// TestObservedDigest: the digest is a function of the normalized projection only, and any change of a value, a path or the
// number profile is visible in it or refused.
func TestObservedDigest(t *testing.T) {
	a, err := ObservedDigest(baseObserved())
	ok(t, err)
	if !strings.HasPrefix(a, "sha256:") || len(a) != len("sha256:")+64 {
		t.Fatalf("digest form: %q", a)
	}
	again, err := ObservedDigest(baseObserved())
	ok(t, err)
	if a != again {
		t.Fatal("the digest of one projection must be stable")
	}
	changed := baseObserved()
	changed["tags.team"] = "other"
	if d, err := ObservedDigest(changed); err != nil || d == a {
		t.Fatalf("a changed value must change the digest (err=%v)", err)
	}
	dropped := baseObserved()
	delete(dropped, "tags.extra")
	if d, err := ObservedDigest(dropped); err != nil || d == a {
		t.Fatalf("a dropped path must change the digest (err=%v)", err)
	}
	if _, err := ObservedDigest(map[string]any{"bad path": 1}); CodeOf(err) != CodeObservedMalformed {
		t.Fatalf("an invalid path must be refused as OBSERVED_MALFORMED, got %v", err)
	}
	if _, err := ObservedDigest(map[string]any{"capacity": 1.5}); CodeOf(err) != CodeObservedMalformed && CodeOf(err) != CodeNumberProfile {
		t.Fatalf("a float must be refused, got %v", err)
	}
}

// TestCandidatePRRDigest: a candidate body spelled differently has the digest of the derived body; a different one does not.
func TestCandidatePRRDigest(t *testing.T) {
	a := admit(t, baseDoc())
	e := derive(t, a, baseObserved(), scsEnv())
	spelled := `{ "labels" : {"team":"net","stamp":"t1","extra":"x","env":"prod"} }`
	got, err := CandidatePRRDigest([]byte(spelled))
	ok(t, err)
	if got != e.CanonicalPRRDigest {
		t.Fatalf("respelled candidate: %s != derived %s", got, e.CanonicalPRRDigest)
	}
	other, err := CandidatePRRDigest([]byte(`{"labels":{"team":"net","stamp":"t1","extra":"x","env":"dev"}}`))
	ok(t, err)
	if other == e.CanonicalPRRDigest {
		t.Fatal("a body with another value must have another digest")
	}
	if _, err := CandidatePRRDigest([]byte(`{"labels":{"env":"a","env":"b"}}`)); CodeOf(err) != CodeCompareMalformed {
		t.Fatalf("a duplicate key must be refused, got %v", err)
	}
}

// TestMeasurementAccessors: the contract's measurement fields and its member semantics are readable after admission.
func TestMeasurementAccessors(t *testing.T) {
	a := admit(t, baseDoc())
	if a.MeasurementEvidenceDigest() != "" || a.Measured() != MeasuredSynthetic {
		t.Fatalf("synthetic contract: evidence %q measured %q", a.MeasurementEvidenceDigest(), a.Measured())
	}
	d := baseDoc()
	d["measured"] = MeasuredProviderMeasured
	d["measurement_evidence_digest"] = "sha256:" + strings.Repeat("c", 64)
	pm := admit(t, d)
	if pm.MeasurementEvidenceDigest() != "sha256:"+strings.Repeat("c", 64) || pm.Measured() != MeasuredProviderMeasured {
		t.Fatalf("provider-measured contract: evidence %q measured %q", pm.MeasurementEvidenceDigest(), pm.Measured())
	}
	sem := a.BodyMemberSemantics()
	if len(sem) != 3 || sem["labels"] != SemReplaceWholeMap || sem["options"] != SemMergeKeys || sem["size"] != SemReplaceScalar {
		t.Fatalf("member semantics: %v", sem)
	}
}

// TestCheckEmittedCarried: the carried-subset-of-preserve rule on the emitted bytes, with a positive control (the derived
// bytes pass) and one refusal per way the rule can break.
func TestCheckEmittedCarried(t *testing.T) {
	a := admit(t, baseDoc())
	e := derive(t, a, baseObserved(), scsEnv())
	good := e.CanonicalBytes
	ok(t, CheckEmittedCarried(a, good, scsEnv()))

	// carried key team is not in the preserve set
	noTeam := scsEnv()
	delete(noTeam.Preserve, "tags.team")
	expect(t, CheckEmittedCarried(a, good, noTeam), CodeDeriveCarriedNotPres)

	// the preserve value differs from the value the body carries
	diff := scsEnv()
	diff.Preserve["tags.team"] = "other"
	expect(t, CheckEmittedCarried(a, good, diff), CodeDeriveCarriedNotPres)

	// the body carries an extra carried key the SCS never preserved
	extra := `{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"net","zzz":"smuggled"}}`
	expect(t, CheckEmittedCarried(a, []byte(extra), scsEnv()), CodeDeriveCarriedNotPres)

	// the body carries a changed value for a carried key
	chg := `{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"evil"}}`
	expect(t, CheckEmittedCarried(a, []byte(chg), scsEnv()), CodeDeriveCarriedNotPres)

	// a member no contract member names
	expect(t, CheckEmittedCarried(a, []byte(`{"labels":{"env":"prod"},"displayName":"x"}`), scsEnv()), CodeCompareUnknownMember)
	// a map member that is not an object
	expect(t, CheckEmittedCarried(a, []byte(`{"labels":"prod"}`), scsEnv()), CodeCompareWrongSemantics)
	// not a JSON object at all
	expect(t, CheckEmittedCarried(a, []byte(`[1]`), scsEnv()), CodeCompareMalformed)
	// a scalar member that is not carried passes without a preserve entry
	ok(t, CheckEmittedCarried(a, []byte(`{"size":12}`), &SCS{Changes: map[string]Change{}, Preserve: map[string]any{}}))
}
