// Reachable behaviour that no other test pinned: found by killing mutants that survived the CIR-01 full rounds
// (docs/research/cir-01/p1a-evidence/objqueue/eqrev2).
package m5evidence

import (
	"io/fs"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/realizationrel"
)

// eqD_stepNames is the update check order, by name.
var eqD_stepNames = []string{"manifest", "retention", "secrets", "record", "approval-chain", "revocation-monotone", "digests",
	"integration-gates", "record-claims", "derivation", "execution", "ledger", "evidence-set", "post-state", "proof-chain"}

// eqD_refusedAt requires a refusal with code by the named check (the checks before it passed, it did not).
func eqD_refusedAt(t *testing.T, r Result, code, step string) {
	t.Helper()
	require.False(t, r.Accepted, "expected %s at %s, got ACCEPTED", code, step)
	require.Equal(t, code, r.Code, "detail: %s (after %v)", r.Detail, r.Checks)
	require.Less(t, len(r.Checks), len(eqD_stepNames))
	require.Equal(t, step, eqD_stepNames[len(r.Checks)], "refused by another check (after %v): %s", r.Checks, r.Detail)
}

// eqD_verify runs the verifier and turns a panic into a test failure.
func eqD_verify(t *testing.T, b *built) (res Result) {
	t.Helper()
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("the verifier panicked: %v", p)
		}
	}()
	return b.check()
}

// A malformed record is refused by the record check itself, before the policy pin is looked at.
func TestRecordRefusedBeforeThePolicyPin(t *testing.T) {
	noPin := func(p *Policy, a, w tkey) { p.PinnedCurrentBundleDigest = "" }
	for name, f := range map[string]func(s *spec){
		"unknown member":           func(s *spec) { s.recMut = func(r map[string]any) { r["result"] = "VERIFIED" } },
		"wrong kind":               func(s *spec) { s.recMut = func(r map[string]any) { r["kind"] = "CICM5RecordV1" } },
		"missing claim":            func(s *spec) { s.recMut = func(r map[string]any) { delete(r, "if_match") } },
		"no bundle_version":        func(s *spec) { s.recMut = func(r map[string]any) { delete(r, "bundle_version") } },
		"string bundle_version":    func(s *spec) { s.recMut = func(r map[string]any) { r["bundle_version"] = "2" } },
		"format 1, no interaction": func(s *spec) { s.manifest = map[string]any{"format": FormatIDv1} },
	} {
		t.Run(name, func(t *testing.T) {
			s := newSpec()
			f(s)
			s.polMut = noPin
			eqD_refusedAt(t, eqD_verify(t, build(t, s)), ReasonEvidenceMalformed, "record")
		})
	}
	s := newSpec()
	s.polMut = noPin
	eqD_refusedAt(t, build(t, s).check(), ReasonPolicyIncomplete, "approval-chain")
}

// A signed_at in the closed form that is no calendar time is not a signed_at.
func TestSignedAtMustBeACalendarTime(t *testing.T) {
	s := newSpec()
	s.recMut = func(r map[string]any) { r["signed_at"] = "2026-02-30T10:30:01Z" }
	eqD_refusedAt(t, build(t, s).check(), ReasonSignedAtMissing, "record-claims")
}

// Without the policy's requirement a record without signed_at verifies.
func TestSignedAtOnlyWhenThePolicyRequiresIt(t *testing.T) {
	s := newSpec()
	s.recMut = func(r map[string]any) { delete(r, "signed_at") }
	s.polMut = func(p *Policy, a, w tkey) { p.RecordSignedAt = false }
	accept(t, build(t, s).check())
}

// history.json: the numeric profile, the shape of an entry and the strict order.
func TestHistoryIsReadStrictly(t *testing.T) {
	for name, c := range map[string]struct {
		mut  func(m map[string]any)
		code string
	}{
		"a float": {func(m map[string]any) {
			m["admission_history"].([]any)[0].(map[string]any)["version"] = jsonFloat("1.5")
		}, ReasonNumberNotSupported},
		"a digest that is no string":   {func(m map[string]any) { m["admission_history"].([]any)[0].(map[string]any)["digest"] = jsonFloat("5") }, ReasonEvidenceMalformed},
		"an entry with a third member": {func(m map[string]any) { m["admission_history"].([]any)[0].(map[string]any)["claimed"] = true }, ReasonEvidenceMalformed},
		"a repeated version": {func(m map[string]any) {
			h := m["admission_history"].([]any)
			m["admission_history"] = []any{h[0], h[0], h[1]}
		}, ReasonEvidenceMalformed},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSpec()
			s.filesMut = func(f map[string][]byte) { modJSONRaw(t, f, "history.json", c.mut) }
			eqD_refusedAt(t, eqD_verify(t, build(t, s)), c.code, "approval-chain")
		})
	}
}

// jsonFloat is a raw number token placed in a document.
type jsonFloat string

// MarshalJSON writes the token as it is.
func (j jsonFloat) MarshalJSON() ([]byte, error) { return []byte(j), nil }

// modJSONRaw rewrites a retained JSON document through fn (the document is decoded without the numeric profile's refusals).
func modJSONRaw(t *testing.T, f map[string][]byte, name string, fn func(m map[string]any)) {
	t.Helper()
	m, err := decodeObject(f[name])
	require.NoError(t, err)
	fn(m)
	f[name] = jb(t, m)
}

// keys.json with a float is refused under the numeric profile.
func TestKeysWithAFloat(t *testing.T) {
	s := newSpec()
	s.filesMut = func(f map[string][]byte) { f["keys.json"] = []byte(`{"k":1.5}`) }
	eqD_refusedAt(t, build(t, s).check(), ReasonNumberNotSupported, "approval-chain")
}

// A retained bundle of a later history entry that does not match its digest is skipped by the monotonicity check.
func TestMonotoneSkipsAnUnmatchedLaterBundle(t *testing.T) {
	s := newSpec()
	s.filesMut = func(f map[string][]byte) {
		modJSONRaw(t, f, "history.json", func(m map[string]any) {
			m["admission_history"] = append(m["admission_history"].([]any), map[string]any{"version": 3, "digest": hx("9")})
		})
		f["bundles/3.json"] = []byte(`{"kind":"CICTrustBundle"}`)
	}
	accept(t, eqD_verify(t, build(t, s)))
}

// An SCS whose digest is bound but which is no CICSCSV1 is malformed.
func TestBoundSCSOfAnotherKind(t *testing.T) {
	s := newSpec()
	s.scs["kind"] = "CICSCSV9"
	eqD_refusedAt(t, eqD_verify(t, build(t, s)), ReasonEvidenceMalformed, "integration-gates")
}

// observe#2 with an empty etag is malformed.
func TestObserve2WithAnEmptyETag(t *testing.T) {
	s := newSpec()
	s.observe2["etag"] = ""
	r := eqD_verify(t, build(t, s))
	eqD_refusedAt(t, r, ReasonEvidenceMalformed, "post-state")
	require.Contains(t, r.Detail, "etag is missing")
}

// observe#1 with a float is refused under the numeric profile.
func TestObserve1WithAFloat(t *testing.T) {
	s := newSpec()
	s.observe1["observed"].(map[string]any)["tags.n"] = jsonFloat("1.5")
	eqD_refusedAt(t, build(t, s).check(), ReasonNumberNotSupported, "integration-gates")
}

// contract.json with a float is refused under the numeric profile.
func TestContractWithAFloat(t *testing.T) {
	s := newSpec()
	s.filesMut = func(f map[string][]byte) {
		f["contract.json"] = []byte(strings.Replace(string(f["contract.json"]), `"version":"1.0.0"`, `"version":1.5`, 1))
	}
	eqD_refusedAt(t, build(t, s).check(), ReasonNumberNotSupported, "integration-gates")
}

// A Decision naming another contract is refused by the gates even when the record agrees with the Decision.
func TestContractNotTheDecisionsEvenWithAnAgreeingRecord(t *testing.T) {
	s := newSpec()
	s.decMut = func(d map[string]any) { d["member_contract_digest"] = hx("9") }
	s.recMut = func(r map[string]any) { r["member_contract_digest"] = hx("9") }
	eqD_refusedAt(t, build(t, s).check(), ReasonContractDigestMismatch, "integration-gates")
}

// measured is a provider-measured baseline with its evidence retained.
func measured(t *testing.T, s *spec, doc func(map[string]any) any) {
	s.contract["measured"] = realizationrel.MeasuredProviderMeasured
	d := measurementDoc(s.contract)
	var v any = d
	if doc != nil {
		v = doc(d)
	}
	b := jb(t, v)
	dg, err := canonicalDigest(b)
	if err != nil {
		dg = hx("4")
	}
	s.contract["measurement_evidence_digest"] = dg
	s.filesMut = func(f map[string][]byte) { f["measurement.json"] = b }
}

// The measurement evidence must cover exactly the contract's members: one more is refused.
func TestMeasurementWithAnExtraMember(t *testing.T) {
	s := newSpec()
	measured(t, s, nil)
	accept(t, build(t, s).check())
	s = newSpec()
	measured(t, s, func(d map[string]any) any { d["members"].(map[string]any)["extra"] = "x"; return d })
	eqD_refusedAt(t, build(t, s).check(), approvalid.CodeMeasurementEvidenceInvalid, "integration-gates")
}

// The refusals of the measurement evidence say what was wrong with it.
func TestMeasurementRefusalsSayWhy(t *testing.T) {
	s := newSpec()
	s.contract["measured"] = realizationrel.MeasuredProviderMeasured
	s.contract["measurement_evidence_digest"] = hx("4")
	r := build(t, s).check()
	eqD_refusedAt(t, r, approvalid.CodeMeasurementEvidenceInvalid, "integration-gates")
	require.Contains(t, r.Detail, "no retained measurement evidence")

	s = newSpec()
	measured(t, s, func(d map[string]any) any { d["n"] = jsonFloat("1.5"); return d })
	r = build(t, s).check()
	eqD_refusedAt(t, r, approvalid.CodeMeasurementEvidenceInvalid, "integration-gates")
	require.Contains(t, r.Detail, "measurement.json: number")

	s = newSpec()
	measured(t, s, func(d map[string]any) any { return []any{d} })
	r = build(t, s).check()
	eqD_refusedAt(t, r, approvalid.CodeMeasurementEvidenceInvalid, "integration-gates")
	require.Contains(t, r.Detail, "not a JSON object")
}

// execute_result.json with a float is refused under the numeric profile.
func TestExecuteResultWithAFloat(t *testing.T) {
	s := newSpec()
	s.filesMut = func(f map[string][]byte) {
		f["execute_result.json"] = []byte(strings.Replace(string(f["execute_result.json"]), `"status":200`, `"status":200.5`, 1))
	}
	eqD_refusedAt(t, build(t, s).check(), ReasonNumberNotSupported, "execution")
}

// 299 is a success status.
func TestStatus299IsASuccess(t *testing.T) {
	s := newSpec()
	s.ledgerStatus = 299
	s.filesMut = func(f map[string][]byte) {
		f["execute_result.json"] = []byte(strings.Replace(string(f["execute_result.json"]), `"status":200`, `"status":299`, 1))
	}
	accept(t, build(t, s).check())
}

// proof.json with a float is refused under the numeric profile.
func TestProofWithAFloat(t *testing.T) {
	s := newSpec()
	s.filesMut = func(f map[string][]byte) {
		f["proof.json"] = []byte(`{"kind":"CICM5ProofV0","steps":[],"head":"x","n":1.5}`)
	}
	eqD_refusedAt(t, build(t, s).check(), ReasonNumberNotSupported, "proof-chain")
}

// onceFS serves each file once; a second read of the same name fails.
type onceFS struct {
	m    fstest.MapFS
	mu   sync.Mutex
	seen map[string]bool
}

// Open opens a file of the map, once per name.
func (o *onceFS) Open(name string) (fs.File, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.seen[name] {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	if _, ok := o.m[name]; ok {
		o.seen[name] = true
	}
	return o.m.Open(name)
}

// ReadDir lists a directory of the map (not counted).
func (o *onceFS) ReadDir(name string) ([]fs.DirEntry, error) { return o.m.ReadDir(name) }

// The verifier reads each retained file once and verifies what it read.
func TestEachFileIsReadOnce(t *testing.T) {
	b := build(t, newSpec())
	accept(t, Verify(&onceFS{m: b.fs, seen: map[string]bool{}}, b.pol))
}
