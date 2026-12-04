package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/bindmodule"
	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/evalhost"
	"centralrelay/pkg/evidencestore"
)

func storeOf(t *testing.T, run *e2eRun) *evidencestore.Store {
	t.Helper()
	s, err := evidencestore.Open(filepath.Join(run.dir, evidenceObjectsDir))
	require.NoError(t, err)
	return s
}

// Every digest the chain and the evaluation record of a step reference resolves in the store, to those bytes.
func requireResolvable(t *testing.T, run *e2eRun) {
	t.Helper()
	in := run.load(t)
	rec := onlyEvaluation(t, in, run)
	step := run.art.Steps[0]
	store := storeOf(t, run)
	refs := []string{step.References.ExecutionContext.Digest, step.References.AuthorizationDecision.Digest}
	for _, d := range []*string{rec.BindingDigest, rec.RequestSHA256, rec.ResponseSHA256, rec.VerdictDigest, rec.EvaluatorPolicyDigest} {
		if d != nil {
			refs = append(refs, *d)
		}
	}
	for _, d := range refs {
		_, err := store.Get(d)
		assert.NoError(t, err, d)
	}
}

func TestWP4Store_AnEvaluatedStepLeavesEveryReferencedObject(t *testing.T) {
	run, err := runEvalE2E(t, &scriptedRunner{}, true)
	require.NoError(t, err)
	requireResolvable(t, run)
	_, err = storeOf(t, run).Get(*run.art.Steps[0].OutputDigest)
	assert.NoError(t, err, "the output")
}

// A failed evaluation's evidence is kept the same way (WP4-FAIL-1).
func TestWP4Store_AFailedEvaluationKeepsItsEvidence(t *testing.T) {
	run, err := runEvalE2E(t, &scriptedRunner{err: errors.New("boom")}, true)
	require.Error(t, err)
	requireResolvable(t, run)
	assert.True(t, run.load(t).persistence.Persisted)
}

// A store that can not be written means no claim of persistence; where evidence is mandatory the call says that the run
// happened and its evidence is not there.
func TestWP4Store_WithoutTheStoreNothingIsClaimed(t *testing.T) {
	for _, required := range []bool{false, true} {
		run, err := runEvalStored(t, required, func(dir string) {
			require.NoError(t, os.WriteFile(filepath.Join(dir, evidenceObjectsDir), []byte("in the way"), 0o600))
		})
		if required {
			require.ErrorIs(t, err, cabinet.ErrEvidenceRequired)
			assert.Contains(t, err.Error(), cabinet.ProofErrEvidenceNotStored)
		} else {
			require.NoError(t, err)
		}
		name := strings.TrimPrefix(run.chain, "sha256:")
		var p map[string]any
		raw, rerr := os.ReadFile(filepath.Join(run.dir, name+".persistence.json"))
		require.NoError(t, rerr)
		require.NoError(t, json.Unmarshal(raw, &p))
		assert.Equal(t, false, p["persisted"])
		assert.NoFileExists(t, filepath.Join(run.dir, name+".attestation.json"))
	}
}

// requireBoundOutput refuses a bound output whose record or any link is not in the store.
func TestWP4Store_ABoundOutputNeedsItsRecordAndEveryLink(t *testing.T) {
	store, err := evidencestore.Open(t.TempDir())
	require.NoError(t, err)
	put := func(b []byte) string {
		d, err := store.Put(b)
		require.NoError(t, err)
		return d
	}
	var rec boundrecord.Record
	in := &rec.Input
	locators := []*string{&in.Schema.Locator, &in.Object.Locator, &in.Receipt.Locator, &in.Evidence.Locator, &in.Map.Locator,
		&in.Observation.Locator, &in.Request.Locator, &rec.Result.VerdictLocator}
	for i, l := range locators {
		*l = casPrefix + put([]byte{byte(i)})
	}
	output := func(record []byte) *string {
		b, err := json.Marshal(bindmodule.Output{Kind: bindmodule.OutputKind, Version: bindmodule.OutputVersion, RecordDigest: boundrecord.Digest(record)})
		require.NoError(t, err)
		d := put(b)
		return &d
	}
	rules := []byte("rules")
	in.Observation.RulesDigest = boundrecord.Digest(rules)
	assert.ErrorContains(t, requireBoundOutput(store, output(stored(put, rec.Bytes()))), evidencestore.CodeMissing, "the rules are evidence")
	put(rules)
	good := rec.Bytes()
	put(good)
	require.NoError(t, requireBoundOutput(store, output(good)))
	assert.Error(t, requireBoundOutput(store, nil))
	missing := "sha256:" + strings.Repeat("0", 64)
	assert.Error(t, requireBoundOutput(store, &missing))
	assert.Error(t, requireBoundOutput(store, output([]byte("never stored"))))
	spaced := append(rec.Bytes(), ' ')
	put(spaced)
	assert.ErrorContains(t, requireBoundOutput(store, output(spaced)), "canonical")
	other := put([]byte(`{"status":"ok"}`))
	assert.NoError(t, requireBoundOutput(store, &other), "another output names nothing further")

	for i, l := range locators {
		saved := *l
		for _, bad := range []string{"store://x", casPrefix + missing} {
			*l = bad
			broken := rec.Bytes()
			put(broken)
			assert.Error(t, requireBoundOutput(store, output(broken)), "link %d %s", i, bad)
		}
		*l = saved
	}
}

// The keep call is refused outside a granted recorded step: a module without the grant never reaches it, and during the
// initialization it fails the module (covered with the whole host surface).
func TestWP4Store_KeepIsForGrantedStepsOnly(t *testing.T) {
	for name, c := range map[string]struct {
		granted bool
		length  int
		fails   string
	}{
		"granted":                {true, 3, evalhost.CodeMissing},
		"granted, beyond memory": {true, 1 << 30, evalhost.CodeNotKept},
		"not granted":            {false, 3, evalhost.CodeUnauthorized},
	} {
		run, err := runEvalGuest(t, &scriptedRunner{}, c.granted, keepingGuestWasm(c.length), nil)
		require.ErrorContains(t, err, c.fails, name)
		assert.Empty(t, run.load(t).verify().Problems, name)
	}
}

// keepingGuestWasm is a guest whose Call hands the host length bytes of its memory to keep and reports success.
func keepingGuestWasm(length int) []byte {
	const response = `{"data":{"status":"ok"},"error":null}`
	code := func(body ...byte) []byte { return append(uleb(len(body)), body...) }
	callBody := []byte{0x00}
	for _, v := range []int{0, length, 8192, 4096} {
		callBody = append(callBody, 0x41)
		callBody = append(callBody, sleb(v)...)
	}
	callBody = append(callBody, 0x10, 0x00, 0x1a, 0x42)
	callBody = append(callBody, sleb(len(response)<<32|4096)...)
	callBody = append(callBody, 0x0b)
	imp := append(append(name("cic-eval"), name("keep")...), 0x00, 3)
	m := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	m = append(m, section(1, vec([]byte{0x60, 1, 0x7e, 1, 0x7e}, []byte{0x60, 2, 0x7e, 0x7e, 0},
		[]byte{0x60, 6, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 1, 0x7e}, []byte{0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f}))...)
	m = append(m, section(2, vec(imp))...)
	m = append(m, section(3, []byte{3, 0, 1, 2})...)
	m = append(m, section(5, []byte{1, 0x00, 0x01})...)
	m = append(m, section(7, vec(append(name("memory"), 0x02, 0), append(name("allocate"), 0x00, 1), append(name("deallocate"), 0x00, 2), append(name("Call"), 0x00, 3)))...)
	m = append(m, section(10, vec(code(append(append([]byte{0x00, 0x42}, sleb(16384)...), 0x0b)...), code(0x00, 0x0b), code(callBody...)))...)
	seg := func(off int, data string) []byte {
		return append(append(append([]byte{0x00, 0x41}, sleb(off)...), 0x0b), append(uleb(len(data)), data...)...)
	}
	return append(m, section(11, vec(seg(0, "abc"), seg(4096, response)))...)
}

// stored puts b and returns it.
func stored(put func([]byte) string, b []byte) []byte {
	put(b)
	return b
}
