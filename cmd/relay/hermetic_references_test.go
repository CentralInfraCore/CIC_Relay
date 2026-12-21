package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/ledgerpos"
)

// The ledger the references are made from, tested over a ledger the relay's own routes wrote (a create, then the binding of its object), with no
// module behind the routes.

// boundLedger makes a create, binds its object from the host's read and returns the path of the ledger the relay kept.
func boundLedger(t *testing.T) (*engineFlow, string) {
	t.Helper()
	e := newHermeticDeleteFlow(t)
	ad := e.hermeticCreated(t)
	e.d.list = markedListing(vcnName, ad)
	b64, _ := e.observeForBinding(t, vcnName)
	code, out := e.post("/v1/controlled-write/bind-created", map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	require.Equal(t, http.StatusOK, code, "%v", out)
	p := heldLedger.Load()
	require.NotNil(t, p, "the controlled write is loaded: its ledger is held")
	return e, *p
}

// referencesConfig is a configuration that names the scope and the create operation of the VCN.
func referencesConfig() referenceResolutionConfig {
	return referenceResolutionConfig{ScopeID: vcnCompartment, ParentSchemas: map[string]string{"create_vcn": "cic:network:NetworkSpace"}}
}

// The ledger is read only as far as its last whole line; its position is the entry count and the chain head; a ledger that is missing,
// empty of lines or not intact has none.
func TestTheLedgerReferencesReadOnlyTheWholeIntactLedger(t *testing.T) {
	_, path := boundLedger(t)
	l := ledgerReferences{path: path, realization: "sha256:" + strings.Repeat("a", 64), cfg: referencesConfig()}
	raw, err := l.whole()
	require.NoError(t, err)
	assert.True(t, strings.HasSuffix(string(raw), "\n"))
	n, head, err := l.position()
	require.NoError(t, err)
	assert.Positive(t, n)
	assert.NotEmpty(t, head)

	// a partly written last line is not part of the ledger
	whole, err := os.ReadFile(path)
	require.NoError(t, err)
	part := filepath.Join(t.TempDir(), "partial.ledger")
	require.NoError(t, os.WriteFile(part, append(append([]byte{}, whole...), []byte(`{"half":`)...), 0o600))
	pr, err := ledgerReferences{path: part}.whole()
	require.NoError(t, err)
	assert.Equal(t, string(whole), string(pr))

	_, err = ledgerReferences{path: filepath.Join(t.TempDir(), "missing")}.whole()
	assert.Error(t, err)
	_, _, err = ledgerReferences{path: filepath.Join(t.TempDir(), "missing")}.position()
	assert.Error(t, err)
	nl := filepath.Join(t.TempDir(), "no-line.ledger")
	require.NoError(t, os.WriteFile(nl, []byte(`{"half":`), 0o600))
	_, err = ledgerReferences{path: nl}.whole()
	assert.ErrorContains(t, err, "no entry")
	bad := filepath.Join(t.TempDir(), "bad.ledger")
	require.NoError(t, os.WriteFile(bad, []byte("not a ledger entry\n"), 0o600))
	_, _, err = ledgerReferences{path: bad}.position()
	assert.Error(t, err, "a ledger that is not intact has no position")
}

// A resolution is of the position the execution recorded at its read, and of nothing else: no recorded position, a ledger that is gone, a
// position the ledger no longer holds and a ledger that is not intact give none.
func TestAResolutionIsOfTheRecordedPositionOnly(t *testing.T) {
	_, path := boundLedger(t)
	l := ledgerReferences{path: path, realization: "sha256:" + strings.Repeat("a", 64), cfg: referencesConfig()}
	n, head, err := l.position()
	require.NoError(t, err)
	t.Cleanup(func() { positionOf = defaultPositionOf })

	positionOf = func(context.Context) (ledgerpos.Record, bool) { return ledgerpos.Record{}, false }
	_, err = l.Resolution(context.Background())
	assert.ErrorContains(t, err, "no ledger position")

	positionOf = func(context.Context) (ledgerpos.Record, bool) {
		return ledgerpos.Record{LedgerSeq: n, LedgerHead: head}, true
	}
	doc, err := l.Resolution(context.Background())
	require.NoError(t, err)
	assert.NotEmpty(t, doc)

	positionOf = func(context.Context) (ledgerpos.Record, bool) {
		return ledgerpos.Record{LedgerSeq: n, LedgerHead: "sha256:" + strings.Repeat("9", 64)}, true
	}
	_, err = l.Resolution(context.Background())
	assert.ErrorContains(t, err, "no longer holds the position")

	positionOf = func(context.Context) (ledgerpos.Record, bool) {
		return ledgerpos.Record{LedgerSeq: n + 50, LedgerHead: head}, true
	}
	_, err = l.Resolution(context.Background())
	assert.Error(t, err, "a position beyond the ledger")

	positionOf = func(context.Context) (ledgerpos.Record, bool) {
		return ledgerpos.Record{LedgerSeq: n, LedgerHead: head}, true
	}
	_, err = ledgerReferences{path: filepath.Join(t.TempDir(), "gone"), realization: l.realization, cfg: l.cfg}.Resolution(context.Background())
	assert.Error(t, err)

	// no execution identity: the default lookup finds no position
	_, ok := defaultPositionOf(context.Background())
	assert.False(t, ok)
}

// The operator's configuration of the resolutions: nothing named configures nothing, a realization is required, and the file must name a scope
// and at least one create operation with its schema.
func TestTheReferenceSourceIsConfiguredOnlyByACompleteConfiguration(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() { referenceSource.Store(nil) })
	referenceSource.Store(nil)
	write := func(body string) string {
		p := filepath.Join(dir, "refs.json")
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		return p
	}
	t.Setenv(referenceResolutionEnv, "")
	require.NoError(t, installReferenceSource(dir, "sha256:"+strings.Repeat("a", 64)))
	assert.Nil(t, referenceSource.Load(), "nothing named, nothing configured")
	assert.Nil(t, referenceMarker(), "and no read leaves a position")

	t.Setenv(referenceResolutionEnv, write(`{"scope_id":"s","parent_schemas":{"create_vcn":"x"}}`))
	assert.ErrorContains(t, installReferenceSource(dir, ""), "admitted realization")
	for name, body := range map[string]string{"no scope": `{"parent_schemas":{"create_vcn":"x"}}`, "no operation": `{"scope_id":"s","parent_schemas":{}}`,
		"an unknown member": `{"scope_id":"s","parent_schemas":{"a":"b"},"extra":1}`, "not JSON": `nope`} {
		t.Setenv(referenceResolutionEnv, write(body))
		assert.Error(t, installReferenceSource(dir, "sha256:"+strings.Repeat("a", 64)), name)
		assert.Nil(t, referenceSource.Load(), name)
	}
	t.Setenv(referenceResolutionEnv, filepath.Join(dir, "does-not-exist.json"))
	assert.Error(t, installReferenceSource(dir, "sha256:"+strings.Repeat("a", 64)))

	t.Setenv(referenceResolutionEnv, write(`{"scope_id":"s","parent_schemas":{"create_vcn":"x"}}`))
	require.NoError(t, installReferenceSource(dir, "sha256:"+strings.Repeat("a", 64)))
	src := referenceSource.Load()
	require.NotNil(t, src)
	assert.Equal(t, filepath.Join(dir, ledgerFileName), src.path)
	assert.Equal(t, "s", src.cfg.ScopeID)
}

// The record a read leaves of the ledger position needs a source and an execution the cabinet recorded.
func TestAReadLeavesTheLedgersPositionOnlyForAnExecutionWithASource(t *testing.T) {
	_, path := boundLedger(t)
	t.Setenv(referenceResolutionEnv, "configured")
	t.Cleanup(func() { referenceSource.Store(nil) })
	m := referenceMarker()
	require.NotNil(t, m)
	assert.Equal(t, ledgerpos.Header, m.Header)
	referenceSource.Store(nil)
	_, err := m.Take(context.Background())
	assert.Error(t, err, "no source: nothing to take the position from")
	_, err = m.Seal(context.Background(), 1, nil)
	assert.Error(t, err, "no recorded execution and no position taken")
	referenceSource.Store(&ledgerReferences{path: path, realization: "sha256:" + strings.Repeat("a", 64), cfg: referencesConfig()})
	taken, err := m.Take(context.Background())
	require.NoError(t, err, "a source: the position is taken before the read")
	_, err = m.Seal(context.Background(), 1, taken)
	assert.Error(t, err, "a position, but no recorded execution: the cabinet records one, a caller cannot")
	_, err = m.Seal(context.Background(), 1, "not a position")
	assert.Error(t, err, "what was taken is not a position of the ledger")
}

// Before the controlled write is loaded the host's source refuses; after, it is the loaded source's.
func TestTheLateReferenceSourceRefusesUntilTheControlledWriteIsLoaded(t *testing.T) {
	t.Cleanup(func() { referenceSource.Store(nil); positionOf = defaultPositionOf })
	referenceSource.Store(nil)
	_, err := lateReferences{}.Resolution(context.Background())
	assert.ErrorContains(t, err, "no reference resolution")
	_, path := boundLedger(t)
	referenceSource.Store(&ledgerReferences{path: path, realization: "sha256:" + strings.Repeat("a", 64), cfg: referencesConfig()})
	n, head, err := referenceSource.Load().position()
	require.NoError(t, err)
	positionOf = func(context.Context) (ledgerpos.Record, bool) {
		return ledgerpos.Record{LedgerSeq: n, LedgerHead: head}, true
	}
	doc, err := lateReferences{}.Resolution(context.Background())
	require.NoError(t, err)
	assert.NotEmpty(t, doc)
}

// An identifier is held only when the host's own ledger holds it as a bound object that was not ended.
func TestAnObjectIsHeldOnlyWhenTheLedgerBindsItAndDidNotEndIt(t *testing.T) {
	_, path := boundLedger(t)
	assert.True(t, heldByLedger(vcnID), "the object the create made and the host bound")
	assert.False(t, heldByLedger("ocid1.vcn.oc1..someoneelse"))
	saved := heldLedger.Load()
	t.Cleanup(func() { heldLedger.Store(saved) })
	gone := filepath.Join(t.TempDir(), "gone")
	heldLedger.Store(&gone)
	assert.False(t, heldByLedger(vcnID), "an unreadable ledger holds nothing")
	bad := filepath.Join(t.TempDir(), "bad.ledger")
	require.NoError(t, os.WriteFile(bad, []byte("not a ledger entry\n"), 0o600))
	heldLedger.Store(&bad)
	assert.False(t, heldByLedger(vcnID), "a ledger that is not intact holds nothing")
	heldLedger.Store(nil)
	assert.False(t, heldByLedger(vcnID), "no ledger is open")
	heldLedger.Store(&path)
	assert.True(t, heldByLedger(vcnID))
}
