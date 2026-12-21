package fromledger

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/refresolve"
)

const (
	testScope = "ocid1.compartment.oc1..c"
	testVCN   = "ocid1.vcn.oc1.eu-frankfurt-1.aaaa"
)

// real is the ledger of a real run: a create, its binding at entry 3 and the delete that released it at entry 6.
func real(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "o1verify", "testdata", "e3-bind", "delete", "ledger.log"))
	require.NoError(t, err)
	return raw
}

// src is the source of the real run.
func src(t *testing.T, through uint64) Source {
	return Source{Ledger: real(t), Through: through, ScopeID: testScope, ParentSchemas: map[string]string{"create_vcn": "cic:network:NetworkSpace"}}
}

// A resolution is the ledger's binding at the position it is read after: held while the binding stands, ended after the delete, and never
// the state of a later entry.
func TestAResolutionIsTheStateOfTheBindingAtOnePositionOfTheLedger(t *testing.T) {
	for _, c := range []struct {
		through uint64
		entries int
		state   string
	}{{2, 0, ""}, {3, 1, refresolve.StateHeld}, {5, 1, refresolve.StateHeld}, {6, 1, refresolve.StateEnded}, {0, 1, refresolve.StateEnded}} {
		raw, err := Make(src(t, c.through))
		require.NoError(t, err)
		d, err := refresolve.Parse(raw)
		require.NoError(t, err)
		require.Len(t, d.Entries, c.entries, "through %d", c.through)
		if c.entries == 1 {
			assert.Equal(t, refresolve.OriginCreated, d.Entries[0].BindingOrigin, "an object a create made is not an adopted one")
			assert.Equal(t, c.state, d.Entries[0].BindingState, "through %d", c.through)
			assert.Equal(t, "cic-ref:"+testScope+":prod-vcn", d.Entries[0].SemanticRef)
			assert.Equal(t, testVCN, d.Entries[0].ProviderID)
		}
		ref, ok, err := d.Resolve(testScope, testVCN, "cic:network:NetworkSpace")
		require.NoError(t, err)
		assert.Equal(t, c.state == refresolve.StateHeld, ok, "through %d", c.through)
		_ = ref
	}
	var heads []string
	for _, through := range []uint64{3, 6} {
		raw, err := Make(src(t, through))
		require.NoError(t, err)
		d, err := refresolve.Parse(raw)
		require.NoError(t, err)
		assert.Equal(t, through, d.LedgerSeq)
		heads = append(heads, d.LedgerHead)
	}
	assert.NotEqual(t, heads[0], heads[1], "each position names the chain digest of its own entry")
	again, err := Make(src(t, 3))
	require.NoError(t, err)
	first, _ := Make(src(t, 3))
	assert.Equal(t, first, again, "the bytes are determined by the ledger")
}

// An object of another scope, another realization, another create operation or a position the ledger does not have is not resolved.
func TestAResolutionLeavesOutWhatIsNotOfTheRealization(t *testing.T) {
	for name, mut := range map[string]func(*Source){
		"other scope":       func(s *Source) { s.ScopeID = "ocid1.compartment.oc1..other" },
		"other realization": func(s *Source) { s.Realization = "sha256:" + strings.Repeat("1", 64) },
		"other operation":   func(s *Source) { s.ParentSchemas = map[string]string{"create_subnet": "cic:network:Subnet"} },
	} {
		s := src(t, 3)
		mut(&s)
		raw, err := Make(s)
		require.NoError(t, err, name)
		var d struct{ Entries []json.RawMessage }
		require.NoError(t, json.Unmarshal(raw, &d))
		assert.Empty(t, d.Entries, name)
	}
	_, err := Make(src(t, 7))
	assert.Error(t, err, "a position the ledger does not reach")
	cut := real(t)
	cut[len(cut)/2] ^= 1
	_, err = Make(Source{Ledger: cut, ScopeID: testScope})
	assert.Error(t, err, "a ledger that is not intact is never read")
}

// A resolution that reads the ledger to its end names the number of its entries as its position.
func TestAResolutionToTheEndOfTheLedgerNamesTheLengthOfTheLedger(t *testing.T) {
	raw, err := Make(src(t, 0))
	require.NoError(t, err)
	d, err := refresolve.Parse(raw)
	require.NoError(t, err)
	assert.Equal(t, uint64(6), d.LedgerSeq, "the real ledger holds six entries")
	last, err := Make(src(t, 6))
	require.NoError(t, err)
	assert.Equal(t, last, raw, "reading to the end and reading through the last entry are the same document")
}

// An object an adoption bound is an adopted one, not a created one.
func TestAnAdoptedObjectIsMarkedAsAdopted(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "o1verify", "testdata", "e5-adopt", "adoption", "ledger.log"))
	require.NoError(t, err)
	out, err := Make(Source{Ledger: raw, ScopeID: testScope, ParentSchemas: map[string]string{"create_vcn": "cic:network:NetworkSpace"}})
	require.NoError(t, err)
	d, err := refresolve.Parse(out)
	require.NoError(t, err)
	require.Len(t, d.Entries, 1)
	assert.Equal(t, refresolve.OriginAdopted, d.Entries[0].BindingOrigin)
	assert.Equal(t, refresolve.StateHeld, d.Entries[0].BindingState)
}
