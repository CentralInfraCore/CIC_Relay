package main

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/o1verify"
)

// Every component the relay protects for having an effect is one the verifier counts as not covered.
func TestTheVerifierNamesEveryProtectedComponentAsNotCovered(t *testing.T) {
	for _, id := range protectedModuleIDs {
		doc, err := json.Marshal(map[string]any{"kind": "ProofArtifact", "version": "2.0", "chain_version": "CICCHAINv2",
			"steps": []any{map[string]any{"requested": map[string]any{"module_id": id}, "outcome": map[string]any{"execution": "SUCCEEDED"}}}})
		require.NoError(t, err)
		res := o1verify.Verify(doc, o1verify.Options{Verifier: o1verify.VerifierInfo{ID: "o1verify", Version: "14"}})
		found := false
		for _, u := range res.UnresolvedReferences {
			found = found || assert.ObjectsAreEqual("native_effects: step 0: "+id+" records no host interaction (NATIVE_EFFECT_NOT_COVERED)", u)
		}
		assert.True(t, found, "%s: %v", id, res.UnresolvedReferences)
	}
}
