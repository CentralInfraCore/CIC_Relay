package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// F-06 (independent review): the verifier judges one relation per observed kind. A policy that pins two relations for the same kind must
// not be admitted with the second silently never judged.
func TestAPolicyThatPinsTwoRelationsForOneKindIsNotAdmitted(t *testing.T) {
	dir := t.TempDir()
	admit := func(body string) error {
		p := filepath.Join(dir, "policy.json")
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		sum := sha256.Sum256([]byte(body))
		_, err := loadReferencePolicy(p, "sha256:"+hex.EncodeToString(sum[:]))
		return err
	}
	head := `{"realization_digest":"sha256:a","scope_id":"s","parent_schemas":{"create_x":"X"},"relations":[`
	one := `{"observed_kind":"k","member":"m1","parent_operation":"create_x"}`
	two := `{"observed_kind":"k","member":"m2","parent_operation":"create_x"}`
	other := `{"observed_kind":"k2","member":"m2","parent_operation":"create_x"}`
	assert.NoError(t, admit(head+one+`]}`), "control: one relation")
	assert.NoError(t, admit(head+one+","+other+`]}`), "control: two relations of two kinds")
	assert.Error(t, admit(head+one+","+two+`]}`), "two relations for one kind: the second would never be judged")
}
