package o1verify

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
)

func digestOf(t *testing.T, signed string) (string, error) {
	r := map[string]any{"seq": json.Number("0"), "intent": map[string]any{"operation": "observe", "resource_id": "r", "binding_digest": "sha256:"}}
	if signed != "" {
		r["signed_at"] = signed
	}
	return InteractionsDigest([]map[string]any{r})
}

// the digest of a record without the member is the digest it had before the member existed (measured on 58d3336).
func TestInteractionsDigestWithoutSignedAtIsUnchanged(t *testing.T) {
	d, err := digestOf(t, "")
	assert.NoError(t, err)
	assert.Equal(t, "sha256:a687c517f1a0b81acf3503852d63bc1ff9ab84d9e3212ee517f4d2b03ece98b5", d)
}

func TestInteractionsDigestCoversSignedAtAndItsForm(t *testing.T) {
	none, _ := digestOf(t, "")
	a, err := digestOf(t, "2026-12-11T19:00:06Z")
	assert.NoError(t, err)
	b, _ := digestOf(t, "2026-12-11T19:00:07Z")
	assert.NotEqual(t, none, a)
	assert.NotEqual(t, a, b)
	_, err = digestOf(t, "2026-12-11 19:00:06")
	assert.Error(t, err)
	_, err = digestOf(t, "2026-12-11T20:00:06+01:00")
	assert.Error(t, err)
}
