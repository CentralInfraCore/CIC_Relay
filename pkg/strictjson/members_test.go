package strictjson

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMembersAreReadOnlyUnambiguously(t *testing.T) {
	got, err := Members([]byte(`{"a":1,"b":{"c":"x"},"other":true}`), "a", "b")
	require.NoError(t, err)
	assert.Equal(t, "1", string(got["a"]))
	assert.Equal(t, `{"c":"x"}`, string(got["b"]))
	got, err = Members([]byte(`{"a":1}`), "a", "b")
	require.NoError(t, err)
	assert.NotContains(t, got, "b", "a missing member is absent, not an error")
	for name, doc := range map[string]string{
		"a key twice":                `{"a":1,"a":2,"b":0}`,
		"a key twice deeper":         `{"a":1,"b":{"c":1,"c":2}}`,
		"another spelling alone":     `{"A":1,"b":0}`,
		"another spelling beside it": `{"a":1,"A":2,"b":0}`,
		"not an object":              `[1]`,
		"data after the document":    `{"a":1,"b":0} 1`,
	} {
		_, err := Members([]byte(doc), "a", "b")
		assert.Error(t, err, name)
	}
}
