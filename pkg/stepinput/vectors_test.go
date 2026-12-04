package stepinput

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The vectors are written by testdata/make_vectors.py from the contract, not by this package: the host and the verifier
// share this package, so their agreement alone would not show that either is right.
func TestReferenceVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors.json")
	require.NoError(t, err)
	var doc struct {
		Accepted []struct {
			Name, Declaration, Composed, Digest string
			Sources                             map[string]string
		}
		Refused []struct {
			Name, Declaration, Code string
			Sources                 map[string]string
		}
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.GreaterOrEqual(t, len(doc.Accepted), 2)
	require.GreaterOrEqual(t, len(doc.Refused), 8)
	compose := func(declaration string, sources map[string]string) ([]byte, error) {
		d, err := Parse(declaration)
		if err != nil {
			return nil, err
		}
		in := map[string][]byte{}
		for k, v := range sources {
			in[k] = []byte(v)
		}
		return Compose(d, in)
	}
	for _, v := range doc.Accepted {
		got, err := compose(v.Declaration, v.Sources)
		require.NoError(t, err, v.Name)
		assert.Equal(t, v.Composed, string(got), v.Name)
		sum := sha256.Sum256(got)
		assert.Equal(t, v.Digest, "sha256:"+hex.EncodeToString(sum[:]), v.Name)
	}
	for _, v := range doc.Refused {
		_, err := compose(v.Declaration, v.Sources)
		assert.Equal(t, v.Code, code(err), v.Name)
	}
}
