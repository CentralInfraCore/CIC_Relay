package boundrecord

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An input binding is read from its canonical bytes only.
func TestAnInputBindingIsParsedFromItsCanonicalBytesOnly(t *testing.T) {
	var in InputBinding
	in.Request.Digest = Digest([]byte("request"))
	got, err := ParseInput(in.Bytes())
	require.NoError(t, err)
	assert.Equal(t, in, got)
	assert.Equal(t, in.Digest(), Digest(in.Bytes()))
	for name, raw := range map[string][]byte{"not JSON": []byte("x"), "padded": append(in.Bytes(), '\n'), "a member of its own": []byte(`{"x":1}`)} {
		_, err := ParseInput(raw)
		var refused *Error
		require.ErrorAs(t, err, &refused, name)
		assert.Equal(t, CodeIncomplete, refused.Code, name)
	}
}
