package ledgerpos

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A record is read back exactly, and only exactly.
func TestARecordIsReadBackExactlyAndOnlyExactly(t *testing.T) {
	r := Record{Seq: 4, LedgerSeq: 9, LedgerHead: "sha256:" + strings.Repeat("a", 64)}
	b, err := Bytes(r)
	require.NoError(t, err)
	got, err := Parse(b)
	require.NoError(t, err)
	assert.Equal(t, r, got)
	for name, bad := range map[string]string{
		"extra line": string(b) + "x=1\n", "no newline": strings.TrimSuffix(string(b), "\n"), "other header": strings.Replace(string(b), Header, "X", 1),
		"leading zero": strings.Replace(string(b), "seq=4", "seq=04", 1), "short digest": strings.Replace(string(b), strings.Repeat("a", 64), "aa", 1),
		"zero entries": strings.Replace(string(b), "ledger_seq=9", "ledger_seq=0", 1),
	} {
		_, err := Parse([]byte(bad))
		assert.ErrorIs(t, err, ErrBad, name)
	}
	_, err = Bytes(Record{})
	assert.ErrorIs(t, err, ErrBad)
}
