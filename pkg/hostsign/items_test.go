package hostsign

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSendAndSealedEntriesShareOneSequence(t *testing.T) {
	l := NewLog()
	first, _, err := l.Append(Record{Decision: "allowed"})
	require.NoError(t, err)
	assert.Equal(t, 0, first.Seq)
	require.NoError(t, l.AppendSealed("X1", func(seq int) ([]byte, error) {
		assert.Equal(t, 1, seq)
		return []byte("X1\nseq=1\n"), nil
	}))
	last, _, err := l.Append(Record{Decision: "denied"})
	require.NoError(t, err)
	assert.Equal(t, 2, last.Seq)

	items := l.Items()
	require.Len(t, items, 3)
	assert.Len(t, l.Records(), 2)
	whole, err := l.Digest()
	require.NoError(t, err)
	sends, err := ItemsDigest([]Item{items[0]})
	require.NoError(t, err)
	old, err := InteractionsDigest([]Record{first})
	require.NoError(t, err)
	assert.Equal(t, old, sends, "a list of send records has the digest it always had")
	assert.NotEqual(t, whole, sends)

	sealed, err := json.Marshal(items[1])
	require.NoError(t, err)
	assert.JSONEq(t, `{"X1":"X1\nseq=1\n"}`, string(sealed))
	send, err := json.Marshal(items[0])
	require.NoError(t, err)
	plain, err := json.Marshal(first)
	require.NoError(t, err)
	assert.JSONEq(t, string(plain), string(send))

	_, err = ItemsDigest([]Item{items[2]})
	assert.ErrorIs(t, err, ErrSeqGapOrOrder)
	assert.Len(t, l.Drain(), 2)
	assert.Empty(t, l.Items())
}

func TestABadSealedEntryIsNotStored(t *testing.T) {
	l := NewLog()
	boom := errors.New("boom")
	assert.ErrorIs(t, l.AppendSealed("X1", func(int) ([]byte, error) { return nil, boom }), boom)
	assert.ErrorIs(t, l.AppendSealed("X1", func(int) ([]byte, error) { return []byte("Y1\n"), nil }), ErrBadValue)
	assert.ErrorIs(t, l.AppendSealed("", func(int) ([]byte, error) { return []byte("\n"), nil }), ErrBadValue)
	assert.Empty(t, l.Items())
}
