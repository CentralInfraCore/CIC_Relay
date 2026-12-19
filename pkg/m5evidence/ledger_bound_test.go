package m5evidence

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seqRe is the sequence member of a ledger line.
var seqRe = regexp.MustCompile(`"seq":\d+,`)

// rechained joins ledger lines into a ledger whose hash chain is rebuilt after an edit: the edit is a ledger that is internally consistent and says
// something the real ledger cannot say, not a corrupt one.
func rechained(t *testing.T, lines []string) []byte {
	t.Helper()
	prev := genesisDigest
	var b strings.Builder
	for i, l := range lines {
		l = seqRe.ReplaceAllString(l, fmt.Sprintf(`"seq":%d,`, i+1))
		a := strings.Index(l, `"prev_digest":"`) + len(`"prev_digest":"`)
		require.Positive(t, a)
		l = l[:a] + prev + l[a+len(prev):]
		prev = sha256Hex([]byte(l))
		b.WriteString(l + "\n")
	}
	return []byte(b.String())
}

// boundRun is the lines of the ledger of a real run (create, effect, binding, then the delete that ended it), from the binding fixture.
func boundRun(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "o1verify", "testdata", "e3-bind", "delete", "ledger.log"))
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	require.Len(t, lines, 6)
	return lines
}

// The replay of the ledger refuses what the live ledger cannot have written, even when the chain is rebuilt so that it is intact: a binding
// after the create's name was released, a delete of the create under another object than the one it is bound to, a binding twice, and a
// binding of an object another binding holds. The real ledger itself replays.
func TestTheReplayRefusesABindingTheLedgerCouldNotHaveWritten(t *testing.T) {
	l := boundRun(t)
	_, _, rf := parseLedger(rechained(t, l))
	require.Nil(t, rf, "the real run replays")

	// the create's name was released by a delete before the binding: the create no longer holds it
	_, _, rf = parseLedger(rechained(t, []string{l[0], l[1], l[3], l[4], l[5], l[2]}))
	require.NotNil(t, rf, "a binding after the name was released")

	// the delete names the create but another object than the one the create is bound to
	other := strings.ReplaceAll(l[3], "ocid1.vcn.oc1.eu-frankfurt-1.aaaa", "ocid1.vcn.oc1.eu-frankfurt-1.bbbb")
	_, _, rf = parseLedger(rechained(t, []string{l[0], l[1], l[2], other}))
	require.NotNil(t, rf, "a delete under another object than the create's")
	assert.Contains(t, rf.detail, "bound to another object")

	// once the delete released the object, another create may be bound to it (and not before)
	again := strings.NewReplacer("e9b2721b1538d63a307f4cf3153220e789aa3227f702d57468e1bd1da49357a0", "ab"+strings.Repeat("0", 62), "prod-vcn", "other-vcn").Replace
	_, _, rf = parseLedger(rechained(t, append(append([]string{}, l...), again(l[0]), again(l[1]), again(l[2]))))
	assert.Nil(t, rf, "the object the delete released is free to be bound again")

	// the binding twice
	_, _, rf = parseLedger(rechained(t, []string{l[0], l[1], l[2], l[2]}))
	require.NotNil(t, rf, "a second binding of one create")

	// the object freed by the delete is free again, but not before: a second create bound to the same object while the first still holds it
	second := strings.NewReplacer("e9b2721b1538d63a307f4cf3153220e789aa3227f702d57468e1bd1da49357a0", "ab"+strings.Repeat("0", 62), "prod-vcn", "other-vcn").Replace
	_, _, rf = parseLedger(rechained(t, []string{l[0], l[1], l[2], second(l[0]), second(l[1]), second(l[2])}))
	require.NotNil(t, rf, "one object, two bindings")
}
