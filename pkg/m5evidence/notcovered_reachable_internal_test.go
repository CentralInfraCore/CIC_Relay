// CIR-01 NOT COVERED review: a reachable span covered by a test.
package m5evidence

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A negative history version is a json.Number that fmt.Sscanf("%d") cannot put in a uint64: the entry is refused at the approval chain.
// v stays 0 when the scan fails, so the v == 0 clause refuses the same entry with the same detail whether or not ok is cleared.
func TestAHistoryVersionThatDoesNotScanIsRefused(t *testing.T) {
	s := newSpec()
	s.filesMut = func(f map[string][]byte) {
		f["history.json"] = []byte(`{"admission_history":[{"version":-1,"digest":"sha256:` + "1111111111111111111111111111111111111111111111111111111111111111" + `"}]}`)
	}
	r := build(t, s).check()
	require.False(t, r.Accepted)
	require.Equal(t, ReasonEvidenceMalformed, r.Code)
	require.Equal(t, "history.json entry 0 is not {version,digest} in strictly ascending order", r.Detail)
	require.Equal(t, []string{"manifest", "retention", "secrets", "record"}, r.Checks)
}
