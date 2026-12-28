// CIR-01 NOT COVERED review: a reachable span pinned by a test.
package m5evidence_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/m5evidence"
)

// A policy list member that is not an array gives no list at all (nil), as stringList documents, not an empty list.
func TestAPolicyListThatIsNoArrayIsNil(t *testing.T) {
	p, err := m5evidence.ParsePolicy([]byte(`{"pinned_contract_digests":"sha256:x","supported_derivations":{}}`))
	require.NoError(t, err)
	require.Nil(t, p.PinnedContractDigests)
	require.Nil(t, p.SupportedDerivations)
}
