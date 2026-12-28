// CIR-01 NOT COVERED review: a reachable span pinned by a test.
package hostsign_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/hostsign"
)

// A query key bound to a kind that is neither resource_id nor scope binds nothing: the query is not determined.
func TestAQueryBoundToAnUnknownKindIsNotDetermined(t *testing.T) {
	op := hostsign.OperationPolicy{Collection: true, QueryKeys: []string{"k"}, QueryBind: map[string]string{"k": "bogus"}}
	q, ok := op.ExpectedQuery("ocid1.vcn.oc1..a", "scope-1")
	require.False(t, ok)
	require.Nil(t, q)
	_, ok = op.ExpectedQueryDigest("ocid1.vcn.oc1..a", "scope-1")
	require.False(t, ok)
}
