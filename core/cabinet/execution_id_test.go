package cabinet

import (
	"context"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The identity is fresh for every execution, whatever the caller's context already carried, and absent outside one.
func TestEveryExecutionGetsAFreshHostIdentity(t *testing.T) {
	_, ok := ExecutionIDFrom(context.Background())
	assert.False(t, ok)
	outer := newExecution(context.Background())
	first, ok := ExecutionIDFrom(outer)
	require.True(t, ok)
	assert.Regexp(t, regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`), first)
	second, ok := ExecutionIDFrom(newExecution(outer))
	require.True(t, ok)
	assert.NotEqual(t, first, second)
}
