package cabinet

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A successful run whose built artifact is not stored says so; a run whose artifact is stored says nothing.
func TestAResponseStatesAnArtifactThatWasNotStored(t *testing.T) {
	kept := newV2Run(t, fakeSource{}, okEcho)
	resp, err := kept.run(t, "echo@1.0.echo(input)")
	require.NoError(t, err)
	assert.Nil(t, resp.EvidenceV2)

	lost := newV2Run(t, fakeSource{}, okEcho)
	WithTraceV2(fakeSource{}, func(context.Context, *ProofArtifactV2) error { return errors.New("disk full") })(lost.svc)
	resp, err = lost.run(t, "echo@1.0.echo(input)")
	require.NoError(t, err, "a run with no external effect and no required evidence stays a success")
	assert.Equal(t, &EvidenceV2Status{Code: EvidenceV2NotStored}, resp.EvidenceV2)
}
