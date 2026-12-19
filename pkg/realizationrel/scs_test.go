package realizationrel

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTheCorrelationMarkerIsAddedByTheHostAndNeverChosenByTheCaller(t *testing.T) {
	scs := &SCS{Changes: map[string]Change{"size": chg(1)}, Preserve: map[string]any{"opts.keep": "k"}}
	same, err := scs.WithCorrelation("", "x")
	require.NoError(t, err)
	assert.Same(t, scs, same, "no path, no marker")
	m, err := scs.WithCorrelation("opts.marker", "sha256:abc")
	require.NoError(t, err)
	assert.Equal(t, chg("sha256:abc"), m.Changes["opts.marker"])
	assert.Equal(t, chg(1), m.Changes["size"])
	assert.Len(t, scs.Changes, 1, "the presented desired state is not changed")
	_, err = scs.WithCorrelation("opts.marker", "")
	assert.Error(t, err, "a marker without a value")
	_, err = m.WithCorrelation("opts.marker", "sha256:other")
	assert.Error(t, err, "the caller already set the marker path")
	_, err = scs.WithCorrelation("opts.keep", "sha256:abc")
	assert.Error(t, err, "the caller already names the marker path in preserve")
}
