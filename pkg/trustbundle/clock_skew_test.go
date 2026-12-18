package trustbundle

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tolerated clock skew is a security parameter: it is exactly five minutes, to the second.
func TestTheClockSkewIsFiveMinutesToTheSecond(t *testing.T) {
	require.Equal(t, 5*time.Minute, MaxClockSkew)
	at := func(issued string) (*Admitted, error) {
		raw := strings.Replace(good, `2026-11-28T10:00:00Z`, issued, 1)
		return Admit([]byte(raw), pol(raw), State{}, now)
	}
	_, err := at("2026-11-28T12:05:00Z")
	assert.NoError(t, err, "exactly at the skew")
	_, err = at("2026-11-28T12:05:01Z")
	require.Error(t, err)
	assert.Equal(t, CodeExpired, CodeOf(err), "one second beyond")
}
