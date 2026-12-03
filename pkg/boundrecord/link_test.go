package boundrecord

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every part a link needs is required, and the refusal says which one is wrong.
func TestALinkMissingAnyPartIsIncomplete(t *testing.T) {
	good := Link{Kind: "k", Digest: "d", Locator: "l", Verifier: Verifier{ID: "i", Version: "v", SourcePin: "p"}, Outcome: "verified"}
	require.Nil(t, good.complete("k"))
	for want, mutate := range map[string]func(l *Link){
		`the k link has the kind "other"`: func(l *Link) { l.Kind = "other" },
		"k digest is missing":             func(l *Link) { l.Digest = "" },
		"k locator":                       func(l *Link) { l.Locator = "" },
		"k verifier is missing":           func(l *Link) { l.Verifier.ID = "" },
		"k verifier":                      func(l *Link) { l.Verifier.Version = "" },
		" k verifier":                     func(l *Link) { l.Verifier.SourcePin = "" },
		`outcome is "claimed"`:            func(l *Link) { l.Outcome = "claimed" },
	} {
		l := good
		mutate(&l)
		err := l.complete("k")
		require.NotNil(t, err, want)
		assert.Equal(t, CodeIncomplete, err.Code, want)
		assert.Contains(t, " "+err.Detail, want)
	}
}

func TestARefusalRendersItsCodeCauseAndDetail(t *testing.T) {
	assert.Equal(t, "C: detail", (&Error{Code: "C", Detail: "detail"}).Error())
	assert.Equal(t, "C (LOWER): detail", (&Error{Code: "C", Cause: "LOWER", Detail: "detail"}).Error())
}
