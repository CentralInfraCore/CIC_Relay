package o1verify

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/evidencestore"
)

// A mapped document that names a correspondence is read through it: the named object is evidence of the step, so a
// named correspondence the store does not hold is refused, and one it holds is read.
func TestAMappedDocumentNamingACorrespondenceIsReadThroughIt(t *testing.T) {
	absent := "sha256:" + strings.Repeat("7", 64)
	name := func(r *wp4Run, t *testing.T, corr string) {
		t.Helper()
		doc, err := json.Marshal(map[string]string{"correspondence_digest": corr})
		require.NoError(t, err)
		r.output(t, func(_ map[string]any, rec *boundrecord.Record) []byte {
			rec.Input.Map.Locator = "cas:" + r.mem.put(doc)
			return rec.Bytes()
		})
	}

	r := recorded(t)
	name(r, t, absent)
	got := r.judge()
	assert.Contains(t, got, "the provider correspondence", "the named object is looked up")
	assert.Contains(t, got, evidencestore.CodeMissing)

	// it is looked up only because the document names it
	r = recorded(t)
	name(r, t, "")
	assert.NotContains(t, r.judge(), "the provider correspondence")
}
