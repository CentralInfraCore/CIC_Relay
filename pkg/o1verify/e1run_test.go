package o1verify

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/m5evidence"
)

// The measurement of the last E1 acceptance point: the write-resolution package of a real run (the relay's controlled-write flow over the
// synthetic provider: create, an update whose answer was lost, its resolution, the host's read of the object and the closing) is tied to the
// host-interaction list that run produced, through the artifact's own digest of the list. Nothing here is scripted: the package is verified
// by the real verifier and its facts are compared with the records the host kept. testdata/e1-run is written by
// cmd/relay TestARealRunProducesThePackageAndTheRecordsTheArtifactCarries (CIC_E1_FIXTURE_OUT).
func TestARealRunsClosedUpdatePackageIsTiedToTheHostInteractionList(t *testing.T) {
	dir := filepath.Join("testdata", "e1-run")
	raw, err := os.ReadFile(filepath.Join(dir, "records.json"))
	require.NoError(t, err)
	var recs []map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	require.NoError(t, dec.Decode(&recs))
	polRaw, err := os.ReadFile(filepath.Join(dir, "policy.json"))
	require.NoError(t, err)
	pol, err := m5evidence.ParsePolicy(polRaw)
	require.NoError(t, err)
	pkg := WritePackage{Kind: WriteWriteResolution, FS: os.DirFS(filepath.Join(dir, "package")), Policy: pol}

	res, facts := m5evidence.VerifyFacts(m5evidence.KindWriteResolution, pkg.FS, pol)
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	require.False(t, facts.Held)

	digest, per, err := interactionDigests(recs)
	require.NoError(t, err, "the kept records are a contiguous list the artifact can digest")
	require.NotEmpty(t, digest)
	links := appendWriteLinks(nil, digest, recs, per)
	require.Len(t, links, 2, "the create and the update carry a write link; the read does not")

	// the update's interaction of the list is the one the package names, and the create of the run has no package: the run is NOT fully covered
	partial := judgeLinkMode([]WritePackage{pkg}, links, true)
	assert.Equal(t, ReasonWriteNotCovered, partial.reason, "the create of the run is a write the package does not cover")
	var update []writeInteraction
	for _, l := range links {
		if l.approval == facts.Approval {
			update = append(update, l)
		}
	}
	require.Len(t, update, 1)
	assert.Equal(t, facts.InteractionDigest, update[0].recordDigest, "the artifact's digest of the record is the digest the package names")
	assert.Empty(t, judgeLinkMode([]WritePackage{pkg}, update, true).reason, "the package covers its own write in the strict mode")

	// one thing of the list changed: the package no longer ties to it
	for name, mut := range map[string]func(l *writeInteraction){
		"another body": func(l *writeInteraction) {
			l.requestBody = "sha256:" + string(make([]byte, 0)) + "0000000000000000000000000000000000000000000000000000000000000000"
		},
		"another answer": func(l *writeInteraction) { l.status = "500" },
		"another record": func(l *writeInteraction) {
			l.recordDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
		},
	} {
		l := update[0]
		mut(&l)
		assert.Equal(t, ReasonWritePackageMismatch, judgeLinkMode([]WritePackage{pkg}, []writeInteraction{l}, true).reason, name)
	}
}
