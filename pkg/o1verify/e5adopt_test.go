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

// The measurement of the E5 adoption package: the package of a real run (the relay's flow over the synthetic provider: the host's own list
// read of the logical name, the authorised binding, a restart, and the delete that ended it) is verified alone, without the delete, and is
// tied to the interaction list that run produced through the digest the artifact computes of each record. Nothing is scripted: the real
// verifier reads the real package. testdata/e5-adopt is written by cmd/relay
// TestAnExistingObjectIsAdoptedByAnAuthorisedBindingAndHeldAcrossARestart (CIC_E5_FIXTURE_OUT).
func TestARealRunsAdoptionPackageIsVerifiedAloneAndTiedToTheInteractionList(t *testing.T) {
	dir := filepath.Join("testdata", "e5-adopt")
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
	adopt := WritePackage{Kind: WriteAdoption, FS: os.DirFS(filepath.Join(dir, "adoption")), Policy: pol}
	del := WritePackage{Kind: WriteDelete, FS: os.DirFS(filepath.Join(dir, "delete")), Policy: pol}

	// alone: no delete is needed to verify the binding offline
	res, af := m5evidence.VerifyFacts(m5evidence.KindAdoption, adopt.FS, pol)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	for _, c := range []string{"record", "approval-chain", "digests", "adoption", "ledger", "proof-chain"} {
		assert.Contains(t, res.Checks, c)
	}
	assert.True(t, judgeWrite([]WritePackage{adopt}).supplied)
	assert.Empty(t, judgeWrite([]WritePackage{adopt}).reason, "the claim of the offline verification holds for the adoption alone")
	dres, df := m5evidence.VerifyFacts(m5evidence.KindDelete, del.FS, pol)
	require.True(t, dres.Accepted, "%s: %s", dres.Code, dres.Detail)
	assert.Equal(t, af.Approval, df.AdoptionApproval, "the delete names the adoption the package is of")
	assert.Empty(t, judgeWrite([]WritePackage{adopt, del}).reason, "the two ledgers are one chain")

	digest, per, err := interactionDigests(recs)
	require.NoError(t, err)
	require.NotEmpty(t, digest)
	reads := map[string]bool{}
	for _, d := range per {
		reads[d] = true
	}
	links := appendWriteLinks(nil, digest, recs, per)
	require.Len(t, links, 1, "only the delete wrote; the adoption's read carries no write link")
	assert.True(t, reads[af.ReadInteractionDigest], "the artifact's digest of the read record is the digest the package names")

	// the adoption alone, then with the delete it ended: both are covered; the adoption is not a write of the run
	assert.Empty(t, judgeLinkFull([]WritePackage{adopt}, nil, reads, true).reason)
	whole := judgeLinkFull([]WritePackage{adopt, del}, links, reads, true)
	assert.Empty(t, whole.reason, "%v", whole.basis)
	assert.Contains(t, whole.basis, "linked=adoption")

	// what is missing, foreign or substituted is refused
	assert.Equal(t, ReasonAdoptionReadNotInRun, judgeLinkFull([]WritePackage{adopt}, nil, nil, true).reason, "an artifact whose records are unknown holds no read")
	assert.Equal(t, ReasonAdoptionReadNotInRun, judgeLinkFull([]WritePackage{adopt}, nil, map[string]bool{}, true).reason, "a list that is empty")
	foreign := map[string]bool{"sha256:" + string(bytes.Repeat([]byte("0"), 64)): true}
	assert.Equal(t, ReasonAdoptionReadNotInRun, judgeLinkFull([]WritePackage{adopt}, nil, foreign, true).reason, "a run that is another's")
	var swapped []map[string]any
	require.NoError(t, json.Unmarshal(raw, &swapped))
	swappedDec := json.NewDecoder(bytes.NewReader(raw))
	swappedDec.UseNumber()
	swapped = nil
	require.NoError(t, swappedDec.Decode(&swapped))
	changed := false
	for _, r := range swapped {
		if r["decision"] == "allowed" && r["method"] == "GET" {
			r["response_body_sha256"] = "sha256:" + string(bytes.Repeat([]byte("1"), 64))
			changed = true
		}
	}
	require.True(t, changed, "the run holds the read the package names")
	_, per2, err := interactionDigests(swapped)
	require.NoError(t, err)
	reads2 := map[string]bool{}
	for _, d := range per2 {
		reads2[d] = true
	}
	assert.Equal(t, ReasonAdoptionReadNotInRun, judgeLinkFull([]WritePackage{adopt}, nil, reads2, true).reason, "a read record that was substituted is not the package's read")
	assert.Equal(t, ReasonAdoptionNotEvidenced, judgeLinkFull([]WritePackage{del}, links, reads, true).reason, "a delete of an adopted object without the adoption's package")
	assert.Equal(t, ReasonWriteApprovalReused, judgeLinkFull([]WritePackage{adopt, adopt}, nil, reads, true).reason, "one Approval, two packages")
	// an adoption writes nothing: it covers no interaction of the run, even one that carries its Approval
	clash := []writeInteraction{{list: "l", index: "0", approval: af.Approval, decision: af.Decision, outcome: "allowed", requestBody: "b", recordDigest: "d", status: "202"}}
	assert.Equal(t, ReasonWriteNotCovered, judgeLinkFull([]WritePackage{adopt}, clash, reads, true).reason)
	// the old entry points do not know the run's records: an adoption is not in the run there
	assert.Equal(t, ReasonAdoptionReadNotInRun, judgeLinkMode([]WritePackage{adopt}, nil, true).reason)
}
