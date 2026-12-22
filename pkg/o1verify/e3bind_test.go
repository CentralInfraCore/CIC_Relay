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

// The measurement of the object-identity binding package of a real run: the relay's flow over the synthetic provider creates the VCN, the
// provider renames it, the host reads the listing under the new name and binds the object by the create's marker, the relay restarts, and the
// delete ends the binding. The binding is verified alone, tied to the run's interaction list through the read it rests on, and to a create
// that is a write of the run. testdata/e3-bind is written by cmd/relay
// TestTheObjectOfACreateIsBoundFromTheHostsReadAndSurvivesARenameAndARestart (CIC_E3_FIXTURE_OUT and CIC_E5_FIXTURE_OUT).
func TestARealRunsBindingPackageIsVerifiedAloneAndTiedToTheRun(t *testing.T) {
	dir := filepath.Join("testdata", "e3-bind")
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
	bind := WritePackage{Kind: WriteBinding, FS: os.DirFS(filepath.Join(dir, "binding")), Policy: pol}
	create := WritePackage{Kind: WriteCreate, FS: os.DirFS(filepath.Join(dir, "create")), Policy: pol}
	del := WritePackage{Kind: WriteDelete, FS: os.DirFS(filepath.Join(dir, "delete")), Policy: pol}

	res, bf := m5evidence.VerifyFacts(m5evidence.KindBinding, bind.FS, pol)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	for _, c := range []string{"record", "approval-chain", "digests", "binding", "ledger", "proof-chain"} {
		assert.Contains(t, res.Checks, c)
	}
	_, cf := m5evidence.VerifyFacts(m5evidence.KindCreate, create.FS, pol)
	assert.Equal(t, cf.Approval, bf.Approval, "the binding is of the create the run made")
	assert.Empty(t, judgeWrite([]WritePackage{bind}).reason)
	assert.Empty(t, judgeWrite([]WritePackage{create, bind, del}).reason, "the three ledgers are one chain: the create, its binding, the delete that ended it")
	// the old create package still verifies though the ledger of the binding package holds a BOUND entry after it
	assert.True(t, m5evidence.VerifyCreate(create.FS, pol).Accepted)

	digest, per, err := interactionDigests(recs)
	require.NoError(t, err)
	require.NotEmpty(t, digest)
	reads := map[string]bool{}
	for _, d := range per {
		reads[d] = true
	}
	links := appendWriteLinks(nil, digest, recs, per)
	require.NotEmpty(t, links)
	assert.True(t, reads[bf.ReadInteractionDigest], "the artifact's digest of the read record is the digest the package names")

	whole := judgeLinkFull([]WritePackage{create, bind, del}, links, reads, true)
	assert.Empty(t, whole.reason, "%v", whole.basis)
	assert.Contains(t, whole.basis, "linked=binding")

	// what is missing, foreign or doubled is refused
	assert.Equal(t, ReasonBindingReadNotInRun, judgeLinkFull([]WritePackage{create, bind, del}, links, nil, true).reason, "an artifact whose records are unknown holds no read")
	assert.Equal(t, ReasonBindingReadNotInRun, judgeLinkFull([]WritePackage{create, bind, del}, links, map[string]bool{"sha256:x": true}, true).reason)
	assert.Equal(t, ReasonBindingNotEvidenced, judgeLinkFull([]WritePackage{bind}, nil, reads, true).reason, "a binding of a create that is no write of the run")
	assert.Equal(t, ReasonWriteApprovalReused, judgeLinkFull([]WritePackage{create, bind, bind, del}, links, reads, true).reason, "one create, two bindings")
}

// A delete that rested on the host's own dependents read is verified from its package and tied to the run: the read is a record of the artifact,
// and a read the artifact does not hold, or an artifact whose records are unknown, is refused.
func TestADeleteRestingOnTheHostsDependentsReadIsTiedToTheRun(t *testing.T) {
	dir := filepath.Join("testdata", "f04-dependents")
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
	require.NotNil(t, pol.Delete.Dependents, "the operator pinned the read")
	create := WritePackage{Kind: WriteCreate, FS: os.DirFS(filepath.Join(dir, "create")), Policy: pol}
	del := WritePackage{Kind: WriteDelete, FS: os.DirFS(filepath.Join(dir, "delete")), Policy: pol}

	res, f := m5evidence.VerifyFacts(m5evidence.KindDelete, del.FS, pol)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	require.NotEmpty(t, f.DependentsReadDigest)
	assert.Contains(t, res.Checks, "dependents")
	assert.Empty(t, judgeWrite([]WritePackage{create, del}).reason)

	digest, per, err := interactionDigests(recs)
	require.NoError(t, err)
	reads := map[string]bool{}
	for _, d := range per {
		reads[d] = true
	}
	require.True(t, reads[f.DependentsReadDigest], "the artifact holds the record of the read the package names")
	links := appendWriteLinks(nil, digest, recs, per)
	assert.Empty(t, judgeLinkFull([]WritePackage{create, del}, links, reads, true).reason)
	assert.Equal(t, ReasonDependentsReadNotInRun, judgeLinkFull([]WritePackage{create, del}, links, nil, true).reason)
	other := map[string]bool{}
	for d := range reads {
		if d != f.DependentsReadDigest {
			other[d] = true
		}
	}
	assert.Equal(t, ReasonDependentsReadNotInRun, judgeLinkFull([]WritePackage{create, del}, links, other, true).reason, "the artifact lacks the read")

	// the same package under a policy that pins no read is the older form and carries no digest
	old := pol
	dl := *pol.Delete
	dl.Dependents = nil
	old.Delete = &dl
	_, of := m5evidence.VerifyFacts(m5evidence.KindDelete, del.FS, old)
	if of != nil {
		assert.Empty(t, of.DependentsReadDigest)
	}
}
