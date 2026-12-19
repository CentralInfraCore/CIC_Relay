package o1verify

import (
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/m5evidence"
)

// ledgerPkg is a package whose ledger holds the given text; the verifiers under test are scripted.
func ledgerPkg(kind, ledger string) WritePackage {
	return WritePackage{Kind: kind, FS: fstest.MapFS{"ledger.log": &fstest.MapFile{Data: []byte(ledger)}}}
}

// scripted replaces the verifiers for one test: a package is accepted unless its ledger says "bad".
func scripted(t *testing.T) {
	saved := writeVerifiers
	t.Cleanup(func() { writeVerifiers = saved })
	verify := func(f fs.FS, _ m5evidence.Policy) m5evidence.Result {
		b, _ := fs.ReadFile(f, "ledger.log")
		if string(b) == "bad" {
			return m5evidence.Result{Code: "SOME_REFUSAL"}
		}
		return m5evidence.Result{Accepted: true}
	}
	writeVerifiers = map[string]func(fs.FS, m5evidence.Policy) m5evidence.Result{WriteUpdate: verify, WriteCreate: verify, WriteResolution: verify}
}

func TestTheWriteEvidenceIsJudgedAsOneChain(t *testing.T) {
	scripted(t)
	none := judgeWrite(nil)
	assert.False(t, none.supplied)
	assert.Equal(t, ReasonNoWriteEvidence, none.reason)

	ok := judgeWrite([]WritePackage{ledgerPkg(WriteCreate, "a\n"), ledgerPkg(WriteResolution, "a\nb\n"), ledgerPkg(WriteUpdate, "a\nb\nc\n")})
	assert.Empty(t, ok.reason)
	assert.Equal(t, []string{"write_package=create", "write_package=resolution", "write_package=update"}, ok.basis)
	assert.Empty(t, judgeWrite([]WritePackage{ledgerPkg(WriteUpdate, "a\nb\nc\n"), ledgerPkg(WriteCreate, "a\n")}).reason, "the order they are given in does not matter")

	fork := judgeWrite([]WritePackage{ledgerPkg(WriteCreate, "a\nx\n"), ledgerPkg(WriteResolution, "a\nb\nc\n")})
	assert.Equal(t, ReasonWriteLedgerFork, fork.reason)

	bad := judgeWrite([]WritePackage{ledgerPkg(WriteCreate, "a\n"), ledgerPkg(WriteResolution, "bad")})
	assert.Equal(t, ReasonWriteEvidenceRefused, bad.reason)
	assert.Equal(t, []string{"kind=resolution", "refusal=SOME_REFUSAL"}, bad.basis)

	assert.Equal(t, ReasonWriteKindUnknown, judgeWrite([]WritePackage{ledgerPkg("delete", "a\n")}).reason)
	// an accepted package that holds no ledger cannot be one chain with others
	missing := judgeWrite([]WritePackage{{Kind: WriteCreate, FS: fstest.MapFS{}}})
	assert.Equal(t, ReasonWriteEvidenceRefused, missing.reason)
}

func TestTheWriteEvidenceClaim(t *testing.T) {
	find := func(list []Claim) Claim {
		for _, c := range list {
			if c.ID == ClaimWriteEvidence {
				return c
			}
		}
		t.Fatal("no write evidence claim")
		return Claim{}
	}
	mk := func(w writeOutcome, require bool) Claim {
		return find(claims(VerdictVerified, []int{1}, observationOrigin{}, inputComposition{}, schemaAdmission{}, materialOutcome{}, false, w, w, require))
	}
	c := mk(writeOutcome{reason: ReasonNoWriteEvidence}, false)
	assert.Equal(t, ClaimNotEstablished, c.Status)
	assert.False(t, c.Mandatory)
	assert.Equal(t, ReasonNoWriteEvidence, c.Reason)
	c = mk(writeOutcome{reason: ReasonNoWriteEvidence}, true)
	assert.True(t, c.Mandatory, "required: no package is an open mandatory claim")
	c = find(claims(VerdictNotVerified, []int{1}, observationOrigin{}, inputComposition{}, schemaAdmission{}, materialOutcome{}, false, writeOutcome{supplied: true, basis: []string{"write_package=create"}}, writeOutcome{supplied: true, basis: []string{"write_package=create"}}, true))
	assert.Equal(t, ClaimNotEstablished, c.Status, "nothing is established from evidence that is not verified")
	assert.Equal(t, ReasonEvidenceNotVerified, c.Reason)
	assert.Empty(t, c.Basis)
	c = mk(writeOutcome{supplied: true, basis: []string{"write_package=create"}}, true)
	assert.Equal(t, ClaimEstablished, c.Status)
	assert.True(t, c.Mandatory)
	assert.Empty(t, c.Reason)
	assert.Equal(t, []string{"write_package=create"}, c.Basis)
	require.Equal(t, ClaimWriteEvidence, claims(VerdictVerified, nil, observationOrigin{}, inputComposition{}, schemaAdmission{}, materialOutcome{}, false, writeOutcome{}, writeOutcome{}, false)[len(claims(VerdictVerified, nil, observationOrigin{}, inputComposition{}, schemaAdmission{}, materialOutcome{}, false, writeOutcome{}, writeOutcome{}, false))-2].ID, "the claim is second last: the earlier rows keep their places")
}

func TestTheWriteEvidenceReachesTheResultOfAVerifiedRun(t *testing.T) {
	scripted(t)
	run := func(pkgs []WritePackage, mandatory bool) Claim {
		doc, chain, recs := okArtifact(t)
		o := opts()
		o.HostInteractions = recs
		o.Persistence, o.Attestations, o.PolicyDigest, o.PersistenceRequired = persisted(chain), fakeAtt{}, "sha256:"+strings.Repeat("11", 32), true
		o.WriteEvidence, o.RequireWriteEvidence = pkgs, mandatory
		r := Verify(doc, o)
		c := r.Claims[len(r.Claims)-2]
		require.Equal(t, ClaimWriteEvidence, c.ID)
		return c
	}
	c := run([]WritePackage{ledgerPkg(WriteCreate, "a\n")}, true)
	assert.Equal(t, ClaimEstablished, c.Status)
	assert.True(t, c.Mandatory)
	c = run([]WritePackage{ledgerPkg(WriteCreate, "bad")}, true)
	assert.Equal(t, ReasonWriteEvidenceRefused, c.Reason)
	assert.True(t, c.Mandatory)
	c = run(nil, false)
	assert.Equal(t, ReasonNoWriteEvidence, c.Reason)
	assert.False(t, c.Mandatory)
}
