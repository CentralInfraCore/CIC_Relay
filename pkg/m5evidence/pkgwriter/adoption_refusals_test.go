package pkgwriter_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/m5evidence/pkgwriter"
)

// An adoption package is written only from material that is an adoption: with a trust bundle and a ledger, an Approval and an adoption
// Decision that parse, and a read that is a read of the host. Each refusal writes nothing, and the same material without the defect is written.
func TestAnAdoptionPackageIsNotWrittenFromMaterialThatIsNotOne(t *testing.T) {
	d := newDeleteWorld(t)
	ev := d.read(adoptedItem, delSeqReq-1)
	d.adoptOn(e2eName, delRes, ev, nil)
	good := pkgwriter.AdoptionPackage{Decision: d.adopted.decision, Approval: d.adopted.approval, Evidence: ev, ReadAuthz: []byte(`{}`)}
	dir := func() string { return filepath.Join(t.TempDir(), "p") }

	ok := dir()
	require.NoError(t, pkgwriter.WriteAdoption(ok, good, d.material(), nil), "the control: the same material without a defect is written")
	require.ErrorIs(t, pkgwriter.WriteAdoption(ok, good, d.material(), nil), pkgwriter.ErrExists)

	bare := d.material()
	bare.History = nil
	noLedger := d.material()
	noLedger.LedgerDir = t.TempDir()
	assert.Error(t, pkgwriter.WriteAdoption(dir(), good, bare, nil), "no trust bundle in the history")
	assert.Error(t, pkgwriter.WriteAdoption(dir(), good, noLedger, nil), "no ledger")
	for name, mut := range map[string]func(*pkgwriter.AdoptionPackage){
		"an Approval that is none":             func(p *pkgwriter.AdoptionPackage) { p.Approval = []byte(`x`) },
		"a Decision that is not an adoption":   func(p *pkgwriter.AdoptionPackage) { p.Decision = []byte(`{"kind":"CICCreateDecisionV0"}`) },
		"evidence that is no read of the host": func(p *pkgwriter.AdoptionPackage) { p.Evidence = []byte(`{}`) },
		"no Decision":                          func(p *pkgwriter.AdoptionPackage) { p.Decision = nil },
	} {
		bad := good
		mut(&bad)
		target := dir()
		assert.Error(t, pkgwriter.WriteAdoption(target, bad, d.material(), nil), name)
		_, err := os.Lstat(target)
		assert.True(t, os.IsNotExist(err), "%s: nothing is published", name)
	}
}
