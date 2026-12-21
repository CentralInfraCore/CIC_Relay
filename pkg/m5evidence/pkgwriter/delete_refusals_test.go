package pkgwriter_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/m5evidence/pkgwriter"
)

// A delete package is written from a closed delete and from nothing less: every document that is parsed must parse, the record of the
// request must be a record, and the trust material must be whole. A refusal writes nothing, and the control without the defect is written.
func TestADeletePackageIsNotWrittenFromMaterialThatIsNotAClosedDelete(t *testing.T) {
	d := newDeleteWorld(t)
	r := d.run([]string{`[{"id":"` + delRes + `","display-name":"vcn-main","state":"TERMINATED"}]`}, []int{delSeqReq + 1}, true, nil)
	dir := func() string { return filepath.Join(t.TempDir(), "p") }

	ok := dir()
	require.NoError(t, pkgwriter.WriteDelete(ok, r.out, r.del, d.material(), nil), "the control")

	noLedger := d.material()
	noLedger.LedgerDir = t.TempDir()
	assert.Error(t, pkgwriter.WriteDelete(dir(), r.out, r.del, noLedger, nil), "no ledger")

	for name, mut := range map[string]func(*pkgwriter.Delete){
		"a Decision that is none":         func(p *pkgwriter.Delete) { p.Input.DecisionRaw = []byte(`x`) },
		"a closing Approval that is none": func(p *pkgwriter.Delete) { p.Close.ApprovalRaw = []byte(`x`) },
		"a closing Decision that is none": func(p *pkgwriter.Delete) { p.Close.DecisionRaw = []byte(`x`) },
		"no closing Decision":             func(p *pkgwriter.Delete) { p.Close.DecisionRaw = nil },
		"no closing Approval":             func(p *pkgwriter.Delete) { p.Close.ApprovalRaw = nil },
		"no Decision":                     func(p *pkgwriter.Delete) { p.Input.DecisionRaw = nil },
	} {
		bad := r.del
		mut(&bad)
		target := dir()
		assert.Error(t, pkgwriter.WriteDelete(target, r.out, bad, d.material(), nil), name)
		_, err := os.Lstat(target)
		assert.True(t, os.IsNotExist(err), "%s: nothing is published", name)
	}
}
