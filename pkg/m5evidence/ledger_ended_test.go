package m5evidence

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// the approval of the create the fixture's ledger binds, the object it binds and its logical target
	endCreateApproval = "sha256:e9b2721b1538d63a307f4cf3153220e789aa3227f702d57468e1bd1da49357a0"
	endObject         = "obj|ocid1.vcn.oc1.eu-frankfurt-1.aaaa"
	endLogical        = "create_vcn|create@ocid1.compartment.oc1..c/prod-vcn"
)

// endedLine is the ENDED entry of a binding, in the form the ledger writes it, with a placeholder chain digest that rechained replaces.
func endedLine(approval, creator, object, logical string, extra string) string {
	return `{"seq":4,"state":"ENDED","approval_digest":"sha256:` + strings.Repeat(approval, 32) + `","decision_digest":"sha256:` + strings.Repeat("dd", 32) +
		`","target":"end|` + creator + `","prev_digest":"sha256:` + strings.Repeat("0", 64) + `","object":"` + object + `","logical":"` + logical +
		`","creator":"` + creator + `","evidence_digest":"sha256:` + strings.Repeat("ee", 32) + `"` + extra + `}`
}

// The offline replay of the ledger takes an ENDED entry as the live ledger does: only for a binding that is held and settled, once, and the same
// logical target is then a new life-cycle. It is read as the ending of the binding, and as one the relay did not make by a delete.
func TestTheReplayTakesTheEndingOfABindingAndNothingTheLedgerCouldNotHaveWritten(t *testing.T) {
	l := boundRun(t)
	ok := endedLine("a1", endCreateApproval, endObject, endLogical, "")
	_, _, rf := parseLedger(rechained(t, []string{l[0], l[1], l[2], ok}))
	require.Nil(t, rf, "the ending of a held binding replays")

	raw := rechained(t, []string{l[0], l[1], l[2], ok})
	bs, _, err := LedgerBindings(raw, 0)
	require.NoError(t, err)
	require.Len(t, bs, 1)
	assert.Equal(t, BindingEnded, bs[0].State)
	assert.True(t, bs[0].EndedExternally)
	assert.Equal(t, uint64(4), bs[0].EndSeq)
	held, _, err := LedgerBindings(raw, 3)
	require.NoError(t, err)
	assert.Equal(t, BindingHeld, held[0].State, "a state later than the entry asked for is never shown")
	assert.False(t, held[0].EndedExternally)

	// the same logical target is created again and bound to another object once it is ended, and not before
	again := strings.NewReplacer("e9b2721b1538d63a307f4cf3153220e789aa3227f702d57468e1bd1da49357a0", "ab"+strings.Repeat("0", 62), "ocid1.vcn.oc1.eu-frankfurt-1.aaaa", "ocid1.vcn.oc1.eu-frankfurt-1.bbbb").Replace
	_, _, rf = parseLedger(rechained(t, []string{l[0], l[1], l[2], ok, again(l[0]), again(l[1]), again(l[2])}))
	assert.Nil(t, rf, "after the ending the logical target is created again")
	_, _, rf = parseLedger(rechained(t, []string{l[0], l[1], l[2], again(l[0])}))
	assert.NotNil(t, rf, "before the ending the target is occupied")

	refuse := map[string][]string{
		"a binding that is not on the ledger":    {l[0], l[1], endedLine("a1", "sha256:"+strings.Repeat("99", 32), endObject, endLogical, "")},
		"another object than the binding's":      {l[0], l[1], l[2], endedLine("a1", endCreateApproval, "obj|ocid1.vcn.oc1.eu-frankfurt-1.cccc", endLogical, "")},
		"another logical target":                 {l[0], l[1], l[2], endedLine("a1", endCreateApproval, endObject, "create_vcn|create@ocid1.compartment.oc1..c/other", "")},
		"a create that is not bound":             {l[0], l[1], endedLine("a1", endCreateApproval, endObject, endLogical, "")},
		"a binding twice":                        {l[0], l[1], l[2], ok, endedLine("a2", endCreateApproval, endObject, endLogical, "")},
		"the approval of the binding itself":     {l[0], l[1], l[2], strings.Replace(ok, strings.Repeat("a1", 32), strings.TrimPrefix(endCreateApproval, "sha256:"), 1)},
		"a delete that holds the logical target": {l[0], l[1], l[2], l[3], endedLine("a1", endCreateApproval, endObject, endLogical, "")},
		"a delete accepted and not closed":       {l[0], l[1], l[2], l[3], l[4], endedLine("a1", endCreateApproval, endObject, endLogical, "")},
		"a status":                               {l[0], l[1], l[2], endedLine("a1", endCreateApproval, endObject, endLogical, `,"status":200`)},
		"a refs member":                          {l[0], l[1], l[2], endedLine("a1", endCreateApproval, endObject, endLogical, `,"refs":"obj|x"`)},
		"a realization member":                   {l[0], l[1], l[2], endedLine("a1", endCreateApproval, endObject, endLogical, `,"realization":"sha256:`+strings.Repeat("cc", 32)+`"`)},
		"no evidence":                            {l[0], l[1], l[2], strings.Replace(ok, `,"evidence_digest":"sha256:`+strings.Repeat("ee", 32)+`"`, "", 1)},
		"a creator that is not a digest":         {l[0], l[1], l[2], strings.Replace(ok, `"creator":"`+endCreateApproval+`"`, `"creator":"x"`, 1)},
		"the creates mark":                       {l[0], l[1], l[2], endedLine("a1", endCreateApproval, endObject, endLogical, `,"creates":true`)},
	}
	for name, lines := range refuse {
		_, _, rf := parseLedger(rechained(t, lines))
		assert.NotNil(t, rf, name)
	}
}
