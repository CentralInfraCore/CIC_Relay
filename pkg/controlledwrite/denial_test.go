package controlledwrite

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/realizationrel"
)

// approvalidCodes reads the closed code spellings from the source of pkg/approvalid, the only place that defines them: every
// string constant whose name starts with Code.
func approvalidCodes(t *testing.T) map[string]string {
	t.Helper()
	src, err := os.ReadFile("../approvalid/approvalid.go")
	require.NoError(t, err)
	f, err := parser.ParseFile(token.NewFileSet(), "approvalid.go", src, 0)
	require.NoError(t, err)
	out := map[string]string{}
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, sp := range gd.Specs {
			vs := sp.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if !strings.HasPrefix(n.Name, "Code") || i >= len(vs.Values) {
					continue
				}
				if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					v, err := strconv.Unquote(lit.Value)
					require.NoError(t, err)
					out[n.Name] = v
				}
			}
		}
	}
	require.GreaterOrEqual(t, len(out), 27, "the source reader must find the closed set")
	return out
}

// TestEveryRealizationCodeMapsLosslessly: the mapping is total over realizationrel.AllCodes (no unmapped code, no stray entry),
// every mapped target is a real approvalid code, no spelling is shared between the two code spaces, and a Denial keeps the
// relation's code verbatim for every one of them, so no code is lost or merged.
func TestEveryRealizationCodeMapsLosslessly(t *testing.T) {
	closed := approvalidCodes(t)
	spellings := map[string]bool{}
	for _, v := range closed {
		spellings[v] = true
	}
	assert.Equal(t, approvalid.CodeCarriedNotPreserved, closed["CodeCarriedNotPreserved"], "the source reader agrees with the compiled constants")

	var unmapped []string
	for _, c := range realizationrel.AllCodes {
		target, ok := requirementOf[c]
		if !ok {
			unmapped = append(unmapped, string(c))
			continue
		}
		if target != "" {
			assert.True(t, spellings[target], "%s maps to %q, which approvalid does not define", c, target)
		}
		assert.False(t, spellings[string(c)], "the relation's code %s collides with an approvalid code", c)
	}
	assert.Empty(t, unmapped, "relation codes with no mapping entry (a new code must be mapped or explicitly unmapped)")
	assert.Equal(t, len(realizationrel.AllCodes), len(requirementOf), "the mapping has an entry that is not a relation code")

	// the Denial keeps the relation's code for every code
	for _, c := range realizationrel.AllCodes {
		d := fromRealization(StageDerivation, &realizationrel.Refusal{Code: c, Detail: "x"})
		assert.Equal(t, c, d.Realization, "the relation's code is kept verbatim")
		assert.Equal(t, requirementOf[c], d.Code)
		if requirementOf[c] != "" {
			assert.Equal(t, requirementOf[c], d.Primary())
		} else {
			assert.Equal(t, string(c), d.Primary())
		}
	}

	// the mapped requirements are exactly the ones the integration gates name, and each of the five gate codes is reachable
	mapped := map[string][]string{}
	for c, target := range requirementOf {
		if target != "" {
			mapped[target] = append(mapped[target], string(c))
		}
	}
	for _, v := range mapped {
		sort.Strings(v)
	}
	assert.Equal(t, map[string][]string{
		approvalid.CodeMeasurementEvidenceInvalid: {string(realizationrel.CodeContractNoEvidence)},
		approvalid.CodeCarriedNotPreserved:        {string(realizationrel.CodeDeriveCarriedNotPres)},
		approvalid.CodeDerivationUnsupported:      {string(realizationrel.CodeDeriveUnrepresentable)},
	}, mapped)

	// the host-envelope codes are not approvalid spellings and not relation spellings
	rel := map[string]bool{}
	for _, c := range realizationrel.AllCodes {
		rel[string(c)] = true
	}
	for _, c := range []string{CodeTargetMismatch, CodeMethodMismatch, CodePathMismatch, CodeHeaderForbidden, CodeIfMatchMissing, CodeIfMatchMismatch, CodeSenderUnavailable} {
		assert.False(t, spellings[c], c)
		assert.False(t, rel[c], c)
	}
}

// TestNonRelationErrorsHaveNoCode: an error that is not a relation refusal is never given a code it does not have.
func TestNonRelationErrorsHaveNoCode(t *testing.T) {
	d := fromRealization(StageDerivation, os.ErrNotExist)
	assert.Empty(t, d.Primary())
	assert.Empty(t, CodeOf(os.ErrNotExist))
	assert.Empty(t, RealizationOf(os.ErrNotExist))
	assert.Empty(t, fromApproval(StageAuthorization, os.ErrNotExist).Primary())
	assert.Empty(t, fromLedger(StageReservation, os.ErrNotExist).Primary())
}
