package main

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
)

// An operator document must name every member of its shape and no other, with nothing after it.
func TestAnOperatorDocumentMustNameEveryMemberAndNothingElse(t *testing.T) {
	type shape struct {
		A string `json:"a"`
		B int    `json:"b"`
	}
	var s shape
	assert.NoError(t, decodeAllMembers([]byte(`{"a":"x","b":1}`), &s))
	assert.Equal(t, shape{A: "x", B: 1}, s)
	for name, doc := range map[string]string{
		"a member short":   `{"a":"x"}`,
		"an unknown one":   `{"a":"x","b":1,"c":2}`,
		"trailing data":    `{"a":"x","b":1} {"a":"y","b":2}`,
		"not an object":    `[1]`,
		"a wrong type":     `{"a":1,"b":1}`,
		"nothing at all":   ``,
		"trailing garbage": `{"a":"x","b":1} nope`,
	} {
		var t2 shape
		assert.Error(t, decodeAllMembers([]byte(doc), &t2), name)
	}
}

// A package is published only from the admitted trust bundle: without one, a write's package gives a report that says so.
func TestAPackageIsNotPublishedWithoutTheAdmittedTrustBundle(t *testing.T) {
	_, d := requestedDelete(t)
	wf := controlledWriteFiles
	saved := admittedApprovalTrust
	t.Cleanup(func() { admittedApprovalTrust = saved })
	admittedApprovalTrust = nil
	rep := wf.publishPackage(m5evidence.KindCreate, d.approvalDigest, func(string, pkgwriter.Material, pkgwriter.Verifier) error { return nil })
	require.NotNil(t, rep)
	assert.False(t, rep.Written)
	assert.Contains(t, rep.Error, "no admitted trust bundle")
	assert.Nil(t, (*writeFiles)(nil).publishPackage(m5evidence.KindCreate, d.approvalDigest, nil))
	assert.Nil(t, (&writeFiles{}).publishPackage(m5evidence.KindCreate, d.approvalDigest, nil))
}

// An uncertain delete is resolved only for the attempt that is uncertain and of the Decision the resolution names: a delete the provider
// accepted by its own answer has nothing to resolve.
func TestAResolutionOfADeleteThatIsNotUncertainIsRefused(t *testing.T) {
	e, d := requestedDelete(t)
	recs := engineRecords(t)
	rec := recs[len(recs)-1]
	st := 202
	acc := rec
	acc.Status = &st
	prev := hostWriteRecord
	digest, err := hostsign.RecordDigest(acc)
	require.NoError(t, err)
	hostWriteRecord = func(dg string) (hostsign.Record, bool) {
		if dg == digest {
			return acc, true
		}
		return prev(dg)
	}
	t.Cleanup(func() { hostWriteRecord = prev })
	code, out := e.post("/v1/controlled-write/resolve", e.resolveDeleteBody(t, d, "EFFECTED", acc, "x"))
	assert.Equal(t, http.StatusConflict, code, "%v", out)
	assert.Equal(t, "ATTEMPT_EVIDENCE_MISSING", errCode(out))
	st2, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, "REQUESTED", string(st2))
}
