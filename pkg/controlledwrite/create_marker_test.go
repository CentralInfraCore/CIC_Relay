package controlledwrite_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/realizationrel"
)

// markedInput is a create whose body is derived the way the host derives it when the target pins a correlation path: the desired
// state plus the marker, the digest of the Approval; bodyFor can put another body in its place.
func (cw *createWorld) markedInput(name, tag string, bodyFor func(approvalDigest string, scs *realizationrel.SCS) []byte) controlledwrite.CreateInput {
	t := cw.t
	in := cw.createInput("scope-a", name, tag, nil)
	pa, err := approval.ParseApproval(in.ApprovalRaw)
	require.NoError(t, err)
	ad, err := pa.Payload.Digest()
	require.NoError(t, err)
	scs, err := realizationrel.ParseSCS(in.SCSRaw)
	require.NoError(t, err)
	if bodyFor == nil {
		bodyFor = func(ad string, scs *realizationrel.SCS) []byte {
			m, err := scs.WithCorrelation("opts.marker", ad)
			require.NoError(t, err)
			exp, err := realizationrel.DeriveCreate(cw.a, m)
			require.NoError(t, err)
			return exp.CanonicalBytes
		}
	}
	in.Module.Body = bodyFor(ad, scs)
	return in
}

// A create whose target pins a correlation path sends a body that carries the digest of its own Approval at that path; a body
// without it, or with another digest, is never sent.
func TestACreateCarriesTheDigestOfItsOwnApproval(t *testing.T) {
	cw := newCreateWorld(t)
	cw.ct.CorrelationPath = "opts.marker"
	cw.rebuildCreate(cw.judge)
	out := cw.mustCreate(cw.markedInput("vcn-main", "1", nil))
	require.True(t, out.Succeeded(), "%+v", out)
	require.Len(t, cw.sent, 1)
	assert.Contains(t, string(cw.sent[0].Body), `"marker":"`+out.Record.ApprovalDigest+`"`, "the marker is the Approval's own digest, put in by the host")

	unmarked := cw.markedInput("vcn-b", "2", func(_ string, scs *realizationrel.SCS) []byte {
		exp, err := realizationrel.DeriveCreate(cw.a, scs)
		require.NoError(t, err)
		return exp.CanonicalBytes
	})
	cw.sent = nil
	_, _, err := cw.create(unmarked)
	require.Error(t, err, "a body without the marker")
	other := cw.markedInput("vcn-c", "3", func(_ string, scs *realizationrel.SCS) []byte {
		m, err := scs.WithCorrelation("opts.marker", "sha256:0000000000000000000000000000000000000000000000000000000000000000")
		require.NoError(t, err)
		exp, err := realizationrel.DeriveCreate(cw.a, m)
		require.NoError(t, err)
		return exp.CanonicalBytes
	})
	_, _, err = cw.create(other)
	require.Error(t, err, "a body with another Approval's digest")
	assert.Empty(t, cw.sent, "neither was sent")
	// positive control: the marked one of the same shape still goes
	require.True(t, cw.mustCreate(cw.markedInput("vcn-d", "4", nil)).Succeeded())
}

// Without a pinned correlation path a create is derived as before and carries no marker.
func TestWithoutACorrelationPathNoMarkerIsPut(t *testing.T) {
	cw := newCreateWorld(t)
	out := cw.mustCreate(cw.createInput("scope-a", "vcn-main", "1", nil))
	require.True(t, out.Succeeded())
	assert.NotContains(t, string(cw.sent[0].Body), "marker")
}
