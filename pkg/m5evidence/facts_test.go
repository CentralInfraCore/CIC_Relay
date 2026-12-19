package m5evidence_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/m5evidence"
)

func TestTheFactsAreThoseOfTheVerifiedPackage(t *testing.T) {
	x := newWorld(t)
	out := x.create(e2eName)
	require.Equal(t, controlledwrite.StateCompleted, out.State)
	res, f := m5evidence.VerifyFacts(m5evidence.KindCreate, mapFS(x.createPackage(out)), x.policy())
	require.True(t, res.Accepted)
	require.NotNil(t, f)
	assert.Equal(t, m5evidence.KindCreate, f.Kind)
	assert.Equal(t, out.Record.ApprovalDigest, f.Approval)
	assert.Equal(t, out.Record.DecisionDigest, f.Decision)
	assert.Equal(t, out.Record.RequestBodySHA256, f.RequestBodySHA256)
	assert.Equal(t, out.Record.Status, f.Status)
	assert.Equal(t, e2eTarget, f.Target)
	require.Len(t, f.Ledger, 2)
	assert.Equal(t, "RESERVED", f.Ledger[0].State)
	assert.Equal(t, "COMPLETED", f.Ledger[1].State)
	assert.Equal(t, out.Record.ApprovalDigest, f.Ledger[1].Approval)
	// a refused package has no facts, and an unknown kind is refused
	bad := x.createPackage(out)
	bad["sent_body.bin"] = append(bad["sent_body.bin"], ' ')
	res, f = m5evidence.VerifyFacts(m5evidence.KindCreate, mapFS(bad), x.policy())
	assert.False(t, res.Accepted)
	assert.Nil(t, f)
	res, f = m5evidence.VerifyFacts("delete", mapFS(x.createPackage(out)), x.policy())
	assert.False(t, res.Accepted)
	assert.Nil(t, f)
}

func TestTheFactsOfAResolutionNameTheWriteItClosed(t *testing.T) {
	x := newWorld(t)
	out := x.uncertain(e2eName)
	files, _ := x.resolve(out, "EFFECTED", []byte("the provider says: EFFECTED"))
	res, f := m5evidence.VerifyFacts(m5evidence.KindResolution, mapFS(files), x.policy())
	require.True(t, res.Accepted, "%s %s", res.Code, res.Detail)
	assert.Equal(t, out.Record.ApprovalDigest, f.ResolvesApproval)
	assert.Equal(t, out.Record.DecisionDigest, f.ResolvesDecision)
	assert.NotEqual(t, f.Approval, f.ResolvesApproval, "the resolver's own Approval is another one")
	states := []string{}
	for _, e := range f.Ledger {
		states = append(states, e.State)
	}
	assert.Equal(t, []string{"RESERVED", "UNCERTAIN", "RESOLVED"}, states)
}

// toV1 turns a create package into one of format 1: the manifest says so and the record names the interaction.
func toV1(t *testing.T, files map[string][]byte, interaction any) map[string][]byte {
	out := map[string][]byte{}
	for k, v := range files {
		out[k] = v
	}
	rec := map[string]any{}
	require.NoError(t, json.Unmarshal(files["record.json"], &rec))
	rec["interaction_digest"] = interaction
	out["record.json"] = js(t, rec)
	out["manifest.json"] = js(t, map[string]any{"format": m5evidence.CreateFormatIDv1})
	out["proof.json"] = proof(t, out, [][2]string{{"absence", "absence.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}, {"execute", "execute_result.json"}})
	return out
}

func TestAPackageOfFormat1NamesTheInteractionOfTheSend(t *testing.T) {
	x := newWorld(t)
	out := x.create(e2eName)
	d := "sha256:" + strings.Repeat("ab", 32)
	res, f := m5evidence.VerifyFacts(m5evidence.KindCreate, mapFS(toV1(t, x.createPackage(out), d)), x.policy())
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	assert.Equal(t, d, f.InteractionDigest)
	// format 0 is unchanged and carries none
	_, f0 := m5evidence.VerifyFacts(m5evidence.KindCreate, mapFS(x.createPackage(out)), x.policy())
	assert.Equal(t, "", f0.InteractionDigest)
	// the member belongs to format 1 and only to it, and must be a digest
	f0files := x.createPackage(out)
	rec := map[string]any{}
	require.NoError(t, json.Unmarshal(f0files["record.json"], &rec))
	rec["interaction_digest"] = d
	f0files["record.json"] = js(t, rec)
	f0files["proof.json"] = proof(t, f0files, [][2]string{{"absence", "absence.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}, {"execute", "execute_result.json"}})
	refused(t, m5evidence.VerifyCreate(mapFS(f0files), x.policy()), m5evidence.ReasonEvidenceMalformed)
	for name, bad := range map[string]any{"absent": nil, "not a digest": "x", "upper case": "sha256:" + strings.Repeat("AB", 32), "a number": 7} {
		files := toV1(t, x.createPackage(out), bad)
		if bad == nil {
			rec := map[string]any{}
			require.NoError(t, json.Unmarshal(files["record.json"], &rec))
			delete(rec, "interaction_digest")
			files["record.json"] = js(t, rec)
			files["proof.json"] = proof(t, files, [][2]string{{"absence", "absence.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}, {"execute", "execute_result.json"}})
		}
		refused(t, m5evidence.VerifyCreate(mapFS(files), x.policy()), m5evidence.ReasonEvidenceMalformed)
		_ = name
	}
}
