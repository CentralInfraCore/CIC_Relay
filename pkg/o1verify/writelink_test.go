package o1verify

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
)

func dg(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// factsFor scripts the facts reader: a package's facts are the ones registered under the first line of its ledger.log.
func factsFor(t *testing.T, by map[string]*m5evidence.Facts) {
	saved := writeFacts
	t.Cleanup(func() { writeFacts = saved })
	writeFacts = func(_ string, f fs.FS, _ m5evidence.Policy) (m5evidence.Result, *m5evidence.Facts) {
		b, _ := fs.ReadFile(f, "ledger.log")
		fa, ok := by[strings.TrimSpace(string(b))]
		if !ok {
			return m5evidence.Result{Code: "REFUSED_BY_SCRIPT"}, nil
		}
		return m5evidence.Result{Accepted: true}, fa
	}
}

func pk(kind, key string) WritePackage {
	return WritePackage{Kind: kind, FS: fstest.MapFS{"ledger.log": &fstest.MapFile{Data: []byte(key + "\n")}}}
}

func upd(a, d string, ledger ...m5evidence.LedgerFact) *m5evidence.Facts {
	return &m5evidence.Facts{Kind: m5evidence.KindUpdate, Approval: a, Decision: d, RequestBodySHA256: dg("b"), Status: 200, Ledger: ledger}
}

func allowed(a, d string) writeInteraction {
	return writeInteraction{approval: a, decision: d, outcome: "allowed", requestBody: dg("b"), status: "200", recordDigest: dg("e")}
}

func TestEveryWriteOfTheRunIsTiedToItsPackageAndBack(t *testing.T) {
	a1, d1, a2, d2 := dg("1"), dg("2"), dg("3"), dg("4")
	factsFor(t, map[string]*m5evidence.Facts{"u1": upd(a1, d1), "u2": upd(a2, d2)})
	both := []WritePackage{pk(WriteUpdate, "u1"), pk(WriteUpdate, "u2")}
	links := []writeInteraction{allowed(a1, d1), allowed(a2, d2)}
	ok := judgeLink(both, links)
	assert.Empty(t, ok.reason)
	assert.Contains(t, ok.basis, "ledger_completeness=not_claimed")

	cases := map[string]struct {
		pkgs   []WritePackage
		links  []writeInteraction
		reason string
	}{
		"a package left out":               {both[:1], links, ReasonWriteNotCovered},
		"a package from another run":       {both, links[:1], ReasonWritePackageNotInRun},
		"no write link in the artifact":    {both, nil, ReasonNoWriteInteraction},
		"a package of another Decision":    {both, []writeInteraction{allowed(a1, d2), allowed(a2, d2)}, ReasonWritePackageMismatch},
		"another request digest":           {both, []writeInteraction{{approval: a1, decision: d1, outcome: "allowed", requestBody: dg("c"), status: "200"}, links[1]}, ReasonWritePackageMismatch},
		"another answer":                   {both, []writeInteraction{{approval: a1, decision: d1, outcome: "allowed", requestBody: dg("b"), status: "500"}, links[1]}, ReasonWritePackageMismatch},
		"one Approval in two interactions": {both, []writeInteraction{links[0], links[0]}, ReasonWriteApprovalReused},
		"one package supplied twice":       {[]WritePackage{both[0], both[0]}, links[:1], ReasonWriteApprovalReused},
		"a refused package":                {[]WritePackage{pk(WriteUpdate, "nope")}, links, ReasonWriteEvidenceRefused},
	}
	for name, c := range cases {
		got := judgeLink(c.pkgs, c.links)
		assert.Equal(t, c.reason, got.reason, name)
	}
	assert.Equal(t, ReasonNoWriteEvidence, judgeLink(nil, links).reason)
	assert.Contains(t, ok.basis, "interaction_digest=not_bound:"+a1, "a package of format 0 does not name the interaction")
	assert.Contains(t, ok.basis, "interaction_digest=not_bound:"+a2)
}

func TestAPackageOfFormat1MustNameTheInteractionOfThisRun(t *testing.T) {
	a, d := dg("1"), dg("2")
	f := upd(a, d)
	f.InteractionDigest = dg("e")
	factsFor(t, map[string]*m5evidence.Facts{"u": f})
	pkgs := []WritePackage{pk(WriteUpdate, "u")}
	got := judgeLink(pkgs, []writeInteraction{allowed(a, d)})
	assert.Empty(t, got.reason)
	for _, b := range got.basis {
		assert.NotContains(t, b, "not_bound")
	}
	other := allowed(a, d)
	other.recordDigest = dg("f")
	got = judgeLink(pkgs, []writeInteraction{other})
	assert.Equal(t, ReasonWritePackageMismatch, got.reason, "the package names another send of the same Approval")
	assert.Contains(t, got.basis, "interaction_digest=differs")
}

func TestARefusalBeforeSendAndAFailureAreRepresentedAndTiedToTheirLedgerEntries(t *testing.T) {
	a1, d1, a2, d2, a3, d3 := dg("1"), dg("2"), dg("3"), dg("4"), dg("5"), dg("6")
	ledger := []m5evidence.LedgerFact{
		{Seq: 1, State: "RESERVED", Approval: a2, Decision: d2}, {Seq: 2, State: "REFUSED", Approval: a2, Decision: d2, Evidence: dg("e")},
		{Seq: 3, State: "RESERVED", Approval: a3, Decision: d3}, {Seq: 4, State: "UNCERTAIN", Approval: a3, Decision: d3},
	}
	res := &m5evidence.Facts{Kind: m5evidence.KindResolution, Approval: dg("7"), Decision: dg("8"), ResolvesApproval: a3, ResolvesDecision: d3, Ledger: ledger}
	factsFor(t, map[string]*m5evidence.Facts{"u1": upd(a1, d1, ledger...), "r": res})
	pkgs := []WritePackage{pk(WriteUpdate, "u1"), pk(WriteResolution, "r")}
	links := []writeInteraction{allowed(a1, d1),
		{approval: a2, decision: d2, outcome: "denied", recordDigest: dg("e")},
		{approval: a3, decision: d3, outcome: "failed", recordDigest: dg("f")}}
	assert.Empty(t, judgeLink(pkgs, links).reason)

	wrongRecord := append([]writeInteraction{}, links...)
	wrongRecord[1].recordDigest = dg("9")
	assert.Equal(t, ReasonWriteNotCovered, judgeLink(pkgs, wrongRecord).reason, "the REFUSED entry holds another interaction's digest")
	wrongDecision := append([]writeInteraction{}, links...)
	wrongDecision[1].decision = d1
	assert.Equal(t, ReasonWriteNotCovered, judgeLink(pkgs, wrongDecision).reason)
	// a resolution of a write the run did not make or whose Decision it names otherwise
	assert.Equal(t, ReasonWritePackageNotInRun, judgeLink(pkgs, links[:2]).reason)
	other := append([]writeInteraction{}, links...)
	other[2].outcome = "allowed"
	assert.NotEmpty(t, judgeLink(pkgs, other).reason, "a resolution closes only a failed interaction")
	res.ResolvesDecision = d1
	assert.Equal(t, ReasonWritePackageNotInRun, judgeLink(pkgs, links).reason)
	res.ResolvesDecision = d3
	// a failure with no UNCERTAIN or RESOLVED entry anywhere
	noEntry := &m5evidence.Facts{Kind: m5evidence.KindUpdate, Approval: a1, Decision: d1, RequestBodySHA256: dg("b"), Status: 200}
	factsFor(t, map[string]*m5evidence.Facts{"u1": noEntry})
	assert.Equal(t, ReasonWriteNotCovered, judgeLink([]WritePackage{pk(WriteUpdate, "u1")}, []writeInteraction{allowed(a1, d1), links[2]}).reason)
	// an interaction of an outcome the host does not write
	assert.Equal(t, ReasonWriteNotCovered, judgeLink([]WritePackage{pk(WriteUpdate, "u1")}, []writeInteraction{{approval: a1, decision: d1, outcome: "maybe"}}).reason)
}

func TestTheLinkIsCollectedOncePerListAndPosition(t *testing.T) {
	recs := []map[string]any{{"decision": "allowed", "status": "200", "request_body_sha256": dg("b"),
		"intent": map[string]any{"approval_digest": dg("1"), "decision_digest": dg("2")}}, {"decision": "allowed"}}
	got := appendWriteLinks(nil, "L", recs, []string{dg("x"), dg("y")})
	require.Len(t, got, 1)
	assert.Equal(t, writeInteraction{list: "L", index: "0", approval: dg("1"), decision: dg("2"), outcome: "allowed", requestBody: dg("b"), status: "200", recordDigest: dg("x")}, got[0])
	assert.Len(t, appendWriteLinks(got, "L", recs, []string{dg("x"), dg("y")}), 1, "a list referenced by two steps counts once")
	assert.Len(t, appendWriteLinks(got, "M", recs, []string{dg("x"), dg("y")}), 2)
	assert.Equal(t, "0", itoa(0))
	assert.Equal(t, "1204", itoa(1204))
}

func TestTheRecordDigestOfALinkedInteractionIsTheHostsOwn(t *testing.T) {
	a, d := dg("1"), dg("2")
	code, sig := "POLICY_TARGET", "2026-12-18T10:00:00Z"
	rec := hostsign.Record{InteractionID: "i-1", Seq: 0, Decision: "denied", Code: &code, Method: "PUT", Host: "h", PathSHA256: dg("3"),
		PolicyDigest: dg("4"), ProfileDigest: dg("5"), SigningProfileDigest: dg("6"), SignedAt: &sig, RecordVersion: hostsign.RecordFormQuery, QuerySHA256: ptr(dg("7")),
		Intent: hostsign.RecordIntent{Operation: "op", ResourceID: "r", BindingDigest: dg("8"), ApprovalDigest: &a, DecisionDigest: &d}}
	want, err := hostsign.RecordDigest(rec)
	require.NoError(t, err)
	raw, err := json.Marshal(rec)
	require.NoError(t, err)
	m, err := decode(raw)
	require.NoError(t, err)
	_, per, err := interactionDigests([]map[string]any{m})
	require.NoError(t, err)
	assert.Equal(t, want, per[0], "the REFUSED ledger entry holds this digest, so the verifier must compute the same one")
	links := appendWriteLinks(nil, "L", []map[string]any{m}, per)
	require.Len(t, links, 1)
	assert.Equal(t, writeInteraction{list: "L", index: "0", approval: a, decision: d, outcome: "denied", recordDigest: want}, links[0])
}

func TestTheLinkClaimIsEstablishedOnlyWithTheChainItReads(t *testing.T) {
	linkOf := func(verdict string, write, link writeOutcome) Claim {
		list := claims(verdict, []int{1}, observationOrigin{}, inputComposition{}, schemaAdmission{}, materialOutcome{}, false, write, link, true)
		require.Equal(t, ClaimWriteLink, list[len(list)-1].ID)
		return list[len(list)-1]
	}
	ok := writeOutcome{supplied: true, basis: []string{"b"}}
	c := linkOf(VerdictVerified, ok, ok)
	assert.Equal(t, ClaimEstablished, c.Status)
	assert.True(t, c.Mandatory)
	forked := writeOutcome{supplied: true, reason: ReasonWriteLedgerFork}
	c = linkOf(VerdictVerified, forked, ok)
	assert.Equal(t, ClaimNotEstablished, c.Status, "tied packages of a forked ledger are not established")
	assert.Equal(t, ReasonWriteLedgerFork, c.Reason)
	c = linkOf(VerdictVerified, ok, writeOutcome{supplied: true, reason: ReasonWriteNotCovered, basis: []string{"approval=x"}})
	assert.Equal(t, ReasonWriteNotCovered, c.Reason)
	assert.Equal(t, []string{"approval=x"}, c.Basis)
	assert.Equal(t, ReasonEvidenceNotVerified, linkOf(VerdictNotVerified, ok, ok).Reason)
	assert.Equal(t, ReasonNoWriteEvidence, linkOf(VerdictVerified, writeOutcome{}, writeOutcome{}).Reason)
}

func TestTheFullAcceptanceDoesNotTakeAWriteBoundByFieldsOnly(t *testing.T) {
	a, d := dg("1"), dg("2")
	f := upd(a, d)
	factsFor(t, map[string]*m5evidence.Facts{"u": f})
	pkgs, links := []WritePackage{pk(WriteUpdate, "u")}, []writeInteraction{allowed(a, d)}
	assert.Empty(t, judgeLinkMode(pkgs, links, false).reason, "advisory: the basis says which writes are not bound")
	strict := judgeLinkMode(pkgs, links, true)
	assert.Equal(t, ReasonWriteInteractionNotBound, strict.reason)
	assert.Equal(t, []string{"approval=" + a, "format=0"}, strict.basis)
	f.InteractionDigest = dg("e")
	assert.Empty(t, judgeLinkMode(pkgs, links, true).reason, "a package that names the interaction passes")
}

// A write whose answer the controller lost is covered by the package of its resolution: the facts of the package name the host's record
// of the request, its body and its answer, and they are compared with the interaction of the artifact like those of any other write.
func TestAResolvedWritePackageCoversTheAllowedInteractionItRestsOn(t *testing.T) {
	a, d := dg("1"), dg("2")
	wr := func(held bool) *m5evidence.Facts {
		return &m5evidence.Facts{Kind: m5evidence.KindWriteResolution, Approval: a, Decision: d, RequestBodySHA256: dg("b"), Status: 200, InteractionDigest: dg("e"), Held: held}
	}
	factsFor(t, map[string]*m5evidence.Facts{"w": wr(false), "h": wr(true)})
	links := []writeInteraction{allowed(a, d)}
	assert.Empty(t, judgeLinkMode([]WritePackage{pk(WriteWriteResolution, "w")}, links, true).reason)
	for name, l := range map[string]writeInteraction{
		"another record of the request": {approval: a, decision: d, outcome: "allowed", requestBody: dg("b"), status: "200", recordDigest: dg("f")},
		"another body":                  {approval: a, decision: d, outcome: "allowed", requestBody: dg("c"), status: "200", recordDigest: dg("e")},
		"another answer":                {approval: a, decision: d, outcome: "allowed", requestBody: dg("b"), status: "409", recordDigest: dg("e")},
	} {
		assert.Equal(t, ReasonWritePackageMismatch, judgeLinkMode([]WritePackage{pk(WriteWriteResolution, "w")}, []writeInteraction{l}, true).reason, name)
	}
	// an accepted update that is still held is evidence of the hold, not of completion: the full acceptance does not take it
	assert.Empty(t, judgeLinkMode([]WritePackage{pk(WriteWriteResolution, "h")}, links, false).reason)
	assert.Equal(t, ReasonWriteStillHeld, judgeLinkMode([]WritePackage{pk(WriteWriteResolution, "h")}, links, true).reason)
	assert.Equal(t, ReasonWriteNotCovered, judgeLinkMode([]WritePackage{pk(WriteWriteResolution, "w")}, []writeInteraction{allowed(a, d), allowed(dg("5"), d)}, true).reason, "a write of the run no package covers")
	_, known := writeVerifiers[WriteDelete]
	assert.True(t, known, "the delete package is a kind of the write chain")
	_, known = writeVerifiers[WriteWriteResolution]
	assert.True(t, known)
}
