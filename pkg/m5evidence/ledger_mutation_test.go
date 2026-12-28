package m5evidence

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalid"
)

// lv is one ledger line under construction: its members without seq and prev_digest, which the chain adds. A nil value drops the member.
type lv map[string]any

// ent is a ledger line of state for the approval ldg(ap), its Decision ldg("d"+ap) and target, with the members kv (key, value pairs).
func ent(state, ap, target string, kv ...any) lv {
	m := lv{"state": state, "approval_digest": ldg(ap), "decision_digest": ldg("d" + ap), "target": target}
	return m.with(kv...)
}

// with is a copy of l with the members kv set (a nil value drops the member).
func (l lv) with(kv ...any) lv {
	out := lv{}
	for k, v := range l {
		out[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(out, kv[i].(string))
		} else {
			out[kv[i].(string)] = kv[i+1]
		}
	}
	return out
}

// replay chains the lines into a ledger whose hash chain is intact and reads it back.
func replay(t *testing.T, lines ...lv) *refusal {
	t.Helper()
	raw := make([]string, len(lines))
	for i, l := range lines {
		m := map[string]any{"seq": 0, "prev_digest": genesisDigest}
		for k, v := range l {
			m[k] = v
		}
		b, err := json.Marshal(m)
		require.NoError(t, err)
		raw[i] = string(b)
	}
	_, _, rf := parseLedger(rechained(t, raw))
	return rf
}

// replays fails the test unless the ledger of the lines is read.
func replays(t *testing.T, why string, lines ...lv) {
	t.Helper()
	rf := replay(t, lines...)
	if rf != nil {
		require.Failf(t, "refused", "%s: %s %s", why, rf.code, rf.detail)
	}
}

// refusedFor fails the test unless the ledger of the lines is refused with code, for the reason detail names.
func refusedFor(t *testing.T, code, detail string, lines ...lv) {
	t.Helper()
	rf := replay(t, lines...)
	require.NotNil(t, rf, "expected %s (%s)", code, detail)
	assert.Equal(t, code, rf.code, rf.detail)
	assert.Contains(t, rf.detail, detail)
}

// the digests and names of the ledger scenarios below
var (
	evDig = ldg("e1") // the digest of an evidence record
	realA = ldg("f1") // a realization context
	realB = ldg("f2") // another realization context
)

// parentBound is a create (approval a1) that took effect on create|p and is bound to obj|p under realA.
func parentBound() []lv {
	return []lv{
		ent("RESERVED", "a1", "create|p", "creates", true),
		ent("COMPLETED", "a1", "create|p", "status", 201),
		ent("BOUND", "a1", "create|p", "object", "obj|p", "evidence_digest", evDig, "realization", realA),
	}
}

// childOf is the reservation of a create (approval b2) on create|c that depends on refs under realization.
func childOf(refs, realization string) lv {
	return ent("RESERVED", "b2", "create|c", "creates", true, "refs", refs, "realization", realization)
}

// deleteParent is the reservation of the delete (approval c3) of obj|p, naming its create.
func deleteParent() lv {
	return ent("RESERVED", "c3", "delete|p", "object", "obj|p", "deletes", true, "logical", "create|p", "creator", ldg("a1"))
}

// adoption is an ADOPTED entry (approval a5) of object under the logical target create|a.
func adoption(object string, kv ...any) lv {
	return ent("ADOPTED", "a5", "adopt|a", append([]any{"object", object, "logical", "create|a", "evidence_digest", evDig}, kv...)...)
}

// closing are the digests a RESOLVED or RELEASED entry carries, with the closing approval ldg(resolver).
func closing(resolver string) []any {
	return []any{"evidence_digest", evDig, "resolution_digest", ldg("e2"), "resolver_approval_digest", ldg(resolver)}
}

func cat(parts ...[]lv) []lv {
	var out []lv
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// The parent list of a create is a list of distinct object lock keys separated by single spaces; anything else is not a parent list.
func TestTheLedgerReadsTheParentsOfACreateAsDistinctObjectKeys(t *testing.T) {
	replays(t, "a create that refers to its bound parent", cat(parentBound(), []lv{childOf("obj|p", realA)})...)
	const why = "refs belong to a RESERVED create"
	refusedFor(t, approvalid.CodeLedgerCorrupt, why, cat(parentBound(), []lv{childOf("x|p", realA)})...)
	refusedFor(t, approvalid.CodeLedgerCorrupt, why, cat(parentBound(), []lv{childOf("obj|", realA)})...)
	refusedFor(t, approvalid.CodeLedgerCorrupt, why, cat(parentBound(), []lv{childOf("obj|p obj|p", realA)})...)
}

// A refusal carries no status, so a refusal with a status is refused. (How a negative status is read is left open: refusing it may be
// the right behaviour, so no test pins the current one.)
func TestTheLedgerRefusesARefusalWithAStatus(t *testing.T) {
	upd := ent("RESERVED", "a1", "update|1", "object", "obj|1")
	refused := ent("REFUSED", "a1", "update|1", "reason", "DENIED", "evidence_digest", evDig)
	replays(t, "a refusal without a status", upd, refused)
	refusedFor(t, approvalid.CodeLedgerCorrupt, "a refusal needs exactly a code", upd, refused.with("status", 500))
}

// A delete of an object a create depends on is refused while that create is reserved, unresolved or realised, and allowed once the create
// was refused.
func TestADeleteOfAParentIsRefusedWhileItsDependentCreateHoldsItsTarget(t *testing.T) {
	const why = "the delete removes an object that the create"
	child := childOf("obj|p", realA)
	refusedFor(t, approvalid.CodeLedgerCorrupt, why, cat(parentBound(), []lv{child, deleteParent()})...)
	refusedFor(t, approvalid.CodeLedgerCorrupt, why, cat(parentBound(), []lv{child, ent("UNCERTAIN", "b2", "create|c"), deleteParent()})...)
	refusedFor(t, approvalid.CodeLedgerCorrupt, why, cat(parentBound(), []lv{child, ent("COMPLETED", "b2", "create|c", "status", 201), deleteParent()})...)
	replays(t, "the dependent create was refused", cat(parentBound(), []lv{child,
		ent("REFUSED", "b2", "create|c", "reason", "DENIED", "evidence_digest", evDig), deleteParent()})...)
	replays(t, "no create depends on the parent", cat(parentBound(), []lv{deleteParent()})...)
	// a delete of another object than the parent is not held by the create that depends on the parent
	replays(t, "a delete of an object no create depends on", cat(parentBound(), []lv{child,
		ent("RESERVED", "c3", "delete|x", "object", "obj|x", "deletes", true, "logical", "create|x")})...)
	// an adoption that recorded the object as its parent holds it as well, while it is adopted
	refusedFor(t, approvalid.CodeLedgerCorrupt, why, cat(parentBound(), []lv{adoption("obj|a", "refs", "obj|p", "realization", realA), deleteParent()})...)
	// an update of the parent is not a delete: it is allowed while the create depends on it
	replays(t, "an update of a parent", cat(parentBound(), []lv{child, ent("RESERVED", "e4", "update|p", "object", "obj|p")})...)
}

// A line that is not a JSON object, or that carries a member the ledger never writes, is a corrupt ledger.
func TestTheLedgerRefusesALineItCannotRead(t *testing.T) {
	_, _, rf := parseLedger([]byte("[]\n"))
	require.NotNil(t, rf)
	assert.Equal(t, approvalid.CodeLedgerCorrupt, rf.code)
	assert.Contains(t, rf.detail, "entry 1: not a JSON object")
	upd := ent("RESERVED", "a1", "update|1", "object", "obj|1")
	replays(t, "the update", upd)
	refusedFor(t, approvalid.CodeLedgerCorrupt, `unknown member "claimed"`, upd.with("claimed", "x"))
	refusedFor(t, approvalid.CodeLedgerCorrupt, "deletes is present but not true", upd.with("deletes", false))
	refusedFor(t, approvalid.CodeLedgerCorrupt, "creates is present but not true", ent("RESERVED", "a1", "create|1", "creates", false))
}

// An ADOPTED entry names exactly its object, its logical target and its evidence.
func TestAnAdoptedEntryNamesExactlyItsObjectLogicalTargetAndEvidence(t *testing.T) {
	ad := adoption("obj|a")
	replays(t, "the adoption", ad)
	const why = "an ADOPTED entry names exactly"
	for name, bad := range map[string]lv{
		"no object":      ad.with("object", nil),
		"no logical":     ad.with("logical", nil),
		"a create mark":  ad.with("creates", true),
		"a delete mark":  ad.with("deletes", true),
		"a creator":      ad.with("creator", ldg("a1")),
		"no evidence":    ad.with("evidence_digest", nil),
		"an etag":        ad.with("etag", "e"),
		"a reason":       ad.with("reason", "R"),
		"a bad evidence": ad.with("evidence_digest", "sha256:x"),
	} {
		t.Run(name, func(t *testing.T) { refusedFor(t, approvalid.CodeLedgerCorrupt, why, bad) })
	}
}

// A BOUND entry names exactly its object and the digest of its evidence.
func TestABoundEntryNamesExactlyItsObjectAndEvidence(t *testing.T) {
	p := parentBound()
	replays(t, "the binding", p...)
	b := p[2]
	const why = "a BOUND entry names exactly"
	for name, bad := range map[string]lv{
		"no object":     b.with("object", nil),
		"a logical":     b.with("logical", "create|p"),
		"a create mark": b.with("creates", true),
		"a delete mark": b.with("deletes", true),
		"a creator":     b.with("creator", ldg("a1")),
		"no evidence":   b.with("evidence_digest", nil),
		"an etag":       b.with("etag", "e"),
		"a reason":      b.with("reason", "R"),
	} {
		t.Run(name, func(t *testing.T) { refusedFor(t, approvalid.CodeLedgerCorrupt, why, p[0], p[1], bad) })
	}
}

// The resolution members belong to RESOLVED (and RELEASED) only, the object and delete marks to RESERVED (and the bindings) only.
func TestACompletionCarriesNoResolutionAndNoMarks(t *testing.T) {
	upd := ent("RESERVED", "a1", "update|1")
	done := ent("COMPLETED", "a1", "update|1", "status", 200)
	replays(t, "the completion", upd, done)
	for name, bad := range map[string]lv{
		"an outcome":         done.with("outcome", "EFFECTED"),
		"a resolution":       done.with("resolution_digest", ldg("e2")),
		"a resolver":         done.with("resolver_approval_digest", ldg("e3")),
		"evidence":           done.with("evidence_digest", evDig),
		"malformed evidence": done.with("evidence_digest", "x"),
	} {
		t.Run(name, func(t *testing.T) {
			refusedFor(t, approvalid.CodeLedgerCorrupt, "resolution members on a state that is not RESOLVED", upd, bad)
		})
	}
	for name, bad := range map[string]lv{
		"a create mark": done.with("creates", true),
		"an object":     done.with("object", "obj|1"),
		"a delete mark": done.with("deletes", true),
		"a logical":     done.with("logical", "create|1"),
		"a creator":     done.with("creator", ldg("a1")),
	} {
		t.Run(name, func(t *testing.T) {
			refusedFor(t, approvalid.CodeLedgerCorrupt, "the creates, object and delete marks are only for RESERVED", upd, bad)
		})
	}
}

// A realization is a digest, and only a binding, an adoption or a create with parents carries one; a create or an adoption with parents
// must carry one.
func TestARealizationBelongsToABindingAnAdoptionOrACreateWithParents(t *testing.T) {
	p := parentBound()
	replays(t, "an adoption with parents and its realization", cat(p, []lv{adoption("obj|a", "refs", "obj|p", "realization", realA)})...)
	replays(t, "an adoption without parents, with a realization", adoption("obj|a", "realization", realA))
	const why = "a realization is a digest of a BOUND or ADOPTED entry or of a create with refs"
	for name, lines := range map[string][]lv{
		"a binding with a malformed realization":          {p[0], p[1], p[2].with("realization", "sha256:x")},
		"a completion with a realization":                 {p[0], p[1].with("realization", realA)},
		"an update with parents and a realization":        cat(p, []lv{ent("RESERVED", "e4", "update|p", "object", "obj|q", "refs", "obj|p", "realization", realA)}),
		"a create without parents, with a realization":    {ent("RESERVED", "b2", "create|c", "creates", true, "realization", realA)},
		"a create with parents, without a realization":    cat(p, []lv{childOf("obj|p", realA).with("realization", nil)}),
		"an adoption with parents, without a realization": cat(p, []lv{adoption("obj|a", "refs", "obj|p")}),
	} {
		t.Run(name, func(t *testing.T) { refusedFor(t, approvalid.CodeLedgerCorrupt, why, lines...) })
	}
	// refs on a binding are not a parent list
	refusedFor(t, approvalid.CodeLedgerCorrupt, "refs belong to a RESERVED create", p[0], p[1], p[2].with("refs", "obj|q"))
}

// The marks of a reservation are consistent: a delete names its object and logical target and is no create; an update names no logical
// target or creator; a create names no object.
func TestTheMarksOfAReservationAreConsistent(t *testing.T) {
	del := ent("RESERVED", "c3", "delete|x", "object", "obj|x", "deletes", true, "logical", "create|x")
	upd := ent("RESERVED", "e4", "update|x", "object", "obj|x")
	replays(t, "a delete without a creator", del)
	replays(t, "an update", upd)
	const why = "the object and delete marks are inconsistent"
	for name, bad := range map[string]lv{
		"a delete without its object":  del.with("object", nil),
		"a delete without its logical": del.with("logical", nil),
		"a delete that creates":        del.with("creates", true),
		"an update with a logical":     upd.with("logical", "create|x"),
		"an update with a creator":     upd.with("creator", ldg("a1")),
		"a create with an object":      ent("RESERVED", "b2", "create|x", "creates", true, "object", "obj|x"),
	} {
		t.Run(name, func(t *testing.T) { refusedFor(t, approvalid.CodeLedgerCorrupt, why, bad) })
	}
}

// An object is held by the write that reserved it until the write ends: while it runs, while it is UNCERTAIN, and after a resolution that
// says it took effect; a completion, a refusal and a resolution that says it did not take effect free it.
func TestAnObjectIsHeldByTheWriteThatReservedItUntilItEnds(t *testing.T) {
	first := ent("RESERVED", "a1", "update|1", "object", "obj|x")
	second := ent("RESERVED", "b2", "update|2", "object", "obj|x")
	unc := ent("UNCERTAIN", "a1", "update|1")
	const why = "the object is reserved while another write holds it"
	refusedFor(t, approvalid.CodeLedgerCorrupt, why, first, second)
	replays(t, "after the completion", first, ent("COMPLETED", "a1", "update|1", "status", 200), second)
	replays(t, "after the refusal", first, ent("REFUSED", "a1", "update|1", "reason", "DENIED", "evidence_digest", evDig), second)
	refusedFor(t, approvalid.CodeLedgerCorrupt, why, first, unc, second)
	replays(t, "after a resolution that it did not take effect", first, unc,
		ent("RESOLVED", "a1", "update|1", append([]any{"outcome", "NOT_EFFECTED"}, closing("e7")...)...), second)
	refusedFor(t, approvalid.CodeLedgerCorrupt, why, first, unc,
		ent("RESOLVED", "a1", "update|1", append([]any{"outcome", "EFFECTED"}, closing("e7")...)...), second)
	// a refused write is no longer reserved
	refusedFor(t, approvalid.CodeLedgerCorrupt, "a transition for an approval that is not reserved", first,
		ent("REFUSED", "a1", "update|1", "reason", "DENIED", "evidence_digest", evDig), ent("COMPLETED", "a1", "update|1", "status", 200))
}

// The parents of a create or of an adoption are bound, under the same realization, and settled.
func TestTheParentsOfACreateOrAnAdoptionAreBoundUnderItsRealizationAndSettled(t *testing.T) {
	p := parentBound()
	busy := ent("RESERVED", "e4", "update|p", "object", "obj|p")
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the create refers to a parent object that is not bound", cat(p, []lv{childOf("obj|q", realA)})...)
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the create refers to a parent object bound under another realization", cat(p, []lv{childOf("obj|p", realB)})...)
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the create refers to a parent object that is not settled", cat(p, []lv{busy, childOf("obj|p", realA)})...)
	ad := func(refs, realization string) lv { return adoption("obj|a", "refs", refs, "realization", realization) }
	replays(t, "the adoption of a child", cat(p, []lv{ad("obj|p", realA)})...)
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the adoption refers to a parent object that is not bound", cat(p, []lv{ad("obj|q", realA)})...)
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the adoption refers to a parent object bound under another realization", cat(p, []lv{ad("obj|p", realB)})...)
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the adoption refers to a parent object that is not settled", cat(p, []lv{busy, ad("obj|p", realA)})...)
	// an adopted object is a parent like a created one, under the adoption's realization
	replays(t, "a create under an adopted parent", adoption("obj|a", "realization", realA), childOf("obj|a", realA))
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the create refers to a parent object bound under another realization",
		adoption("obj|a", "realization", realA), childOf("obj|a", realB))
	// an update of a bound object is no delete of it
	replays(t, "an update of a bound object", cat(p, []lv{ent("RESERVED", "e4", "update|p", "object", "obj|p")})...)
}

// A delete's logical target is neither reserved nor blocked, it is occupied by the create the delete names, and the object is bound by
// the create or adoption the delete names, as that binding names it.
func TestADeleteNamesTheWriteThatHoldsItsLogicalTargetAndObject(t *testing.T) {
	q := ent("RESERVED", "a1", "create|q", "creates", true)
	del := ent("RESERVED", "c3", "delete|x", "object", "obj|x", "deletes", true, "logical", "create|q")
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the logical target is reserved", q, del)
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the logical target is blocked by an UNCERTAIN write", q, ent("UNCERTAIN", "a1", "create|q"), del)
	done := ent("COMPLETED", "a1", "create|q", "status", 201)
	replays(t, "a delete of the realised target", q, done, del)
	replays(t, "a delete naming the create that occupies the target", q, done, del.with("creator", ldg("a1")))
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the logical target is not occupied by the create the delete names", q, done, del.with("creator", ldg("b9")))

	// the object is bound by a create the delete does not name
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the object is bound by an adoption the delete does not name", cat(parentBound(), []lv{deleteParent().with("creator", nil)})...)
	// the delete names the adoption but another object than the adopted one
	adDel := ent("RESERVED", "c3", "delete|a", "object", "obj|a", "deletes", true, "logical", "create|a", "creator", ldg("a5"))
	replays(t, "the delete of the adopted object", adoption("obj|a"), adDel)
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the adoption the delete names binds another object or logical target", adoption("obj|a"), adDel.with("object", "obj|x"))
}

// A binding is for a create that took effect, under the create's Decision; an adoption is no create to bind.
func TestABindingIsForACreateThatTookEffect(t *testing.T) {
	p := parentBound()
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the BOUND entry names another Decision or target than the create", p[0], p[1], p[2].with("decision_digest", ldg("d9")))
	// a create resolved as effected takes effect like a completed one, and is bound like it
	resolved := []lv{ent("RESERVED", "a1", "create|p", "creates", true), ent("UNCERTAIN", "a1", "create|p"),
		ent("RESOLVED", "a1", "create|p", append([]any{"outcome", "EFFECTED"}, closing("e7")...)...), p[2]}
	replays(t, "the binding of a create resolved as effected", resolved...)
	refusedFor(t, approvalid.CodeLedgerCorrupt, "a BOUND entry for a create that did not take effect", resolved[0], resolved[1],
		resolved[2].with("outcome", "NOT_EFFECTED"), p[2])
	refusedFor(t, approvalid.CodeLedgerCorrupt, "a BOUND entry for a create that did not take effect",
		adoption("obj|a"), ent("BOUND", "a5", "create|a", "object", "obj|z", "evidence_digest", evDig))
}

// An adoption uses its approval once, its target, logical target and object are free, and the approval is not used again afterwards.
func TestAnAdoptionTakesAFreeTargetAndObjectUnderAFreshApproval(t *testing.T) {
	refusedFor(t, ReasonApprovalReused, "the approval adopts a second time", ent("RESERVED", "a5", "update|1"), adoption("obj|a"))
	refusedFor(t, ReasonApprovalReused, "the approval is reserved a second time", adoption("obj|a"), ent("RESERVED", "a5", "update|1"))
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the adoption's target is held", ent("RESERVED", "e4", "adopt|a"), adoption("obj|a"))
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the logical target is held while it is adopted", ent("RESERVED", "e4", "create|a", "creates", true), adoption("obj|a"))
	refusedFor(t, approvalid.CodeLedgerCorrupt, "the object is held while it is adopted", ent("RESERVED", "e4", "update|a", "object", "obj|a"), adoption("obj|a"))
	replays(t, "the adoption after the update ended", ent("RESERVED", "e4", "update|a", "object", "obj|a"), ent("COMPLETED", "e4", "update|a", "status", 200), adoption("obj|a"))
}

// REQUESTED is a 2xx answer to a delete.
func TestARequestIsATwoHundredAnswerToADelete(t *testing.T) {
	del := ent("RESERVED", "c3", "delete|x", "object", "obj|x", "deletes", true, "logical", "create|x")
	req := func(status int) lv { return ent("REQUESTED", "c3", "delete|x", "status", status) }
	const why = "REQUESTED is a 2xx answer to a delete"
	for _, s := range []int{200, 202, 299} {
		replays(t, "a 2xx answer", del, req(s))
	}
	for _, s := range []int{199, 300} {
		refusedFor(t, approvalid.CodeLedgerCorrupt, why, del, req(s))
	}
	refusedFor(t, approvalid.CodeLedgerCorrupt, why, ent("RESERVED", "e4", "update|x", "object", "obj|x"), ent("REQUESTED", "e4", "update|x", "status", 202))
}

// A create occupies its target from a 2xx completion, or from a resolution that says it took effect; until then the target is free again.
func TestACreateOccupiesItsTargetOnlyWhenItTookEffect(t *testing.T) {
	c := ent("RESERVED", "a1", "create|q", "creates", true)
	again := ent("RESERVED", "b2", "create|q", "creates", true)
	const why = "the target is reserved while an earlier create occupies it"
	refusedFor(t, approvalid.CodeLedgerCorrupt, why, c, ent("COMPLETED", "a1", "create|q", "status", 200), again)
	refusedFor(t, approvalid.CodeLedgerCorrupt, why, c, ent("COMPLETED", "a1", "create|q", "status", 299), again)
	replays(t, "a create that completed with a non-2xx answer", c, ent("COMPLETED", "a1", "create|q", "status", 300), again)
	unc := ent("UNCERTAIN", "a1", "create|q")
	replays(t, "a create resolved as not effected", c, unc,
		ent("RESOLVED", "a1", "create|q", append([]any{"outcome", "NOT_EFFECTED"}, closing("e7")...)...), again)
	refusedFor(t, approvalid.CodeLedgerCorrupt, why, c, unc,
		ent("RESOLVED", "a1", "create|q", append([]any{"outcome", "EFFECTED"}, closing("e7")...)...), again)
}

// A refusal carries exactly a code and the digest of the interaction record.
func TestARefusalCarriesExactlyACodeAndItsEvidence(t *testing.T) {
	upd := ent("RESERVED", "a1", "update|1")
	refused := ent("REFUSED", "a1", "update|1", "reason", "DENIED", "evidence_digest", evDig)
	const why = "a refusal needs exactly a code and the digest of the interaction record"
	for name, bad := range map[string]lv{
		"no code":     refused.with("reason", nil),
		"no evidence": refused.with("evidence_digest", nil),
		"an etag":     refused.with("etag", "e"),
		"an opc id":   refused.with("opc_request_id", "o"),
	} {
		t.Run(name, func(t *testing.T) { refusedFor(t, approvalid.CodeLedgerCorrupt, why, upd, bad) })
	}
}

// A release is of a delete the provider accepted and that still holds its object, once, with the digests of its closing under a closing
// approval that is fresh, and that approval is not used again.
func TestAReleaseClosesAnAcceptedDeleteOnceUnderAFreshApproval(t *testing.T) {
	del := ent("RESERVED", "c3", "delete|x", "object", "obj|x", "deletes", true, "logical", "create|x")
	req := ent("REQUESTED", "c3", "delete|x", "status", 202)
	rel := ent("RELEASED", "c3", "delete|x", closing("e7")...)
	replays(t, "the release", del, req, rel)
	refusedFor(t, approvalid.CodeLedgerCorrupt, "a release of a write that is not accepted and held", del, req, rel, ent("RELEASED", "c3", "delete|x", closing("e8")...))
	refusedFor(t, approvalid.CodeLedgerCorrupt, "a release of a write that is not accepted and held", del, req, rel.with("status", 200))
	refusedFor(t, approvalid.CodeLedgerCorrupt, "a release of a write that is not accepted and held", del, req, rel.with("etag", "e"))
	refusedFor(t, approvalid.CodeLedgerCorrupt, "a release of a write that is not accepted and held", del, req, rel.with("reason", "R"))
	const digests = "a release needs the digests of its evidence, closing and closing approval"
	refusedFor(t, approvalid.CodeLedgerCorrupt, digests, del, req, rel.with("evidence_digest", nil))
	refusedFor(t, approvalid.CodeLedgerCorrupt, digests, del, req, rel.with("resolution_digest", nil))
	refusedFor(t, approvalid.CodeLedgerCorrupt, digests, del, req, rel.with("resolver_approval_digest", ldg("c3")))
	refusedFor(t, ReasonApprovalReused, "the closing approval was already used", ent("RESERVED", "e7", "update|1"), del, req, rel)
	refusedFor(t, ReasonApprovalReused, "the approval is reserved a second time", del, req, rel, ent("RESERVED", "e7", "update|1"))
}

// A resolution is of the UNCERTAIN write on its own target, with the digests of its evidence, document and resolver, under a resolver
// approval that is not used again.
func TestAResolutionClosesTheUncertainWriteOnItsTarget(t *testing.T) {
	upd := ent("RESERVED", "a1", "update|1")
	unc := ent("UNCERTAIN", "a1", "update|1")
	res := ent("RESOLVED", "a1", "update|1", append([]any{"outcome", "NOT_EFFECTED"}, closing("e7")...)...)
	replays(t, "the resolution", upd, unc, res)
	refusedFor(t, approvalid.CodeLedgerCorrupt, "a resolution for an approval that is not UNCERTAIN", upd, unc, res.with("target", "update|2"))
	refusedFor(t, approvalid.CodeLedgerCorrupt, "a resolution for an approval that is not UNCERTAIN", upd, ent("COMPLETED", "a1", "update|1", "status", 200), res)
	refusedFor(t, approvalid.CodeLedgerCorrupt, "a resolution needs the digests of its evidence, document and resolver", upd, unc, res.with("evidence_digest", nil))
	refusedFor(t, approvalid.CodeLedgerCorrupt, "a resolution needs the digests of its evidence, document and resolver", upd, unc, res.with("resolution_digest", nil))
	refusedFor(t, ReasonApprovalReused, "the approval is reserved a second time", upd, unc, res, ent("RESERVED", "e7", "update|2"))
}

// stepLedger reads this execution's own entries: a later execution of another Approval does not change them, and a last entry that is
// not COMPLETED is no completed execution even when it carries the retained result.
func TestTheLedgerStepReadsThisExecutionsOwnCompletion(t *testing.T) {
	later := func(t *testing.T, s *spec) {
		s.filesMut = func(f map[string][]byte) {
			l := ledgerOf(t, f)
			l = append(l, ledgerLine{State: "RESERVED", Approval: hx("7"), Decision: hx("8"), Target: "update-resource|res-7"},
				ledgerLine{State: "COMPLETED", Approval: hx("7"), Decision: hx("8"), Target: "update-resource|res-7", Status: 204, ETag: "etag-7", OPC: "opc-7"})
			f["ledger.log"], f["ledger.highwater"] = chainOf(t, l)
		}
	}
	s := newSpec()
	later(t, s)
	accept(t, build(t, s).check())

	runCases(t, []refusalCase{
		{"the last entry is UNCERTAIN with the retained result", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				l := ledgerOf(t, f)
				l[3].State = "UNCERTAIN"
				f["ledger.log"], f["ledger.highwater"] = chainOf(t, l)
			}
		}, ReasonChainGap},
		{"a high-water mark outside the numeric profile", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				f["ledger.highwater"] = []byte(`{"seq":1.5,"head_digest":"` + hx("6") + `"}`)
			}
		}, ReasonNumberNotSupported},
	})
}
