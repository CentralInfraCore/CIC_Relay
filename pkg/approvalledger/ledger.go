// Package approvalledger is the durable Approval consumption ledger (M5 WP4). It records that an Approval, identified
// only by an approvalid.Ref, was reserved for a write, and how that write ended. It never judges the Approval's
// content (that is the verifier's job); it enforces: one consumption per Approval ever, one in-flight write per target,
// and fail-closed behaviour on any damage to its own state.
//
// Layout in the state directory: approvals.ledger (append-only strict-JSON lines forming a hash chain),
// approvals.highwater (seq + head digest, written after the ledger), approvals.lock (flock, one relay instance per
// directory). Every mutation rewrites the ledger atomically (tmp file, fsync, rename, directory fsync), then the
// high-water file the same way. Reserve returns nil only after both are durable; the caller signs and sends after.
//
// There is no retry and no time-based release: a RESERVED entry left by an earlier process becomes UNCERTAIN on Open
// and an UNCERTAIN or COMPLETED Approval can never be reserved again.
package approvalledger

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/strictjson"
)

// Entry states.
const (
	// StateReserved marks an entry whose target is held by an Approval that is being executed.
	StateReserved = "RESERVED"
	// StateCompleted marks an entry whose execution finished and whose outcome is recorded.
	StateCompleted = "COMPLETED"
	// StateUncertain marks an entry whose outcome is unknown; it is never converted back to unused.
	StateUncertain = "UNCERTAIN"
	// StateRefused marks a RESERVED approval whose request the host refused before anything was handed to the transport. The
	// approval stays consumed (one consumption ever); the target is free, because nothing happened, and no resolution is
	// needed. The entry names the refusal code and the digest of the host's interaction record that shows it. That the refusal
	// really came before the transport is the caller's claim, made from the engine's own statement of its control flow; the
	// ledger records it and does not judge it.
	StateRefused = "REFUSED"
	// StateResolved is the state of an UNCERTAIN approval after a resolution entry. The approval stays consumed: it is
	// never reserved again. Only the target is affected, according to the outcome.
	StateResolved = "RESOLVED"
	// StateRequested marks a delete that the provider accepted (a 2xx answer). It is not the end of the object: the logical target
	// stays occupied and the object stays locked until a RELEASED entry, which rests on verified evidence of the object's absence.
	StateRequested = "REQUESTED"
	// StateReleased marks a delete whose absence was verified and closed by a signed approval: the logical target is free again.
	StateReleased = "RELEASED"
	// StateAdopted marks an authorised binding of an existing object to a logical target. It is one entry, not a write: nothing was sent to
	// the provider. It occupies the logical target (as the create of an object does) and binds the object, until a delete of the object
	// that names it is released.
	StateAdopted = "ADOPTED"
	// StateEnded marks the ending of a binding (an adoption, or a create bound to its object) whose object was removed outside the relay. It is
	// one entry of its own Approval, not a write and not a delete: nothing was sent to the provider and no delete stands behind it. It frees the
	// logical target and the object lock, and only that; the binding's own entries stay in the ledger as history.
	StateEnded = "ENDED"
	// StateBound records the provider's identity of the object a create made: the host's own read, shown to carry the create's marker, names the
	// object. It is an entry of the create's own approval, not a write and not a state of its own: the create stays COMPLETED or RESOLVED. The object
	// is then bound to that create until a delete naming the create is released, so that the same object cannot be bound a second time, under
	// another logical name or by an adoption.
	StateBound = "BOUND"
	// StateResolverUsed is the state of an approval that authorised a resolution. It is consumed by that resolution and
	// is never reserved or used as a resolver again.
	StateResolverUsed = "RESOLVER_USED"
)

// Outcomes of a resolution: what the evidence shows about the write whose outcome was unknown.
const (
	// OutcomeEffected: the write took effect.
	OutcomeEffected = "EFFECTED"
	// OutcomeNotEffected: the write did not take effect.
	OutcomeNotEffected = "NOT_EFFECTED"
)

// ReasonRestart is the reason recorded when a RESERVED entry of an earlier process is converted on Open.
const ReasonRestart = "RESERVED_LEFT_BY_EARLIER_PROCESS"

const (
	// ledgerName is the file name of the hash-chained entry log.
	ledgerName = "approvals.ledger"
	// highWaterName is the file name of the high-water mark (sequence number and head digest) used to detect rollback.
	highWaterName = "approvals.highwater"
	// lockName is the file name of the lock held while the ledger is open.
	lockName = "approvals.lock"
	// tmpPrefix is the name prefix of temporary files left by an interrupted atomic write; Open removes them.
	tmpPrefix = ".approvals-tmp-"
	// maxField is the maximum length of a free-text field accepted in an entry.
	maxField = 512
)

// GenesisDigest is the prev_digest of the first entry and the head digest of the empty ledger.
const GenesisDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// Error is a ledger refusal carrying one of the closed approvalid codes.
type Error struct {
	Code string
	Msg  string
}

// Error renders the refusal code and the message.
func (e *Error) Error() string { return e.Code + ": " + e.Msg }

// CodeOf returns the refusal code of err, or "" if err is not a ledger refusal.
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// refuse builds a ledger *Error with the given closed approvalid code and formatted message.
func refuse(code, format string, a ...any) error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// entry is one line of the ledger: a state transition of an Approval, chained to its predecessor by prev_digest.
type entry struct {
	Seq            uint64 `json:"seq"`
	State          string `json:"state"`
	ApprovalDigest string `json:"approval_digest"`
	DecisionDigest string `json:"decision_digest"`
	Target         string `json:"target"`
	Status         int    `json:"status,omitempty"`
	ETag           string `json:"etag,omitempty"`
	OPCRequestID   string `json:"opc_request_id,omitempty"`
	Reason         string `json:"reason,omitempty"`
	PrevDigest     string `json:"prev_digest"`

	// Creates marks a RESERVED entry of a write that creates the object named by its target (v6; absent in a v5 ledger).
	Creates bool `json:"creates,omitempty"`
	// The fields below belong to a RESOLVED entry only (v6).
	// Outcome is OutcomeEffected or OutcomeNotEffected.
	Outcome string `json:"outcome,omitempty"`
	// EvidenceDigest is the digest of the evidence the resolution rests on. The ledger does not judge it.
	EvidenceDigest string `json:"evidence_digest,omitempty"`
	// ResolutionDigest is the digest of the resolution the resolver approval was given for. The ledger does not judge it.
	ResolutionDigest string `json:"resolution_digest,omitempty"`
	// ResolverApprovalDigest is the approval that authorised the resolution; it is consumed by it.
	ResolverApprovalDigest string `json:"resolver_approval_digest,omitempty"`

	// Object is the lock key of the object a write changes or removes (the resource id under its realization), carried by the RESERVED
	// entry of an update or a delete. It makes the lock independent of the operation: an uncertain update blocks a delete of the same
	// object and the other way round.
	Object string `json:"object,omitempty"`
	// Deletes marks the RESERVED entry of a delete. Logical is the create-target key the delete releases when its absence is closed;
	// Creator is the approval of the create that occupies it, empty for an object that was taken into management without a CIC create.
	Deletes bool   `json:"deletes,omitempty"`
	Logical string `json:"logical,omitempty"`
	Creator string `json:"creator,omitempty"`
	// Refs are the objects (their lock keys, in order, separated by one space) the desired state of a create refers to: the parents it depends
	// on, each of them bound and settled when the create was reserved. Only a RESERVED create carries them. While the create holds its logical
	// target, a delete of any of these objects is refused.
	Refs string `json:"refs,omitempty"`
	// Realization is the digest of the realization context (provider, region, host, scope) a binding was made under (a BOUND or ADOPTED entry)
	// or a create with refs is reserved under. A create may refer only to parents bound under its own realization; a binding that records none
	// (an older ledger) is not referred to.
	Realization string `json:"realization,omitempty"`
}

// highWater is the content of the high-water file: the sequence number and head digest the ledger must still contain.
type highWater struct {
	Seq        uint64 `json:"seq"`
	HeadDigest string `json:"head_digest"`
}

// entryShape is the strict JSON shape of a ledger entry: unknown or missing keys are refused.
var entryShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{"seq": nil, "state": nil, "approval_digest": nil, "decision_digest": nil,
		"target": nil, "status": nil, "etag": nil, "opc_request_id": nil, "reason": nil, "prev_digest": nil,
		"creates": nil, "object": nil, "deletes": nil, "logical": nil, "creator": nil, "refs": nil, "realization": nil, "outcome": nil, "evidence_digest": nil, "resolution_digest": nil, "resolver_approval_digest": nil},
	Required: []string{"seq", "state", "approval_digest", "decision_digest", "target", "prev_digest"},
}

// highWaterShape is the strict JSON shape of the high-water file: unknown or missing keys are refused.
var highWaterShape = &strictjson.Shape{
	Keys:     map[string]*strictjson.Shape{"seq": nil, "head_digest": nil},
	Required: []string{"seq", "head_digest"},
}

// rec is the current state of one Approval, folded from its ledger entries.
type rec struct {
	ref     approvalid.Ref
	state   string
	creates bool
	object  string
	deletes bool
	logical string
	creator string
	// refs are the parent objects a create depends on (see entry.Refs).
	refs []string
	// realization is the realization context a bound or adopted record was made under ("" when none was recorded).
	realization string
	// adopted marks the record of an ADOPTED binding; its object and logical are the binding.
	adopted bool
	// boundObject is the object a BOUND entry bound to this create ("" while its identity is not shown).
	boundObject string
	// effected is set for a delete whose acceptance is known (REQUESTED, or RESOLVED as effected): only then can it be released.
	effected bool
	// ended is set on an adoption or a create whose binding an ENDED entry ended.
	ended bool
}

// view is the verified in-memory image of the ledger file.
type view struct {
	raw        []byte
	seq        uint64
	head       string
	byApproval map[string]*rec
	busy       map[string]string // target -> approval_digest of the RESERVED entry
	blocked    map[string]string // target -> approval_digest of an UNCERTAIN entry that no resolution has closed
	occupied   map[string]string // target -> approval_digest of the create that realised the target
	// busyObj, blockedObj and pendingObj are the object locks: an object reserved by a running write, held by an unresolved UNCERTAIN
	// write, and held by a delete the provider accepted whose absence is not yet closed.
	busyObj, blockedObj, pendingObj map[string]string
	// boundObj is the object lock of an adopted binding: object -> approval_digest of the ADOPTED entry that binds it.
	boundObj map[string]string
}

// newMaps allocates the maps of a view.
func (v *view) newMaps() {
	v.byApproval, v.busy, v.blocked, v.occupied = map[string]*rec{}, map[string]string{}, map[string]string{}, map[string]string{}
	v.busyObj, v.blockedObj, v.pendingObj = map[string]string{}, map[string]string{}, map[string]string{}
	v.boundObj = map[string]string{}
}

// lineDigest returns the "sha256:<hex>" digest of one ledger line as stored, the value the next entry chains to.
func lineDigest(line []byte) string {
	sum := sha256.Sum256(line)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// newView returns the view of an empty ledger: its head is GenesisDigest and nothing is reserved.
func newView() *view {
	v := &view{head: GenesisDigest}
	v.newMaps()
	return v
}

// verify parses and fully verifies the ledger bytes: framing, strict shape, canonical form, dense seq, hash chain,
// per-state fields and the forward-only state machine. Any defect is CodeLedgerCorrupt.
func verify(raw []byte) (*view, error) {
	v := newView()
	v.raw = raw
	if len(raw) == 0 {
		return v, nil
	}
	if raw[len(raw)-1] != '\n' {
		return nil, refuse(approvalid.CodeLedgerCorrupt, "the ledger does not end with a newline (truncated write)")
	}
	body := raw[:len(raw)-1]
	for i, line := range bytes.Split(body, []byte{'\n'}) {
		n := uint64(i + 1)
		if err := strictjson.Scan(line, entryShape); err != nil {
			return nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: %v", n, err)
		}
		var e entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: %v", n, err)
		}
		canon, err := json.Marshal(e)
		if err != nil || !bytes.Equal(canon, line) {
			return nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d is not in canonical form", n)
		}
		if e.Seq != n {
			return nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d has seq %d (duplicate or gap)", n, e.Seq)
		}
		if e.PrevDigest != v.head {
			return nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the hash chain is broken", n)
		}
		ref := approvalid.Ref{ApprovalDigest: e.ApprovalDigest, DecisionDigest: e.DecisionDigest, Target: e.Target}
		if !ref.Valid() {
			return nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: malformed ref", n)
		}
		if err := v.apply(e, ref); err != nil {
			return nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: %v", n, err)
		}
		v.seq = n
		v.head = lineDigest(line)
	}
	return v, nil
}

// apply checks the entry against the state machine and updates the indexes.
func (v *view) apply(e entry, ref approvalid.Ref) error {
	cur := v.byApproval[e.ApprovalDigest]
	if e.State != StateResolved && e.State != StateRefused && e.State != StateReleased && e.State != StateAdopted && e.State != StateBound && e.State != StateEnded && e.EvidenceDigest != "" {
		return errors.New("only a RESOLVED, RELEASED or REFUSED entry carries an evidence digest")
	}
	if e.State != StateResolved && e.State != StateReleased && (e.Outcome != "" || e.ResolutionDigest != "" || e.ResolverApprovalDigest != "") {
		return errors.New("only a RESOLVED or RELEASED entry carries resolution fields")
	}
	if e.State != StateReserved && e.State != StateAdopted && e.State != StateBound && e.State != StateEnded && (e.Creates || e.Object != "" || e.Deletes || e.Logical != "" || e.Creator != "") || e.State != StateReserved && e.State != StateAdopted && e.Refs != "" {
		return errors.New("only a RESERVED entry carries the creates, object and delete marks")
	}
	if e.State == StateReserved && (e.Deletes && (e.Object == "" || e.Logical == "" || e.Creates) || !e.Deletes && (e.Logical != "" || e.Creator != "") || e.Creates && e.Object != "") {
		return errors.New("a RESERVED entry's object and delete marks are inconsistent")
	}
	if e.State == StateAdopted && (e.Creates || e.Deletes || e.Creator != "" || e.Object == "" || e.Logical == "" || !approvalid.ValidDigest(e.EvidenceDigest) ||
		e.Status != 0 || e.ETag != "" || e.OPCRequestID != "" || e.Reason != "") {
		return errors.New("an ADOPTED entry names exactly its object, its logical target and the digest of its evidence")
	}
	if e.State == StateBound && (e.Creates || e.Deletes || e.Creator != "" || e.Logical != "" || e.Object == "" || !approvalid.ValidDigest(e.EvidenceDigest) ||
		e.Status != 0 || e.ETag != "" || e.OPCRequestID != "" || e.Reason != "") {
		return errors.New("a BOUND entry names exactly the object and the digest of its evidence")
	}
	if e.Realization != "" && (!approvalid.ValidDigest(e.Realization) || e.State != StateBound && e.State != StateAdopted && !(e.State == StateReserved && e.Creates && e.Refs != "")) {
		return errors.New("a realization is a digest carried by a BOUND or ADOPTED entry, or by a RESERVED create with refs")
	}
	if (e.State == StateReserved || e.State == StateAdopted) && e.Refs != "" && e.Realization == "" {
		return errors.New("a create or an adoption with refs names the realization it is made under")
	}
	if e.Refs != "" && (!e.Creates && e.State != StateAdopted || e.Deletes || len(e.Refs) > 4*maxField || !validRefs(e.Refs)) {
		return errors.New("refs belong to a create and name its parent objects, once each")
	}
	if len(e.Object) > maxField || len(e.Logical) > maxField || e.Creator != "" && !approvalid.ValidDigest(e.Creator) {
		return errors.New("an oversized or malformed object, logical or creator field")
	}
	switch e.State {
	case StateReserved:
		if e.Status != 0 || e.ETag != "" || e.OPCRequestID != "" || e.Reason != "" {
			return errors.New("a RESERVED entry carries outcome fields")
		}
		if cur != nil {
			return fmt.Errorf("approval already present as %s (backward or duplicate state)", cur.state)
		}
		if other, ok := v.busy[e.Target]; ok {
			return fmt.Errorf("target already reserved by %s", other)
		}
		if other, ok := v.blocked[e.Target]; ok {
			return fmt.Errorf("target is blocked by the unresolved UNCERTAIN approval %s", other)
		}
		if other, ok := v.occupied[e.Target]; ok {
			return fmt.Errorf("target is occupied by the create of approval %s", other)
		}
		if e.Object != "" {
			if other, ok := v.busyObj[e.Object]; ok {
				return fmt.Errorf("object already reserved by %s", other)
			}
			if other, ok := v.blockedObj[e.Object]; ok {
				return fmt.Errorf("object is blocked by the unresolved UNCERTAIN approval %s", other)
			}
			if other, ok := v.pendingObj[e.Object]; ok {
				return fmt.Errorf("object is held by the accepted write %s whose effect is not closed", other)
			}
		}
		if e.Refs != "" {
			if err := v.checkParents(strings.Fields(e.Refs), e.Realization); err != nil {
				return err
			}
		}
		if e.Deletes {
			if dep := v.dependentOf(e.Object); dep != "" {
				return fmt.Errorf("the object is referred to by the create %s: the delete would leave it without its parent", dep)
			}
			if other, ok := v.busy[e.Logical]; ok {
				return fmt.Errorf("logical target reserved by %s", other)
			}
			if other, ok := v.blocked[e.Logical]; ok {
				return fmt.Errorf("logical target is blocked by the unresolved UNCERTAIN approval %s", other)
			}
			if e.Creator != "" && v.occupied[e.Logical] != e.Creator {
				return errors.New("the logical target is not occupied by the create the delete names")
			}
			if bound, ok := v.boundObj[e.Object]; ok && bound != e.Creator {
				return fmt.Errorf("the object is bound by the adoption %s, which the delete does not name", bound)
			}
			if a := v.byApproval[e.Creator]; e.Creator != "" && a != nil && a.adopted && (a.object != e.Object || a.logical != e.Logical) {
				return errors.New("the adoption the delete names binds another object or logical target")
			}
			if a := v.byApproval[e.Creator]; e.Creator != "" && a != nil && a.boundObject != "" && a.boundObject != e.Object {
				return errors.New("the create the delete names is bound to another object")
			}
		}
		v.byApproval[e.ApprovalDigest] = &rec{ref: ref, state: StateReserved, creates: e.Creates, object: e.Object, deletes: e.Deletes, logical: e.Logical, creator: e.Creator, refs: strings.Fields(e.Refs)}
		v.busy[e.Target] = e.ApprovalDigest
		if e.Object != "" {
			v.busyObj[e.Object] = e.ApprovalDigest
		}
	case StateBound:
		if cur == nil || cur.ref != ref || !cur.creates || cur.boundObject != "" {
			return errors.New("a BOUND entry is for a create that is not bound yet")
		}
		if (cur.state != StateCompleted && cur.state != StateResolved) || v.occupied[e.Target] != e.ApprovalDigest {
			return errors.New("the create is not shown to have taken effect: its object is not bound")
		}
		for _, held := range []struct {
			m   map[string]string
			why string
		}{{v.busyObj, "object reserved"}, {v.blockedObj, "object blocked by an UNCERTAIN write"}, {v.pendingObj, "object held by an accepted write"}, {v.boundObj, "object already bound"}} {
			if other, ok := held.m[e.Object]; ok {
				return fmt.Errorf("%s by %s", held.why, other)
			}
		}
		cur.boundObject = e.Object
		cur.realization = e.Realization
		v.boundObj[e.Object] = e.ApprovalDigest
	case StateAdopted:
		if cur != nil {
			return fmt.Errorf("approval already present as %s (backward or duplicate state)", cur.state)
		}
		for _, held := range []struct {
			m   map[string]string
			key string
			why string
		}{{v.busy, e.Target, "target reserved"}, {v.blocked, e.Target, "target blocked"}, {v.occupied, e.Target, "target occupied"},
			{v.busy, e.Logical, "logical target reserved"}, {v.blocked, e.Logical, "logical target blocked by an UNCERTAIN write"}, {v.occupied, e.Logical, "logical target occupied"},
			{v.busyObj, e.Object, "object reserved"}, {v.blockedObj, e.Object, "object blocked by an UNCERTAIN write"}, {v.pendingObj, e.Object, "object held by an accepted write"},
			{v.boundObj, e.Object, "object already bound"}} {
			if other, ok := held.m[held.key]; ok {
				return fmt.Errorf("%s by %s", held.why, other)
			}
		}
		if e.Refs != "" {
			if err := v.checkParents(strings.Fields(e.Refs), e.Realization); err != nil {
				return err
			}
		}
		v.byApproval[e.ApprovalDigest] = &rec{ref: ref, state: StateAdopted, adopted: true, object: e.Object, logical: e.Logical, realization: e.Realization, refs: strings.Fields(e.Refs)}
		v.occupied[e.Logical] = e.ApprovalDigest
		v.boundObj[e.Object] = e.ApprovalDigest
	case StateCompleted, StateUncertain, StateRequested:
		if e.State == StateRequested {
			if cur == nil || !cur.deletes || e.Status < 200 || e.Status > 299 || e.Reason != "" {
				return errors.New("a REQUESTED entry is a 2xx answer to a delete")
			}
		}
		if e.State == StateCompleted || e.State == StateRequested {
			if e.Status < 100 || e.Status > 599 || e.Reason != "" {
				return errors.New("a COMPLETED entry needs a status 100..599 and no reason")
			}
			if len(e.ETag) > maxField || len(e.OPCRequestID) > maxField || !utf8.ValidString(e.ETag+e.OPCRequestID) {
				return errors.New("a COMPLETED entry has an oversized or invalid field")
			}
		} else if e.Status != 0 || e.ETag != "" || e.OPCRequestID != "" || e.Reason == "" || len(e.Reason) > maxField {
			return errors.New("an UNCERTAIN entry needs exactly a reason")
		}
		if cur == nil || cur.state != StateReserved {
			return errors.New("transition for an approval that is not RESERVED")
		}
		if cur.ref != ref {
			return errors.New("transition does not match the reserved ref")
		}
		cur.state = e.State
		delete(v.busy, e.Target)
		if cur.object != "" {
			delete(v.busyObj, cur.object)
		}
		if e.State == StateUncertain {
			// the target stays closed: nothing is in flight, but what the write did is not known
			v.blocked[e.Target] = e.ApprovalDigest
			if cur.object != "" {
				v.blockedObj[cur.object] = e.ApprovalDigest
			}
		} else if e.State == StateRequested {
			cur.effected = true
			v.pendingObj[cur.object] = e.ApprovalDigest
		} else if cur.creates && e.Status >= 200 && e.Status < 300 {
			v.occupied[e.Target] = e.ApprovalDigest
		}
	case StateEnded:
		if e.Status != 0 || e.ETag != "" || e.OPCRequestID != "" || e.Reason != "" || e.Creates || e.Deletes || e.Refs != "" || e.Realization != "" ||
			e.Object == "" || e.Logical == "" || !approvalid.ValidDigest(e.Creator) || !approvalid.ValidDigest(e.EvidenceDigest) {
			return errors.New("an ENDED entry names exactly the binding it ends (its approval, its object and its logical target) and the digest of its evidence")
		}
		if cur != nil {
			return fmt.Errorf("approval already present as %s (backward or duplicate state)", cur.state)
		}
		b := v.byApproval[e.Creator]
		if b == nil || b.ended || !(b.adopted || b.creates && b.boundObject != "") {
			return errors.New("an ENDED entry is for an adoption or a bound create that holds its binding")
		}
		object, logical := b.object, b.logical
		if !b.adopted {
			object, logical = b.boundObject, b.ref.Target
		}
		if e.Object != object || e.Logical != logical {
			return errors.New("the binding the ENDED entry names binds another object or logical target")
		}
		if v.occupied[logical] != e.Creator || v.boundObj[object] != e.Creator {
			return errors.New("the binding the ENDED entry names does not hold its logical target and object")
		}
		for _, held := range []struct {
			m   map[string]string
			key string
			why string
		}{{v.busy, logical, "a write is running on the logical target"}, {v.blocked, logical, "an UNCERTAIN write on the logical target is unresolved"},
			{v.busyObj, object, "a write is running on the object"}, {v.blockedObj, object, "an UNCERTAIN write on the object is unresolved"},
			{v.pendingObj, object, "an accepted write on the object is not closed"}} {
			if other, ok := held.m[held.key]; ok {
				return fmt.Errorf("the binding is not settled: %s (%s)", held.why, other)
			}
		}
		if dep := v.dependentOf(object); dep != "" {
			return fmt.Errorf("the object is referred to by %s: its dependents are ended first", dep)
		}
		b.ended = true
		delete(v.occupied, logical)
		delete(v.boundObj, object)
		v.byApproval[e.ApprovalDigest] = &rec{ref: ref, state: StateEnded}
	case StateRefused:
		if e.Status != 0 || e.ETag != "" || e.OPCRequestID != "" || e.Reason == "" || len(e.Reason) > maxField || !approvalid.ValidDigest(e.EvidenceDigest) ||
			e.Outcome != "" || e.ResolutionDigest != "" || e.ResolverApprovalDigest != "" {
			return errors.New("a REFUSED entry needs exactly a reason and the digest of the interaction record")
		}
		if cur == nil || cur.state != StateReserved {
			return errors.New("refusal for an approval that is not RESERVED")
		}
		if cur.ref != ref {
			return errors.New("refusal does not match the reserved ref")
		}
		cur.state = StateRefused
		delete(v.busy, e.Target)
		if cur.object != "" {
			delete(v.busyObj, cur.object)
		}
	case StateResolved:
		if e.Status != 0 || e.ETag != "" || e.OPCRequestID != "" || e.Reason != "" {
			return errors.New("a RESOLVED entry carries outcome fields of another state")
		}
		if e.Outcome != OutcomeEffected && e.Outcome != OutcomeNotEffected {
			return fmt.Errorf("a RESOLVED entry needs the outcome %s or %s", OutcomeEffected, OutcomeNotEffected)
		}
		for name, d := range map[string]string{"evidence_digest": e.EvidenceDigest, "resolution_digest": e.ResolutionDigest, "resolver_approval_digest": e.ResolverApprovalDigest} {
			if !approvalid.ValidDigest(d) {
				return fmt.Errorf("a RESOLVED entry needs a digest in %s", name)
			}
		}
		if cur == nil || cur.state != StateUncertain {
			return errors.New("resolution of an approval that is not UNCERTAIN")
		}
		if cur.ref != ref {
			return errors.New("resolution does not match the uncertain ref")
		}
		if e.ResolverApprovalDigest == e.ApprovalDigest {
			return errors.New("an approval cannot resolve its own uncertainty")
		}
		if other, ok := v.byApproval[e.ResolverApprovalDigest]; ok {
			return fmt.Errorf("the resolver approval is already present as %s", other.state)
		}
		if v.blocked[e.Target] != e.ApprovalDigest {
			return errors.New("the target is not blocked by this approval")
		}
		cur.state = StateResolved
		delete(v.blocked, e.Target)
		if cur.object != "" {
			delete(v.blockedObj, cur.object)
			if e.Outcome == OutcomeEffected {
				// the provider took the write. For a delete the object is gone or going, and the logical target stays held until its absence is
				// closed. For an update the request was accepted, but whether it completed and whether the state after it is the one asked for
				// are not shown: the object stays held, and only a Release on a closing Approval and the evidence of its state ends that
				cur.effected = true
				v.pendingObj[cur.object] = e.ApprovalDigest
			}
		}
		v.byApproval[e.ResolverApprovalDigest] = &rec{
			ref:   approvalid.Ref{ApprovalDigest: e.ResolverApprovalDigest, DecisionDigest: e.ResolutionDigest, Target: e.Target},
			state: StateResolverUsed,
		}
		if e.Outcome == OutcomeEffected && cur.creates {
			v.occupied[e.Target] = e.ApprovalDigest
		}
	case StateReleased:
		if e.Status != 0 || e.ETag != "" || e.OPCRequestID != "" || e.Reason != "" || e.Outcome != "" {
			return errors.New("a RELEASED entry carries outcome fields of another state")
		}
		for name, d := range map[string]string{"evidence_digest": e.EvidenceDigest, "resolution_digest": e.ResolutionDigest, "resolver_approval_digest": e.ResolverApprovalDigest} {
			if !approvalid.ValidDigest(d) {
				return fmt.Errorf("a RELEASED entry needs a digest in %s", name)
			}
		}
		if cur == nil || cur.object == "" || !cur.effected || v.pendingObj[cur.object] != e.ApprovalDigest {
			return errors.New("release of a write that is not accepted and held")
		}
		if cur.ref != ref {
			return errors.New("release does not match the delete ref")
		}
		if e.ResolverApprovalDigest == e.ApprovalDigest {
			return errors.New("an approval cannot close its own delete")
		}
		if _, ok := v.byApproval[e.ResolverApprovalDigest]; ok {
			return errors.New("the closing approval is already present")
		}
		cur.state = StateReleased
		delete(v.pendingObj, cur.object)
		delete(v.occupied, cur.logical)
		if a := v.byApproval[cur.creator]; cur.deletes && a != nil && a.adopted {
			delete(v.boundObj, a.object)
		} else if cur.deletes && a != nil && a.boundObject != "" {
			delete(v.boundObj, a.boundObject)
		}
		v.byApproval[e.ResolverApprovalDigest] = &rec{ref: approvalid.Ref{ApprovalDigest: e.ResolverApprovalDigest, DecisionDigest: e.ResolutionDigest, Target: e.Target}, state: StateResolverUsed}
	default:
		return fmt.Errorf("unknown state %q", clip(e.State))
	}
	return nil
}

// validRefs says whether refs is a list of lock keys separated by single spaces, without a key twice.
func validRefs(refs string) bool {
	seen := map[string]bool{}
	for _, k := range strings.Split(refs, " ") {
		if !strings.HasPrefix(k, "obj|") || len(k) == len("obj|") || seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}

// checkParents requires every parent object to be bound and settled: bound by a create or an adoption that holds its logical target, and
// with no write running on it, unresolved or accepted and not closed.
func (v *view) checkParents(parents []string, realization string) error {
	for _, o := range parents {
		ap, ok := v.boundObj[o]
		if !ok {
			return fmt.Errorf("the parent object %s is not bound", o)
		}
		if r := v.byApproval[ap]; realization == "" || r == nil || r.realization != realization {
			return fmt.Errorf("the parent object %s was bound under another realization, or under none that the ledger recorded", o)
		}
		for _, held := range []struct {
			m   map[string]string
			why string
		}{{v.busyObj, "a write is running on it"}, {v.blockedObj, "an UNCERTAIN write on it is unresolved"}, {v.pendingObj, "an accepted write on it is not closed"}} {
			if other, ok := held.m[o]; ok {
				return fmt.Errorf("the parent object %s is not settled: %s (%s)", o, held.why, other)
			}
		}
	}
	return nil
}

// Dependent is one object the ledger records as depending on another: the approval of the create (or adoption) that refers to the
// parent and still holds its logical target, and the object that record is bound to ("" while its identity is not shown).
type Dependent struct {
	Approval string
	Object   string
}

// dependentsOf returns every create or adoption that refers to object and still holds its logical target (running, unresolved or
// realised), sorted by approval; none when there is none.
func (v *view) dependentsOf(object string) []Dependent {
	var out []Dependent
	for ap, r := range v.byApproval {
		if !(r.creates || r.adopted) || len(r.refs) == 0 {
			continue
		}
		active := v.busy[r.ref.Target] == ap || v.blocked[r.ref.Target] == ap || v.occupied[r.ref.Target] == ap
		if r.adopted {
			active = v.occupied[r.logical] == ap
		}
		if !active {
			continue
		}
		for _, o := range r.refs {
			if o == object {
				obj := r.boundObject
				if r.adopted {
					obj = r.object
				}
				out = append(out, Dependent{Approval: ap, Object: obj})
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Approval < out[j].Approval })
	return out
}

// dependentOf returns the approval of the first create that refers to object and still holds its logical target, or "" when there is none.
func (v *view) dependentOf(object string) string {
	if d := v.dependentsOf(object); len(d) > 0 {
		return d[0].Approval
	}
	return ""
}

// DependentsOf returns what the ledger records as depending on object: a read only, the ledger is not changed. It is a fact of the
// ledger; it says nothing about the provider.
func (l *Ledger) DependentsOf(object string) []Dependent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.v.dependentsOf(object)
}

// clip shortens s to 32 bytes with a trailing "..." so that untrusted text stays bounded in a refusal message.
func clip(s string) string {
	if len(s) > 32 {
		return s[:32] + "..."
	}
	return s
}

// checkHighWater compares the verified ledger with the high-water mark. A mark newer than the ledger head means an
// older ledger was restored; a mark that the ledger's own history does not contain means a forked ledger.
func checkHighWater(v *view, hw highWater) error {
	if hw.Seq > v.seq {
		return refuse(approvalid.CodeLedgerRollback, "the high-water mark is at seq %d, the ledger head at seq %d", hw.Seq, v.seq)
	}
	if hw.Seq == 0 {
		if hw.HeadDigest != GenesisDigest {
			return refuse(approvalid.CodeLedgerCorrupt, "the high-water mark at seq 0 has a non-genesis digest")
		}
		return nil
	}
	// Digest of entry hw.Seq in this ledger.
	lines := bytes.Split(v.raw[:len(v.raw)-1], []byte{'\n'})
	if lineDigest(lines[hw.Seq-1]) != hw.HeadDigest {
		return refuse(approvalid.CodeLedgerCorrupt, "the ledger does not contain the high-water head at seq %d", hw.Seq)
	}
	return nil
}

// parseHighWater strictly decodes the high-water file; any shape or value defect is a LEDGER_CORRUPT refusal.
func parseHighWater(data []byte) (highWater, error) {
	var hw highWater
	if err := strictjson.Scan(data, highWaterShape); err != nil {
		return hw, refuse(approvalid.CodeLedgerCorrupt, "high-water file: %v", err)
	}
	if err := json.Unmarshal(data, &hw); err != nil {
		return hw, refuse(approvalid.CodeLedgerCorrupt, "high-water file: %v", err)
	}
	canon, _ := json.Marshal(hw)
	if !bytes.Equal(canon, data) || !approvalid.ValidDigest(hw.HeadDigest) {
		return hw, refuse(approvalid.CodeLedgerCorrupt, "high-water file is malformed")
	}
	return hw, nil
}

// Ledger is an open, locked ledger. It is safe for concurrent use.
type Ledger struct {
	mu     sync.Mutex
	fs     FS
	dir    string
	unlock func()
	v      *view
	closed bool
	broken error // set by a failed write: the on-disk state is unknown, nothing more is accepted
}

// Open opens the ledger in dir with the OS filesystem.
func Open(dir string) (*Ledger, error) { return OpenFS(dir, OSFS{}) }

// OpenFS opens the ledger in dir through fs. It takes the cross-process lock, loads and verifies both files, and
// converts every RESERVED entry left by an earlier process into UNCERTAIN, durably. Any failure returns an error and
// releases the lock: there is no write mode on a ledger that did not verify.
func OpenFS(dir string, fs FS) (*Ledger, error) {
	if err := fs.MkdirAll(dir, 0o700); err != nil {
		return nil, refuse(approvalid.CodeLedgerWrite, "state directory: %v", err)
	}
	unlock, err := fs.Lock(filepath.Join(dir, lockName))
	if err != nil {
		if errors.Is(err, ErrLockHeld) {
			return nil, refuse(approvalid.CodeLedgerLocked, "%v (one relay instance per ledger directory)", err)
		}
		return nil, refuse(approvalid.CodeLedgerLocked, "cannot take the ledger lock: %v", err)
	}
	l := &Ledger{fs: fs, dir: dir, unlock: unlock}
	if err := l.init(); err != nil {
		unlock()
		return nil, err
	}
	return l, nil
}

// init reads and verifies the files, creates them on first start, and converts every entry RESERVED by an earlier process to UNCERTAIN in one durable batch.
func (l *Ledger) init() error {
	if stale, err := l.fs.ListTemp(l.dir); err == nil {
		for _, n := range stale {
			l.fs.Remove(filepath.Join(l.dir, n))
		}
	}
	v, hw, hwOK, ledgerOK, err := l.readDisk()
	if err != nil {
		return err
	}
	switch {
	case !ledgerOK && !hwOK: // first start: both files are created, ledger first
		v = newView()
		if err := writeAtomic(l.fs, l.dir, ledgerName, nil); err != nil {
			return refuse(approvalid.CodeLedgerWrite, "initialise the ledger: %v", err)
		}
		if err := l.writeHighWater(v); err != nil {
			return err
		}
	case !ledgerOK && hwOK:
		return refuse(approvalid.CodeLedgerRollback, "the ledger file is missing but the high-water mark exists")
	case ledgerOK && !hwOK:
		if v.seq != 0 {
			return refuse(approvalid.CodeLedgerCorrupt, "the high-water file is missing for a ledger with %d entries", v.seq)
		}
		if err := l.writeHighWater(v); err != nil { // crash between the two initial writes
			return err
		}
	default:
		if err := checkHighWater(v, hw); err != nil {
			return err
		}
	}
	l.v = v
	// Convert every RESERVED to UNCERTAIN in one durable batch. Never back to unused.
	var batch []entry
	for _, e := range l.reservedInOrder() {
		batch = append(batch, entry{State: StateUncertain, ApprovalDigest: e.ref.ApprovalDigest,
			DecisionDigest: e.ref.DecisionDigest, Target: e.ref.Target, Reason: ReasonRestart})
	}
	if len(batch) > 0 {
		if err := l.appendLocked(batch...); err != nil {
			return err
		}
	} else if hwOK && hw.Seq < v.seq { // crash between ledger write and high-water write: catch the mark up
		if err := l.writeHighWater(v); err != nil {
			return err
		}
	}
	return nil
}

// reservedInOrder returns the Approvals still RESERVED in ledger (sequence) order, so the restart conversion is deterministic.
func (l *Ledger) reservedInOrder() []*rec {
	var out []*rec
	// Entries are few; walk the raw ledger to keep seq order deterministic.
	for _, line := range bytes.Split(bytes.TrimSuffix(l.v.raw, []byte{'\n'}), []byte{'\n'}) {
		var e entry
		if json.Unmarshal(line, &e) == nil && e.State == StateReserved {
			if r := l.v.byApproval[e.ApprovalDigest]; r != nil && r.state == StateReserved {
				out = append(out, r)
			}
		}
	}
	return out
}

// readDisk reads and verifies both files. ledgerOK / hwOK say whether each file exists.
func (l *Ledger) readDisk() (v *view, hw highWater, hwOK, ledgerOK bool, err error) {
	raw, rerr := l.fs.ReadFile(filepath.Join(l.dir, ledgerName))
	switch {
	case rerr == nil:
		ledgerOK = true
	case isNotExist(rerr):
	default:
		return nil, hw, false, false, refuse(approvalid.CodeLedgerCorrupt, "read the ledger: %v", rerr)
	}
	hraw, herr := l.fs.ReadFile(filepath.Join(l.dir, highWaterName))
	switch {
	case herr == nil:
		hwOK = true
	case isNotExist(herr):
	default:
		return nil, hw, false, false, refuse(approvalid.CodeLedgerCorrupt, "read the high-water file: %v", herr)
	}
	if ledgerOK {
		if v, err = verify(raw); err != nil {
			return nil, hw, hwOK, ledgerOK, err
		}
	}
	if hwOK {
		if hw, err = parseHighWater(hraw); err != nil {
			return nil, hw, hwOK, ledgerOK, err
		}
	}
	return v, hw, hwOK, ledgerOK, nil
}

// writeHighWater atomically writes the high-water mark of v; a failure is a LEDGER_WRITE_FAILED refusal.
func (l *Ledger) writeHighWater(v *view) error {
	data, _ := json.Marshal(highWater{Seq: v.seq, HeadDigest: v.head})
	if err := writeAtomic(l.fs, l.dir, highWaterName, data); err != nil {
		return refuse(approvalid.CodeLedgerWrite, "write the high-water file: %v", err)
	}
	return nil
}

// appendLocked appends entries (assigning seq and prev_digest), makes the ledger and then the high-water mark durable,
// and only then adopts the new in-memory view. On any failure the ledger is marked broken: the disk may or may not hold
// the new entries, so nothing more is accepted until a restart re-reads the disk (where RESERVED becomes UNCERTAIN).
func (l *Ledger) appendLocked(es ...entry) error {
	nv := &view{seq: l.v.seq, head: l.v.head}
	nv.newMaps()
	for _, m := range [][2]map[string]string{{nv.busyObj, l.v.busyObj}, {nv.blockedObj, l.v.blockedObj}, {nv.pendingObj, l.v.pendingObj}, {nv.boundObj, l.v.boundObj}} {
		for k, a := range m[1] {
			m[0][k] = a
		}
	}
	for k, r := range l.v.byApproval {
		c := *r
		nv.byApproval[k] = &c
	}
	for k, a := range l.v.busy {
		nv.busy[k] = a
	}
	for k, a := range l.v.blocked {
		nv.blocked[k] = a
	}
	for k, a := range l.v.occupied {
		nv.occupied[k] = a
	}
	raw := append([]byte(nil), l.v.raw...)
	for _, e := range es {
		e.Seq = nv.seq + 1
		e.PrevDigest = nv.head
		line, err := json.Marshal(e)
		if err != nil {
			return l.fail(refuse(approvalid.CodeLedgerWrite, "encode entry: %v", err))
		}
		ref := approvalid.Ref{ApprovalDigest: e.ApprovalDigest, DecisionDigest: e.DecisionDigest, Target: e.Target}
		if err := nv.apply(e, ref); err != nil {
			return l.fail(refuse(approvalid.CodeLedgerCorrupt, "internal: %v", err))
		}
		raw = append(append(raw, line...), '\n')
		nv.seq, nv.head = e.Seq, lineDigest(line)
	}
	nv.raw = raw
	if err := writeAtomic(l.fs, l.dir, ledgerName, raw); err != nil {
		return l.fail(refuse(approvalid.CodeLedgerWrite, "write the ledger: %v", err))
	}
	if err := l.writeHighWater(nv); err != nil {
		return l.fail(err)
	}
	l.v = nv
	return nil
}

// fail records err as the ledger's permanent failure, so every later mutation is refused, and returns err.
func (l *Ledger) fail(err error) error {
	l.broken = err
	return err
}

// guard runs before every mutation: the ledger must be open and healthy, and the disk must still be exactly what this
// process wrote (a changed or older ledger, or a newer high-water mark, is refused before anything is reserved).
func (l *Ledger) guard() error {
	if l.closed {
		return refuse(approvalid.CodeLedgerLocked, "the ledger is closed")
	}
	if l.broken != nil {
		return refuse(approvalid.CodeLedgerWrite, "an earlier write failed (%v); restart to re-read the disk", l.broken)
	}
	v, hw, hwOK, ledgerOK, err := l.readDisk()
	if err != nil {
		return l.fail(err)
	}
	if !ledgerOK || !hwOK {
		return l.fail(refuse(approvalid.CodeLedgerRollback, "a ledger file disappeared while open"))
	}
	if err := checkHighWater(v, hw); err != nil {
		return l.fail(err)
	}
	if v.seq != l.v.seq || v.head != l.v.head {
		return l.fail(refuse(approvalid.CodeLedgerCorrupt, "the ledger changed under this process"))
	}
	return nil
}

// Reserve durably reserves ref for a write that changes or removes an existing object. It returns nil only when the
// RESERVED entry and the high-water mark are on stable storage; the caller signs and sends only after that. Refusals:
// CodeBadRef, CodeAlreadyConsumed (the approval is present in any state), CodeTargetUncertain (an earlier write on the
// target ended UNCERTAIN and no resolution has closed it), CodeTargetOccupied, CodeTargetBusy (another RESERVED entry
// for the target, even for another approval).
func (l *Ledger) Reserve(ctx context.Context, ref approvalid.Ref) error {
	return l.reserve(ctx, ref, false)
}

// ReserveCreate is Reserve for a write that creates the object its target names. A create that completes with a 2xx
// status, or whose uncertain outcome is resolved as effected, leaves the target occupied: a second create for the same
// logical target is refused with CodeTargetOccupied until the target is released.
func (l *Ledger) ReserveCreate(ctx context.Context, ref approvalid.Ref) error {
	return l.reserve(ctx, ref, true)
}

// ReserveCreateRefs is ReserveCreate for a create whose desired state refers to parent objects: they must be bound and settled when the
// create is reserved (REFERENCE_NOT_BOUND otherwise), and the ledger records them in the entry, so that a delete of a parent is refused
// (HAS_DEPENDENTS) while the create holds its logical target. Both checks are made under the one ledger lock that takes the reservation.
func (l *Ledger) ReserveCreateRefs(ctx context.Context, ref approvalid.Ref, parents []string, realization string) error {
	if len(parents) == 0 {
		return l.reserve(ctx, ref, true)
	}
	return l.reserveEntry(ctx, ref, entry{Creates: true, Refs: strings.Join(parents, " "), Realization: realization})
}

// reserve is the common part of Reserve and ReserveCreate.
func (l *Ledger) reserve(ctx context.Context, ref approvalid.Ref, creates bool) error {
	return l.reserveEntry(ctx, ref, entry{Creates: creates})
}

// ReserveObject is Reserve for an update of an existing object: besides the target it takes the object lock, so that an update, a
// delete or an unresolved UNCERTAIN write on the same object, whatever its operation, refuses it.
func (l *Ledger) ReserveObject(ctx context.Context, ref approvalid.Ref, object string) error {
	return l.reserveEntry(ctx, ref, entry{Object: object})
}

// Deletion is what a delete reserves besides its target.
type Deletion struct {
	// Object is the lock key of the object the delete removes.
	Object string
	// Logical is the create-target key of the logical target the delete releases once the absence is closed.
	Logical string
	// Creator is the approval digest of the CIC create that occupies the logical target; empty for an object taken into
	// management without one (the controller then holds the proof of the binding).
	Creator string
}

// ReserveDelete is Reserve for a delete. It takes the object lock and checks the logical target: nothing may be running or
// unresolved on it, and when a create is named, that create must be the one that occupies it.
func (l *Ledger) ReserveDelete(ctx context.Context, ref approvalid.Ref, d Deletion) error {
	return l.reserveEntry(ctx, ref, entry{Object: d.Object, Deletes: true, Logical: d.Logical, Creator: d.Creator})
}

// Adoption is the binding an ADOPTED entry records.
type Adoption struct {
	// Object is the lock key of the adopted object and Logical the create-target key of the logical target it is bound to.
	Object, Logical string
	// EvidenceDigest is the digest of the evidence of the binding (the host's own read that shows the object under the logical name).
	EvidenceDigest string
	// Realization is the digest of the realization context the adoption is made under; empty for none.
	Realization string
	// Refs are the parent objects the adopted object is shown to be in (lock keys), taken from the host's own read: each must be bound, settled
	// and of the same realization, and holds back the delete of the parent while the adoption stands. Empty for an object with no parent.
	Refs []string
}

// Adopt records the authorised binding of an existing object to a logical target, exactly once for the approval. Nothing runs at the
// provider. The logical target becomes occupied as by a create, and the object is bound: a create of the same logical target, a second
// adoption of either, and a delete of the object that does not name this adoption are refused until a delete naming it is released. An
// object or logical target with a write running or unresolved cannot be adopted. The ledger does not judge the evidence.
func (l *Ledger) Adopt(ref approvalid.Ref, a Adoption) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.guard(); err != nil {
		return err
	}
	if !ref.Valid() || a.Object == "" || a.Logical == "" || !approvalid.ValidDigest(a.EvidenceDigest) || a.Realization != "" && !approvalid.ValidDigest(a.Realization) ||
		len(a.Refs) > 0 && (a.Realization == "" || !validRefs(strings.Join(a.Refs, " "))) {
		return refuse(approvalid.CodeBadRef, "the adoption is malformed")
	}
	if cur, ok := l.v.byApproval[ref.ApprovalDigest]; ok {
		return refuse(approvalid.CodeAlreadyConsumed, "the approval is already %s", cur.state)
	}
	for _, h := range []struct {
		m    map[string]string
		key  string
		code string
		why  string
	}{
		{l.v.blocked, ref.Target, approvalid.CodeTargetUncertain, "the target is blocked by an unresolved write"},
		{l.v.occupied, ref.Target, approvalid.CodeTargetOccupied, "the target is occupied"},
		{l.v.busy, ref.Target, approvalid.CodeTargetBusy, "the target is reserved"},
		{l.v.blocked, a.Logical, approvalid.CodeTargetUncertain, "the logical target is blocked by an unresolved UNCERTAIN write"},
		{l.v.occupied, a.Logical, approvalid.CodeTargetOccupied, "the logical target is occupied by the create or adoption"},
		{l.v.busy, a.Logical, approvalid.CodeTargetBusy, "the logical target is reserved by a running write"},
		{l.v.blockedObj, a.Object, approvalid.CodeTargetUncertain, "the object is blocked by an unresolved UNCERTAIN write"},
		{l.v.pendingObj, a.Object, approvalid.CodeTargetOccupied, "the object is held by an accepted write whose effect is not closed"},
		{l.v.busyObj, a.Object, approvalid.CodeTargetBusy, "the object is reserved by a running write"},
		{l.v.boundObj, a.Object, approvalid.CodeTargetOccupied, "the object is already bound by an adoption"},
	} {
		if other, ok := h.m[h.key]; ok {
			return refuse(h.code, "%s (approval %s)", h.why, other)
		}
	}
	if other, ok := l.v.createWithoutIdentity(scopeOf(a.Logical)); ok {
		return refuse(approvalid.CodeTargetUncertain, "the create %s in the scope has no shown identity: the object may be it under another name; bind it first", other)
	}
	if len(a.Refs) > 0 {
		if err := l.v.checkParents(a.Refs, a.Realization); err != nil {
			return refuse(approvalid.CodeReferenceNotBound, "%v", err)
		}
	}
	return l.appendLocked(entry{State: StateAdopted, ApprovalDigest: ref.ApprovalDigest, DecisionDigest: ref.DecisionDigest, Target: ref.Target,
		Object: a.Object, Logical: a.Logical, EvidenceDigest: a.EvidenceDigest, Realization: a.Realization, Refs: strings.Join(a.Refs, " ")})
}

// reserveEntry reserves ref with the marks of tmpl.
func (l *Ledger) reserveEntry(ctx context.Context, ref approvalid.Ref, tmpl entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := l.guard(); err != nil {
		return err
	}
	if !ref.Valid() {
		return refuse(approvalid.CodeBadRef, "the ref is malformed")
	}
	if tmpl.Deletes && (tmpl.Object == "" || tmpl.Logical == "") || tmpl.Object != "" && tmpl.Creates {
		return refuse(approvalid.CodeBadRef, "a delete names its object and its logical target")
	}
	if cur, ok := l.v.byApproval[ref.ApprovalDigest]; ok {
		return refuse(approvalid.CodeAlreadyConsumed, "the approval is already %s", cur.state)
	}
	if other, ok := l.v.blocked[ref.Target]; ok {
		return refuse(approvalid.CodeTargetUncertain, "an earlier write on the target ended UNCERTAIN (approval %s) and is not resolved", other)
	}
	if other, ok := l.v.occupied[ref.Target]; ok {
		return refuse(approvalid.CodeTargetOccupied, "the target is occupied by the create of approval %s", other)
	}
	if other, ok := l.v.busy[ref.Target]; ok {
		return refuse(approvalid.CodeTargetBusy, "the target is reserved by approval %s", other)
	}
	if tmpl.Object != "" {
		if other, ok := l.v.blockedObj[tmpl.Object]; ok {
			return refuse(approvalid.CodeTargetUncertain, "an earlier write on the object ended UNCERTAIN (approval %s) and is not resolved", other)
		}
		if other, ok := l.v.pendingObj[tmpl.Object]; ok {
			return refuse(approvalid.CodeTargetOccupied, "the object is held by the accepted write %s whose effect is not closed", other)
		}
		if other, ok := l.v.busyObj[tmpl.Object]; ok {
			return refuse(approvalid.CodeTargetBusy, "the object is reserved by approval %s", other)
		}
	}
	if tmpl.Refs != "" {
		if !validRefs(tmpl.Refs) {
			return refuse(approvalid.CodeBadRef, "the parent objects of a create are malformed")
		}
		if !approvalid.ValidDigest(tmpl.Realization) {
			return refuse(approvalid.CodeBadRef, "a create with parents names the realization it is made under")
		}
		if err := l.v.checkParents(strings.Fields(tmpl.Refs), tmpl.Realization); err != nil {
			return refuse(approvalid.CodeReferenceNotBound, "%v", err)
		}
	}
	if tmpl.Deletes {
		if dep := l.v.dependentOf(tmpl.Object); dep != "" {
			return refuse(approvalid.CodeHasDependents, "the object is referred to by the create %s: it is deleted first", dep)
		}
		if other, ok := l.v.blocked[tmpl.Logical]; ok {
			return refuse(approvalid.CodeTargetUncertain, "the logical target is blocked by the UNCERTAIN approval %s", other)
		}
		if other, ok := l.v.busy[tmpl.Logical]; ok {
			return refuse(approvalid.CodeTargetBusy, "the logical target is reserved by approval %s", other)
		}
		if tmpl.Creator != "" && l.v.occupied[tmpl.Logical] != tmpl.Creator {
			return refuse(approvalid.CodeBadRef, "the logical target is not occupied by the create the delete names")
		}
		if bound, ok := l.v.boundObj[tmpl.Object]; ok && bound != tmpl.Creator {
			return refuse(approvalid.CodeTargetOccupied, "the object is bound by the adoption %s, which the delete does not name", bound)
		}
		if a := l.v.byApproval[tmpl.Creator]; tmpl.Creator != "" && a != nil && a.adopted && (a.object != tmpl.Object || a.logical != tmpl.Logical) {
			return refuse(approvalid.CodeBadRef, "the adoption the delete names binds another object or logical target")
		}
		if a := l.v.byApproval[tmpl.Creator]; tmpl.Creator != "" && a != nil && a.boundObject != "" && a.boundObject != tmpl.Object {
			return refuse(approvalid.CodeBadRef, "the create the delete names is bound to another object")
		}
	}
	tmpl.State, tmpl.ApprovalDigest, tmpl.DecisionDigest, tmpl.Target = StateReserved, ref.ApprovalDigest, ref.DecisionDigest, ref.Target
	return l.appendLocked(tmpl)
}

// Resolution is what authorises the closing of an UNCERTAIN write. The ledger records it and does not judge it: whether
// the evidence shows the outcome and whether the resolver approval is valid is the verifier's and the controller's work.
type Resolution struct {
	// Outcome is OutcomeEffected or OutcomeNotEffected.
	Outcome string
	// EvidenceDigest is the digest of the evidence the outcome rests on.
	EvidenceDigest string
	// ResolutionDigest is the digest of the resolution document the resolver approval was given for.
	ResolutionDigest string
	// ResolverApprovalDigest is the Approval that authorised the resolution. It is consumed by it.
	ResolverApprovalDigest string
}

// Resolve records the resolution of an UNCERTAIN approval, exactly once. The uncertain approval stays consumed and is
// never reserved again; the resolver approval is consumed too. A NOT_EFFECTED resolution frees the target. An EFFECTED
// resolution frees it as well, except for a create, whose logical target is then occupied. Time passing, or another
// approval for the target, does not do this.
func (l *Ledger) Resolve(ref approvalid.Ref, r Resolution) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.guard(); err != nil {
		return err
	}
	if !ref.Valid() {
		return refuse(approvalid.CodeBadRef, "the ref is malformed")
	}
	if r.Outcome != OutcomeEffected && r.Outcome != OutcomeNotEffected {
		return refuse(approvalid.CodeBadRef, "the outcome is not %s or %s", OutcomeEffected, OutcomeNotEffected)
	}
	for _, d := range []string{r.EvidenceDigest, r.ResolutionDigest, r.ResolverApprovalDigest} {
		if !approvalid.ValidDigest(d) {
			return refuse(approvalid.CodeBadRef, "the resolution holds a digest that is malformed")
		}
	}
	cur, ok := l.v.byApproval[ref.ApprovalDigest]
	if !ok || cur.ref != ref {
		return refuse(approvalid.CodeBadRef, "no uncertain entry matches the ref")
	}
	if cur.state != StateUncertain {
		return refuse(approvalid.CodeNotUncertain, "the approval is %s, not UNCERTAIN", cur.state)
	}
	if r.ResolverApprovalDigest == ref.ApprovalDigest {
		return refuse(approvalid.CodeBadRef, "an approval cannot resolve its own uncertainty")
	}
	if other, ok := l.v.byApproval[r.ResolverApprovalDigest]; ok {
		return refuse(approvalid.CodeAlreadyConsumed, "the resolver approval is already %s", other.state)
	}
	return l.appendLocked(entry{State: StateResolved, ApprovalDigest: ref.ApprovalDigest, DecisionDigest: ref.DecisionDigest,
		Target: ref.Target, Outcome: r.Outcome, EvidenceDigest: r.EvidenceDigest, ResolutionDigest: r.ResolutionDigest,
		ResolverApprovalDigest: r.ResolverApprovalDigest})
}

// transition validates that ref is the RESERVED entry and appends the terminal entry.
func (l *Ledger) transition(ref approvalid.Ref, e entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.guard(); err != nil {
		return err
	}
	if !ref.Valid() {
		return refuse(approvalid.CodeBadRef, "the ref is malformed")
	}
	cur, ok := l.v.byApproval[ref.ApprovalDigest]
	if !ok || cur.ref != ref {
		return refuse(approvalid.CodeBadRef, "no reservation matches the ref")
	}
	if cur.state != StateReserved {
		return refuse(approvalid.CodeAlreadyConsumed, "the approval is already %s", cur.state)
	}
	e.ApprovalDigest, e.DecisionDigest, e.Target = ref.ApprovalDigest, ref.DecisionDigest, ref.Target
	return l.appendLocked(e)
}

// Complete records the outcome of the write for a RESERVED approval, exactly once. status is the HTTP status (100..599).
func (l *Ledger) Complete(ref approvalid.Ref, status int, etag, opcRequestID string) error {
	if status < 100 || status > 599 || len(etag) > maxField || len(opcRequestID) > maxField || !utf8.ValidString(etag+opcRequestID) {
		return refuse(approvalid.CodeBadRef, "the outcome is malformed")
	}
	return l.transition(ref, entry{State: StateCompleted, Status: status, ETag: etag, OPCRequestID: opcRequestID})
}

// Request records that the provider accepted the delete of a RESERVED approval (a 2xx answer), exactly once. The object stays
// locked and the logical target occupied: the provider's acceptance is not the end of the object.
func (l *Ledger) Request(ref approvalid.Ref, status int, etag, opcRequestID string) error {
	if status < 200 || status > 299 || len(etag) > maxField || len(opcRequestID) > maxField || !utf8.ValidString(etag+opcRequestID) {
		return refuse(approvalid.CodeBadRef, "the outcome is malformed")
	}
	return l.transition(ref, entry{State: StateRequested, Status: status, ETag: etag, OPCRequestID: opcRequestID})
}

// Closing is what authorises the release of an accepted delete. The ledger records it and does not judge it: whether the evidence
// shows the absence and whether the closing approval is valid is the controller's and the verifier's work.
type Closing struct {
	// EvidenceDigest is the digest of the retained evidence of the absence.
	EvidenceDigest string
	// ClosingDigest is the digest of the closing decision the approval was given for.
	ClosingDigest string
	// ClosingApprovalDigest is the approval that authorised the release; it is consumed by it.
	ClosingApprovalDigest string
}

// Release closes the delete or update of ref, exactly once, when the provider accepted it (a delete REQUESTED, or an uncertain delete or
// update resolved as effected): the object lock ends and, for a delete, the logical target it occupied is free again. Nothing else frees
// it. Whether the evidence of the closing shows what it must, and whether its Approval is valid, is the controller's and the verifier's work.
func (l *Ledger) Release(ref approvalid.Ref, c Closing) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.guard(); err != nil {
		return err
	}
	if !ref.Valid() {
		return refuse(approvalid.CodeBadRef, "the ref is malformed")
	}
	for _, d := range []string{c.EvidenceDigest, c.ClosingDigest, c.ClosingApprovalDigest} {
		if !approvalid.ValidDigest(d) {
			return refuse(approvalid.CodeBadRef, "the closing holds a digest that is malformed")
		}
	}
	cur, ok := l.v.byApproval[ref.ApprovalDigest]
	if !ok || cur.ref != ref || cur.object == "" {
		return refuse(approvalid.CodeBadRef, "no delete or update matches the ref")
	}
	if !cur.effected || l.v.pendingObj[cur.object] != ref.ApprovalDigest {
		return refuse(approvalid.CodeNotUncertain, "the write is %s: only an accepted delete, or an accepted update whose uncertainty was resolved, can be released", cur.state)
	}
	if other, ok := l.v.byApproval[c.ClosingApprovalDigest]; ok {
		return refuse(approvalid.CodeAlreadyConsumed, "the closing approval is already %s", other.state)
	}
	return l.appendLocked(entry{State: StateReleased, ApprovalDigest: ref.ApprovalDigest, DecisionDigest: ref.DecisionDigest, Target: ref.Target,
		EvidenceDigest: c.EvidenceDigest, ResolutionDigest: c.ClosingDigest, ResolverApprovalDigest: c.ClosingApprovalDigest})
}

// Ending is what ends a binding that stands no longer because its object was removed outside the relay.
type Ending struct {
	// Binding is the approval digest of the adoption, or of the create bound to its object, whose binding is ended.
	Binding string
	// EvidenceDigest is the digest of the retained evidence of the absence.
	EvidenceDigest string
}

// End ends the binding g.Binding, exactly once for the approval ref (the Approval of the ending, which it consumes): the logical target and
// the object lock it held are free again. It is not a delete: nothing is sent to the provider, and the ledger does not judge the evidence. The
// binding must hold its target and object, with nothing running, unresolved or accepted-and-open on either, and no create or adoption that
// refers to the object may still hold its own target (its dependents are ended first). The binding's own entries stay as history.
func (l *Ledger) End(ref approvalid.Ref, g Ending) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.guard(); err != nil {
		return err
	}
	if !ref.Valid() || !approvalid.ValidDigest(g.Binding) || !approvalid.ValidDigest(g.EvidenceDigest) {
		return refuse(approvalid.CodeBadRef, "the ending is malformed")
	}
	if cur, ok := l.v.byApproval[ref.ApprovalDigest]; ok {
		return refuse(approvalid.CodeAlreadyConsumed, "the approval is already %s", cur.state)
	}
	b, ok := l.v.byApproval[g.Binding]
	if !ok || b.ended || !(b.adopted || b.creates && b.boundObject != "") {
		return refuse(approvalid.CodeBadRef, "no adoption or bound create that holds its binding matches the approval")
	}
	object, logical := b.object, b.logical
	if !b.adopted {
		object, logical = b.boundObject, b.ref.Target
	}
	if l.v.occupied[logical] != g.Binding || l.v.boundObj[object] != g.Binding {
		return refuse(approvalid.CodeBadRef, "the binding does not hold its logical target and object")
	}
	for _, h := range []struct {
		m    map[string]string
		key  string
		code string
		why  string
	}{
		{l.v.busy, logical, approvalid.CodeTargetBusy, "the logical target is reserved by a running write"},
		{l.v.blocked, logical, approvalid.CodeTargetUncertain, "the logical target is blocked by an unresolved UNCERTAIN write"},
		{l.v.busyObj, object, approvalid.CodeTargetBusy, "the object is reserved by a running write"},
		{l.v.blockedObj, object, approvalid.CodeTargetUncertain, "the object is blocked by an unresolved UNCERTAIN write"},
		{l.v.pendingObj, object, approvalid.CodeTargetOccupied, "the object is held by an accepted write whose effect is not closed"},
	} {
		if other, held := h.m[h.key]; held {
			return refuse(h.code, "%s (approval %s)", h.why, other)
		}
	}
	if dep := l.v.dependentOf(object); dep != "" {
		return refuse(approvalid.CodeHasDependents, "the object is referred to by %s, which still holds its logical target: end the dependent first", dep)
	}
	return l.appendLocked(entry{State: StateEnded, ApprovalDigest: ref.ApprovalDigest, DecisionDigest: ref.DecisionDigest, Target: ref.Target,
		Object: object, Logical: logical, Creator: g.Binding, EvidenceDigest: g.EvidenceDigest})
}

// MarkRefused records that the host refused the write of a RESERVED approval before anything was handed to the transport,
// exactly once. code is the host's refusal code and interactionDigest the digest of its interaction record. The approval is
// consumed for good; the target is free and needs no resolution. Use it only for a refusal the engine itself reports as made
// before the transport; every other end of a write that did not complete is MarkUncertain.
func (l *Ledger) MarkRefused(ref approvalid.Ref, code, interactionDigest string) error {
	if code == "" || len(code) > maxField || !utf8.ValidString(code) || !approvalid.ValidDigest(interactionDigest) {
		return refuse(approvalid.CodeBadRef, "the refusal is malformed")
	}
	return l.transition(ref, entry{State: StateRefused, Reason: code, EvidenceDigest: interactionDigest})
}

// MarkUncertain records that the outcome of the write is not known, for a RESERVED approval, exactly once. The approval
// is never usable again.
func (l *Ledger) MarkUncertain(ref approvalid.Ref, reason string) error {
	if reason == "" || len(reason) > maxField || !utf8.ValidString(reason) {
		return refuse(approvalid.CodeBadRef, "the reason is malformed")
	}
	return l.transition(ref, entry{State: StateUncertain, Reason: reason})
}

// Head returns the seq and head digest of the ledger (the value an execution evidence records).
func (l *Ledger) Head() (uint64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.v.seq, l.v.head
}

// Close releases the lock. A RESERVED entry still open stays RESERVED on disk and becomes UNCERTAIN on the next Open.
func (l *Ledger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	l.unlock()
	return nil
}

// State returns the state of the approval in the ledger ("" and false if it is not present).
func (l *Ledger) State(approvalDigest string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.v.byApproval[approvalDigest]
	if !ok {
		return "", false
	}
	return r.state, true
}

// Binding returns the object and logical-target keys an ADOPTED approval binds. false when the approval is not an adoption on the ledger.
func (l *Ledger) Binding(approvalDigest string) (object, logical string, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, found := l.v.byApproval[approvalDigest]
	if !found || !r.adopted || r.ended {
		return "", "", false
	}
	return r.object, r.logical, true
}

// BindingOf returns the approval, the object key and the logical-target key of the binding an adoption, or a create bound to its object,
// holds. false when the approval is neither, when a create has no shown identity, or when its binding was ended. It is a read of the ledger.
func (l *Ledger) BindingOf(approvalDigest string) (ref approvalid.Ref, object, logical string, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, found := l.v.byApproval[approvalDigest]
	if !found || r.ended {
		return approvalid.Ref{}, "", "", false
	}
	switch {
	case r.adopted:
		return r.ref, r.object, r.logical, l.v.occupied[r.logical] == approvalDigest
	case r.creates && r.boundObject != "":
		return r.ref, r.boundObject, r.ref.Target, l.v.occupied[r.ref.Target] == approvalDigest
	}
	return approvalid.Ref{}, "", "", false
}

// scopeOf returns the scope of a create-target key "<operation>|create@<scope>/<logical>"; "" for any other form.
func scopeOf(key string) string {
	i := strings.Index(key, "|create@")
	if i < 0 {
		return ""
	}
	rest := key[i+len("|create@"):]
	if j := strings.IndexByte(rest, '/'); j > 0 {
		return rest[:j]
	}
	return ""
}

// createWithoutIdentity returns a create of the scope whose object may exist but whose identity is not shown: one that took effect (COMPLETED
// or RESOLVED as effected) and is not BOUND, or one that is UNCERTAIN and unresolved. Until its object is named, an object listed under another
// name may be it, and an adoption of that object would bind it a second time. It is an admission rule of the running ledger, not an invariant of
// its format: a ledger that holds an adoption beside such a create still opens.
func (v *view) createWithoutIdentity(scope string) (string, bool) {
	if scope == "" {
		return "", false
	}
	for digest, r := range v.byApproval {
		if !r.creates || r.boundObject != "" || scopeOf(r.ref.Target) != scope {
			continue
		}
		switch {
		case r.state == StateUncertain, (r.state == StateCompleted || r.state == StateResolved) && v.occupied[r.ref.Target] == digest:
			return digest, true
		}
	}
	return "", false
}

// Binding of a create is the object a BOUND entry bound to it.
type Binding struct {
	// Object is the lock key of the object and EvidenceDigest the digest of the evidence that names it (the host's own read).
	Object, EvidenceDigest string
	// Realization is the digest of the realization context the binding is made under; empty for none.
	Realization string
}

// BindCreated records the identity of the object a create made, exactly once for the create. The create must have taken effect (COMPLETED with a
// 2xx status, or RESOLVED as effected) and still hold its logical target. The object must be free of any running, unresolved, accepted or bound
// state: an object already bound by an adoption or another create is not bound again. The ledger does not judge the evidence.
func (l *Ledger) BindCreated(approvalDigest string, b Binding) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.guard(); err != nil {
		return err
	}
	if b.Object == "" || len(b.Object) > maxField || !approvalid.ValidDigest(b.EvidenceDigest) || b.Realization != "" && !approvalid.ValidDigest(b.Realization) {
		return refuse(approvalid.CodeBadRef, "the binding is malformed")
	}
	cur, ok := l.v.byApproval[approvalDigest]
	if !ok || !cur.creates {
		return refuse(approvalid.CodeBadRef, "no create of this approval is on the ledger")
	}
	if cur.boundObject != "" {
		return refuse(approvalid.CodeAlreadyConsumed, "the create is already bound")
	}
	if (cur.state != StateCompleted && cur.state != StateResolved) || l.v.occupied[cur.ref.Target] != approvalDigest {
		return refuse(approvalid.CodeTargetUncertain, "the create is %s and does not hold its logical target: it is not shown to have taken effect", cur.state)
	}
	for _, h := range []struct {
		m    map[string]string
		code string
		why  string
	}{
		{l.v.blockedObj, approvalid.CodeTargetUncertain, "the object is blocked by an unresolved UNCERTAIN write"},
		{l.v.pendingObj, approvalid.CodeTargetOccupied, "the object is held by an accepted write whose effect is not closed"},
		{l.v.busyObj, approvalid.CodeTargetBusy, "the object is reserved by a running write"},
		{l.v.boundObj, approvalid.CodeTargetOccupied, "the object is already bound"},
	} {
		if other, ok := h.m[b.Object]; ok {
			return refuse(h.code, "%s (approval %s)", h.why, other)
		}
	}
	return l.appendLocked(entry{State: StateBound, ApprovalDigest: approvalDigest, DecisionDigest: cur.ref.DecisionDigest, Target: cur.ref.Target,
		Object: b.Object, EvidenceDigest: b.EvidenceDigest, Realization: b.Realization})
}

// CreateRef returns the reference of a create that took effect and is not bound: the target the identity is read for. false for any other.
func (l *Ledger) CreateRef(approvalDigest string) (approvalid.Ref, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.v.byApproval[approvalDigest]
	if !ok || !r.creates || r.boundObject != "" || (r.state != StateCompleted && r.state != StateResolved) || l.v.occupied[r.ref.Target] != approvalDigest {
		return approvalid.Ref{}, false
	}
	return r.ref, true
}

// BoundObject returns the object a create is bound to; false when its identity is not shown.
func (l *Ledger) BoundObject(approvalDigest string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.v.byApproval[approvalDigest]
	if !ok || r.boundObject == "" {
		return "", false
	}
	return r.boundObject, true
}

// BoundOf answers, for the logical target a create or an adoption occupies (the create-target key), the object bound to it and the approval
// that holds it. It is a read of the ledger and records nothing: ok is false, with a reason, when nothing holds the target, when what holds it
// has no shown identity, or when the object is not settled (a write on it is running, unresolved or accepted and not closed).
func (l *Ledger) BoundOf(logical, realization string) (object, approval, reason string, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ap, held := l.v.occupied[logical]
	if !held {
		return "", "", "no create or adoption holds the logical target: it was never realised, or its object was deleted and released", false
	}
	r := l.v.byApproval[ap]
	obj := r.boundObject
	if r.adopted {
		obj = r.object
	}
	if obj == "" {
		return "", ap, "the object the target holds has no shown identity: it is not bound", false
	}
	if err := l.v.checkParents([]string{obj}, realization); err != nil {
		return "", ap, err.Error(), false
	}
	return obj, ap, "", true
}

// LogicalOf answers the create-target key of the logical target that holds object (a create bound to it, or an adoption of it), "" when
// nothing does. It is a read of the ledger and records nothing.
func (l *Ledger) LogicalOf(object string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	ap, ok := l.v.boundObj[object]
	if !ok {
		return ""
	}
	r := l.v.byApproval[ap]
	if r.adopted {
		return r.logical
	}
	return r.ref.Target
}
