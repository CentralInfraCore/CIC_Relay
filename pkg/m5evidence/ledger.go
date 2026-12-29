package m5evidence

import (
	"bytes"
	"encoding/json"
	"strings"

	"centralrelay/pkg/approvalid"
)

// genesisDigest is the prev_digest of the first ledger entry.
const genesisDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// ledgerEntry is one decoded line of the consumption ledger.
type ledgerEntry struct {
	seq      uint64
	state    string
	approval string
	decision string
	target   string
	status   int
	etag     string
	opc      string
	reason   string
	// creates marks a RESERVED entry of a create.
	creates bool
	// object, deletes, logical and creator are the marks of the RESERVED entry of an update or a delete (see the ledger).
	object, logical, creator string
	deletes                  bool
	// refs are the parent objects a create depends on, as the ledger recorded them (lock keys separated by one space).
	refs string
	// realization is the realization context digest of a BOUND or ADOPTED entry, or of a create with refs.
	realization string
	// outcome, evidence, resolution and resolver belong to a RESOLVED entry only.
	outcome, evidence, resolution, resolver string
}

// validLedgerRefs says whether refs is a list of lock keys separated by single spaces, without a key twice.
func validLedgerRefs(refs string) bool {
	seen := map[string]bool{}
	for _, k := range strings.Split(refs, " ") {
		if !strings.HasPrefix(k, "obj|") || len(k) == len("obj|") || seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}

// ledgerKeys are the members a ledger line may carry.
var ledgerKeys = map[string]bool{
	"seq": true, "state": true, "approval_digest": true, "decision_digest": true, "target": true, "status": true,
	"etag": true, "opc_request_id": true, "reason": true, "prev_digest": true,
	"creates": true, "object": true, "deletes": true, "logical": true, "creator": true, "refs": true, "realization": true, "outcome": true, "evidence_digest": true, "resolution_digest": true, "resolver_approval_digest": true,
}

// ledgerInt reads a non-negative integer member of a decoded ledger line.
func ledgerInt(m map[string]any, key string) (int64, bool) {
	n, ok := m[key].(json.Number)
	if !ok {
		return 0, false
	}
	v, err := n.Int64()
	return v, err == nil && v >= 0
}

// parseLedger reads the ledger bytes line by line: strict members, a dense sequence, the hash chain from the genesis
// digest, and the forward-only state machine. It returns the entries and the digest of the chain after each entry.
func parseLedger(raw []byte) ([]ledgerEntry, []string, *refusal) {
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "the ledger is empty or does not end with a newline")
	}
	var entries []ledgerEntry
	var heads []string
	prev := genesisDigest
	state := map[string]string{}    // approval_digest -> state
	busy := map[string]string{}     // target -> approval_digest
	blocked := map[string]string{}  // target -> UNCERTAIN approval_digest that no resolution has closed
	occupied := map[string]string{} // target -> approval_digest of the create that realised it
	creates := map[string]bool{}    // approval_digest -> the entry was a create
	// the object locks and the delete marks of an approval, as the ledger keeps them
	busyObj, blockedObj, pendingObj := map[string]string{}, map[string]string{}, map[string]string{}
	boundObj := map[string]string{}      // object -> approval_digest of the ADOPTED entry that binds it
	adopters := map[string]ledgerEntry{} // approval_digest -> its ADOPTED entry
	boundTo := map[string]string{}       // approval_digest of a create -> the object its BOUND entry names
	marks := map[string]ledgerEntry{}    // approval_digest -> its RESERVED entry
	effected := map[string]bool{}        // approval_digest -> the delete was accepted by the provider
	endedBinding := map[string]bool{}    // approval_digest of an adoption or a bound create -> an ENDED entry ended its binding
	// a create's parents, and the target it holds: while the create runs, is unresolved or realised, its parents cannot be deleted
	realOf := map[string]string{} // approval_digest of a BOUND create or ADOPTED entry -> its realization
	parents := map[string][]string{}
	targetOf := map[string]string{}
	dependent := func(object string) string {
		for ap, ps := range parents {
			t := targetOf[ap]
			if busy[t] != ap && blocked[t] != ap && occupied[t] != ap {
				continue
			}
			for _, p := range ps {
				if p == object {
					return ap
				}
			}
		}
		return ""
	}
	for i, line := range bytes.Split(raw[:len(raw)-1], []byte{'\n'}) {
		n := uint64(i + 1)
		m, err := decodeObject(line)
		if err != nil {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: %v", n, err)
		}
		for k := range m {
			if !ledgerKeys[k] {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: unknown member %q", n, k)
			}
		}
		seq, sok := ledgerInt(m, "seq")
		st, _ := m["state"].(string)
		e := ledgerEntry{seq: uint64(seq), state: st}
		e.approval, _ = m["approval_digest"].(string)
		e.decision, _ = m["decision_digest"].(string)
		e.target, _ = m["target"].(string)
		e.etag, _ = m["etag"].(string)
		e.opc, _ = m["opc_request_id"].(string)
		e.reason, _ = m["reason"].(string)
		e.creates, _ = m["creates"].(bool)
		e.object, _ = m["object"].(string)
		e.logical, _ = m["logical"].(string)
		e.creator, _ = m["creator"].(string)
		e.deletes, _ = m["deletes"].(bool)
		e.refs, _ = m["refs"].(string)
		e.realization, _ = m["realization"].(string)
		if _, has := m["deletes"]; has && !e.deletes {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: deletes is present but not true", n)
		}
		e.outcome, _ = m["outcome"].(string)
		e.evidence, _ = m["evidence_digest"].(string)
		e.resolution, _ = m["resolution_digest"].(string)
		e.resolver, _ = m["resolver_approval_digest"].(string)
		if _, has := m["creates"]; has && !e.creates {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: creates is present but not true", n)
		}
		if st == "ADOPTED" && (e.object == "" || e.logical == "" || e.creates || e.deletes || e.creator != "" || !approvalid.ValidDigest(e.evidence) || e.status != 0 || e.etag != "" || e.reason != "") {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: an ADOPTED entry names exactly its object, logical target and evidence", n)
		}
		if _, hasStatus := m["status"]; st == "ENDED" && (hasStatus || e.object == "" || e.logical == "" || e.creates || e.deletes || !approvalid.ValidDigest(e.creator) || !approvalid.ValidDigest(e.evidence) || e.refs != "" || e.realization != "" || e.etag != "" || e.opc != "" || e.reason != "") {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: an ENDED entry names exactly the binding it ends (its approval, object and logical target) and the digest of its evidence", n)
		}
		if st == "BOUND" && (e.object == "" || e.logical != "" || e.creates || e.deletes || e.creator != "" || !approvalid.ValidDigest(e.evidence) || e.status != 0 || e.etag != "" || e.reason != "") {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: a BOUND entry names exactly its object and the digest of its evidence", n)
		}
		if st != "RESOLVED" && st != "RELEASED" && (e.outcome != "" || e.resolution != "" || e.resolver != "") || st != "RESOLVED" && st != "REFUSED" && st != "RELEASED" && st != "ADOPTED" && st != "BOUND" && st != "ENDED" && e.evidence != "" {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: resolution members on a state that is not RESOLVED", n)
		}
		if st != "RESERVED" && st != "ADOPTED" && st != "BOUND" && st != "ENDED" && (e.creates || e.object != "" || e.deletes || e.logical != "" || e.creator != "") {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the creates, object and delete marks are only for RESERVED", n)
		}
		if e.realization != "" && (!approvalid.ValidDigest(e.realization) || st != "BOUND" && st != "ADOPTED" && !(st == "RESERVED" && e.creates && e.refs != "")) || (st == "RESERVED" || st == "ADOPTED") && e.refs != "" && e.realization == "" {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: a realization is a digest of a BOUND or ADOPTED entry or of a create with refs", n)
		}
		if e.refs != "" && (st != "RESERVED" && st != "ADOPTED" || st == "RESERVED" && !e.creates || e.deletes || !validLedgerRefs(e.refs)) {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: refs belong to a RESERVED create and name its parent objects, once each", n)
		}
		if st == "RESERVED" && (e.deletes && (e.object == "" || e.logical == "" || e.creates) || !e.deletes && (e.logical != "" || e.creator != "") || e.creates && e.object != "") {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the object and delete marks are inconsistent", n)
		}
		if s, ok := ledgerInt(m, "status"); ok {
			e.status = int(s)
		}
		if p, _ := m["prev_digest"].(string); !sok || e.seq != n || p != prev {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: a gap, a duplicate sequence number or a broken hash chain", n)
		}
		if !approvalid.ValidDigest(e.approval) || !approvalid.ValidDigest(e.decision) || e.target == "" {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: a malformed reference", n)
		}
		switch st {
		case "RESERVED":
			if _, seen := state[e.approval]; seen {
				return nil, nil, refuse(ReasonApprovalReused, "entry %d: the approval is reserved a second time", n)
			}
			if _, held := busy[e.target]; held {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the target is already reserved", n)
			}
			if _, held := blocked[e.target]; held {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the target is reserved while an UNCERTAIN write on it is not resolved", n)
			}
			if _, held := occupied[e.target]; held {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the target is reserved while an earlier create occupies it", n)
			}
			if e.object != "" {
				for _, held := range []map[string]string{busyObj, blockedObj, pendingObj} {
					if _, ok := held[e.object]; ok {
						return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the object is reserved while another write holds it", n)
					}
				}
			}
			for _, o := range strings.Fields(e.refs) {
				ap, ok := boundObj[o]
				if !ok {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the create refers to a parent object that is not bound", n)
				}
				if realOf[ap] != e.realization {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the create refers to a parent object bound under another realization", n)
				}
				for _, held := range []map[string]string{busyObj, blockedObj, pendingObj} {
					if _, ok := held[o]; ok {
						return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the create refers to a parent object that is not settled", n)
					}
				}
			}
			if e.deletes {
				if dep := dependent(e.object); dep != "" {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the delete removes an object that the create %s refers to", n, dep)
				}
				if _, ok := busy[e.logical]; ok {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the logical target is reserved", n)
				}
				if _, ok := blocked[e.logical]; ok {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the logical target is blocked by an UNCERTAIN write", n)
				}
				if e.creator != "" && occupied[e.logical] != e.creator {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the logical target is not occupied by the create the delete names", n)
				}
				if bound, ok := boundObj[e.object]; ok && bound != e.creator {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the object is bound by an adoption the delete does not name", n)
				}
				if a, ok := adopters[e.creator]; ok && (a.object != e.object || a.logical != e.logical) {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the adoption the delete names binds another object or logical target", n)
				}
				if b := boundTo[e.creator]; e.creator != "" && b != "" && b != e.object {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the create the delete names is bound to another object", n)
				}
			}
			state[e.approval] = st
			busy[e.target] = e.approval
			creates[e.approval] = e.creates
			marks[e.approval] = e
			if e.refs != "" {
				parents[e.approval], targetOf[e.approval] = strings.Fields(e.refs), e.target
			}
			if e.object != "" {
				busyObj[e.object] = e.approval
			}
		case "BOUND":
			if (state[e.approval] != "COMPLETED" && state[e.approval] != "RESOLVED") || !creates[e.approval] || boundTo[e.approval] != "" || occupied[e.target] != e.approval {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: a BOUND entry for a create that did not take effect, or is bound already", n)
			}
			if mk := marks[e.approval]; mk.decision != e.decision || mk.target != e.target {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the BOUND entry names another Decision or target than the create", n)
			}
			for _, h := range []map[string]string{busyObj, blockedObj, pendingObj, boundObj} {
				if _, held := h[e.object]; held {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the object is held while it is bound to a create", n)
				}
			}
			boundObj[e.object] = e.approval
			boundTo[e.approval] = e.object
			realOf[e.approval] = e.realization
		case "ADOPTED":
			if _, seen := state[e.approval]; seen {
				return nil, nil, refuse(ReasonApprovalReused, "entry %d: the approval adopts a second time", n)
			}
			for _, h := range []map[string]string{busy, blocked, occupied} {
				if _, held := h[e.target]; held {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the adoption's target is held", n)
				}
				if _, held := h[e.logical]; held {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the logical target is held while it is adopted", n)
				}
			}
			for _, h := range []map[string]string{busyObj, blockedObj, pendingObj, boundObj} {
				if _, held := h[e.object]; held {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the object is held while it is adopted", n)
				}
			}
			for _, o := range strings.Fields(e.refs) {
				ap, ok := boundObj[o]
				if !ok {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the adoption refers to a parent object that is not bound", n)
				}
				if realOf[ap] != e.realization {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the adoption refers to a parent object bound under another realization", n)
				}
				for _, held := range []map[string]string{busyObj, blockedObj, pendingObj} {
					if _, ok := held[o]; ok {
						return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the adoption refers to a parent object that is not settled", n)
					}
				}
			}
			if e.refs != "" {
				parents[e.approval] = strings.Fields(e.refs)
				targetOf[e.approval] = e.logical
			}
			state[e.approval] = st
			occupied[e.logical] = e.approval
			boundObj[e.object] = e.approval
			adopters[e.approval] = e
			realOf[e.approval] = e.realization
		case "COMPLETED", "UNCERTAIN", "REQUESTED":
			if state[e.approval] != "RESERVED" {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: a transition for an approval that is not reserved", n)
			}
			mk := marks[e.approval]
			if st == "REQUESTED" && (!mk.deletes || e.status < 200 || e.status > 299) {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: REQUESTED is a 2xx answer to a delete", n)
			}
			state[e.approval] = st
			delete(busy, e.target)
			if mk.object != "" {
				delete(busyObj, mk.object)
			}
			if st == "UNCERTAIN" {
				blocked[e.target] = e.approval
				if mk.object != "" {
					blockedObj[mk.object] = e.approval
				}
			} else if st == "REQUESTED" {
				effected[e.approval] = true
				pendingObj[mk.object] = e.approval
			} else if creates[e.approval] && e.status >= 200 && e.status < 300 {
				occupied[e.target] = e.approval
			}
		case "REFUSED":
			if state[e.approval] != "RESERVED" {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: a refusal for an approval that is not reserved", n)
			}
			if e.reason == "" || !approvalid.ValidDigest(e.evidence) || e.status != 0 || e.etag != "" || e.opc != "" {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: a refusal needs exactly a code and the digest of the interaction record", n)
			}
			state[e.approval] = st
			delete(busy, e.target)
			if mk := marks[e.approval]; mk.object != "" {
				delete(busyObj, mk.object)
			}
		case "RELEASED":
			mk := marks[e.approval]
			if mk.object == "" || !effected[e.approval] || pendingObj[mk.object] != e.approval || e.status != 0 || e.etag != "" || e.reason != "" || e.outcome != "" {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: a release of a write that is not accepted and held", n)
			}
			if !approvalid.ValidDigest(e.evidence) || !approvalid.ValidDigest(e.resolution) || !approvalid.ValidDigest(e.resolver) || e.resolver == e.approval {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: a release needs the digests of its evidence, closing and closing approval", n)
			}
			if _, seen := state[e.resolver]; seen {
				return nil, nil, refuse(ReasonApprovalReused, "entry %d: the closing approval was already used", n)
			}
			state[e.approval] = st
			state[e.resolver] = "RESOLVER_USED"
			delete(pendingObj, mk.object)
			delete(occupied, mk.logical)
			if a, ok := adopters[mk.creator]; ok && mk.deletes {
				delete(boundObj, a.object)
			} else if b := boundTo[mk.creator]; mk.deletes && b != "" {
				delete(boundObj, b)
			}
		case "ENDED":
			if _, seen := state[e.approval]; seen {
				return nil, nil, refuse(ReasonApprovalReused, "entry %d: the approval ends a binding a second time", n)
			}
			object, logical, held := "", "", false
			if a, ok := adopters[e.creator]; ok {
				object, logical, held = a.object, a.logical, true
			} else if b := boundTo[e.creator]; b != "" {
				object, logical, held = b, marks[e.creator].target, true
			}
			if !held || endedBinding[e.creator] || e.object != object || e.logical != logical || occupied[logical] != e.creator || boundObj[object] != e.creator {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: an ENDED entry for a binding that is not held, or that binds another object or logical target", n)
			}
			for _, h := range []struct {
				m   map[string]string
				key string
			}{{busy, logical}, {blocked, logical}, {busyObj, object}, {blockedObj, object}, {pendingObj, object}} {
				if _, ok := h.m[h.key]; ok {
					return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the binding is ended while a write holds it", n)
				}
			}
			if dep := dependent(object); dep != "" {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the binding is ended while the create or adoption %s refers to its object", n, dep)
			}
			state[e.approval] = st
			endedBinding[e.creator] = true
			delete(occupied, logical)
			delete(boundObj, object)
		case "RESOLVED":
			if state[e.approval] != "UNCERTAIN" || blocked[e.target] != e.approval {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: a resolution for an approval that is not UNCERTAIN", n)
			}
			if e.outcome != "EFFECTED" && e.outcome != "NOT_EFFECTED" {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: a resolution needs the outcome EFFECTED or NOT_EFFECTED", n)
			}
			if !approvalid.ValidDigest(e.evidence) || !approvalid.ValidDigest(e.resolution) || !approvalid.ValidDigest(e.resolver) {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: a resolution needs the digests of its evidence, document and resolver", n)
			}
			if _, seen := state[e.resolver]; seen {
				return nil, nil, refuse(ReasonApprovalReused, "entry %d: the resolver approval was already used", n)
			}
			state[e.approval] = st
			state[e.resolver] = "RESOLVER_USED"
			delete(blocked, e.target)
			if mk := marks[e.approval]; mk.object != "" {
				delete(blockedObj, mk.object)
				if e.outcome == "EFFECTED" { // a delete the provider took, or an update it accepted: the object stays held
					effected[e.approval] = true
					pendingObj[mk.object] = e.approval
				}
			}
			if e.outcome == "EFFECTED" && creates[e.approval] {
				occupied[e.target] = e.approval
			}
		default:
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: unknown state", n)
		}
		prev = sha256Hex(line)
		entries = append(entries, e)
		heads = append(heads, prev)
	}
	return entries, heads, nil
}

// stepLedger checks the ledger chain, the high-water mark and that the ledger records this execution as the result retained.
func (r *run) stepLedger() *refusal {
	entries, rf := r.ledgerBase()
	if rf != nil {
		return rf
	}
	var res, fin *ledgerEntry
	for i := range entries {
		e := &entries[i]
		if e.approval != r.apRef.ApprovalDigest {
			continue
		}
		if e.state == "RESERVED" {
			res = e
		} else if e.state != "BOUND" { // the identity of the object is a later entry of the create, not its outcome
			fin = e
		}
	}
	if res == nil || fin == nil || fin.state != "COMPLETED" {
		return refuse(ReasonChainGap, "the ledger has no reserved and completed entry for this Approval")
	}
	if res.creates != r.creates {
		return refuse(ReasonChainGap, "the ledger reserved this Approval as another kind of write (create or update) than the package")
	}
	if res.decision != r.apRef.DecisionDigest || res.target != r.apRef.Target {
		return refuse(ReasonChainGap, "the ledger entry names another Decision or target than the verified Approval")
	}
	if fin.status != r.execStatus || fin.etag != r.execETag || fin.opc != r.execOPC {
		return refuse(ReasonChainGap, "the ledger outcome differs from the retained execution result")
	}
	r.completed = fin.seq
	return nil
}

// ledgerBase parses the retained ledger and checks it against the high-water mark; it keeps the chain digests.
func (r *run) ledgerBase() ([]ledgerEntry, *refusal) {
	entries, heads, rf := parseLedger(r.files["ledger.log"])
	if rf != nil {
		return nil, rf
	}
	r.ledgerDigs = heads
	r.ledgerSeq = uint64(len(entries))
	hw, err := decodeObject(r.files["ledger.highwater"])
	if err != nil {
		return nil, numberRefusal("ledger.highwater", err, ReasonEvidenceMalformed)
	}
	hs, ok := ledgerInt(hw, "seq")
	hd, _ := hw["head_digest"].(string)
	if !ok || len(hw) != 2 || hs < 1 {
		return nil, refuse(ReasonEvidenceMalformed, "ledger.highwater must be {seq, head_digest} with seq >= 1")
	}
	if uint64(hs) > r.ledgerSeq || heads[hs-1] != hd {
		return nil, refuse(ReasonLedgerHeadRegressed, "the ledger does not contain the recorded high-water mark %d (a rollback or a fork)", hs)
	}
	return entries, nil
}
