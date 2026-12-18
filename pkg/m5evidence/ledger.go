package m5evidence

import (
	"bytes"
	"encoding/json"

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
	// outcome, evidence, resolution and resolver belong to a RESOLVED entry only.
	outcome, evidence, resolution, resolver string
}

// ledgerKeys are the members a ledger line may carry.
var ledgerKeys = map[string]bool{
	"seq": true, "state": true, "approval_digest": true, "decision_digest": true, "target": true, "status": true,
	"etag": true, "opc_request_id": true, "reason": true, "prev_digest": true,
	"creates": true, "outcome": true, "evidence_digest": true, "resolution_digest": true, "resolver_approval_digest": true,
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
		e.outcome, _ = m["outcome"].(string)
		e.evidence, _ = m["evidence_digest"].(string)
		e.resolution, _ = m["resolution_digest"].(string)
		e.resolver, _ = m["resolver_approval_digest"].(string)
		if _, has := m["creates"]; has && !e.creates {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: creates is present but not true", n)
		}
		if st != "RESOLVED" && (e.outcome != "" || e.resolution != "" || e.resolver != "") || st != "RESOLVED" && st != "REFUSED" && e.evidence != "" {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: resolution members on a state that is not RESOLVED", n)
		}
		if st != "RESERVED" && e.creates {
			return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: the creates mark is only for RESERVED", n)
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
			state[e.approval] = st
			busy[e.target] = e.approval
			creates[e.approval] = e.creates
		case "COMPLETED", "UNCERTAIN":
			if state[e.approval] != "RESERVED" {
				return nil, nil, refuse(approvalid.CodeLedgerCorrupt, "entry %d: a transition for an approval that is not reserved", n)
			}
			state[e.approval] = st
			delete(busy, e.target)
			if st == "UNCERTAIN" {
				blocked[e.target] = e.approval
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
		} else {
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
