package m5evidence

import (
	"io/fs"

	"centralrelay/pkg/approvalid"
)

// stepSet checks this execution against the other executions of the evidence set: one Approval is consumed once, and
// the ledger head only moves forward between the executions, each head being a member of this execution's ledger chain.
// The guarantee covers only the executions listed in evidence_set.json; without that file no cross-execution claim is made.
func (r *run) stepSet() *refusal {
	raw, err := fs.ReadFile(r.fsys, "evidence_set.json")
	if err != nil {
		return nil // no evidence set supplied: the reuse and head checks make no claim beyond the ledger itself
	}
	m, err := decodeObject(raw)
	if err != nil {
		return numberRefusal("evidence_set.json", err, ReasonEvidenceMalformed)
	}
	arr, ok := m["executions"].([]any)
	if !ok || len(m) != 1 {
		return refuse(ReasonEvidenceMalformed, "evidence_set.json must hold exactly executions, an array")
	}
	type exec struct {
		approval, head string
		seq            int64
	}
	var execs []exec
	own := 0
	for i, e := range arr {
		em, ok := e.(map[string]any)
		ad, _ := em["approval_digest"].(string)
		seq, sok := ledgerInt(em, "ledger_seq")
		head, _ := em["ledger_head"].(string)
		if !ok || len(em) != 3 || !approvalid.ValidDigest(ad) || !sok || seq < 1 || !approvalid.ValidDigest(head) {
			return refuse(ReasonEvidenceMalformed, "evidence_set.json: execution %d is not {approval_digest, ledger_seq, ledger_head}", i)
		}
		if ad == r.apRef.ApprovalDigest {
			own++
		}
		execs = append(execs, exec{ad, head, seq})
	}
	if own > 1 {
		return refuse(ReasonApprovalReused, "the Approval appears in %d executions of the evidence set", own)
	}
	if own == 0 {
		return refuse(ReasonChainGap, "this execution is not listed in the evidence set")
	}
	var lastSeq int64
	for i, e := range execs {
		if i > 0 && e.seq <= lastSeq {
			return refuse(ReasonLedgerHeadRegressed, "execution %d: the ledger sequence %d does not advance past %d", i, e.seq, lastSeq)
		}
		lastSeq = e.seq
		if e.approval == r.apRef.ApprovalDigest && uint64(e.seq) != r.completed {
			return refuse(ReasonLedgerHeadRegressed, "execution %d: its recorded ledger position %d is not that of its COMPLETED entry (%d)", i, e.seq, r.completed)
		}
		if uint64(e.seq) <= r.ledgerSeq && r.ledgerDigs[e.seq-1] != e.head {
			return refuse(ReasonLedgerHeadRegressed, "execution %d: its ledger head is not a member of this execution's ledger chain", i)
		}
	}
	return nil
}
