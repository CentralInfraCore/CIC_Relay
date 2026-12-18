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
		"creates": nil, "outcome": nil, "evidence_digest": nil, "resolution_digest": nil, "resolver_approval_digest": nil},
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
}

// lineDigest returns the "sha256:<hex>" digest of one ledger line as stored, the value the next entry chains to.
func lineDigest(line []byte) string {
	sum := sha256.Sum256(line)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// newView returns the view of an empty ledger: its head is GenesisDigest and nothing is reserved.
func newView() *view {
	return &view{head: GenesisDigest, byApproval: map[string]*rec{}, busy: map[string]string{}, blocked: map[string]string{}, occupied: map[string]string{}}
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
	if e.State != StateResolved && e.State != StateRefused && e.EvidenceDigest != "" {
		return errors.New("only a RESOLVED or REFUSED entry carries an evidence digest")
	}
	if e.State != StateResolved && (e.Outcome != "" || e.ResolutionDigest != "" || e.ResolverApprovalDigest != "") {
		return errors.New("only a RESOLVED entry carries resolution fields")
	}
	if e.State != StateReserved && e.Creates {
		return errors.New("only a RESERVED entry carries the creates mark")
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
		v.byApproval[e.ApprovalDigest] = &rec{ref: ref, state: StateReserved, creates: e.Creates}
		v.busy[e.Target] = e.ApprovalDigest
	case StateCompleted, StateUncertain:
		if e.State == StateCompleted {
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
		if e.State == StateUncertain {
			// the target stays closed: nothing is in flight, but what the write did is not known
			v.blocked[e.Target] = e.ApprovalDigest
		} else if cur.creates && e.Status >= 200 && e.Status < 300 {
			v.occupied[e.Target] = e.ApprovalDigest
		}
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
		v.byApproval[e.ResolverApprovalDigest] = &rec{
			ref:   approvalid.Ref{ApprovalDigest: e.ResolverApprovalDigest, DecisionDigest: e.ResolutionDigest, Target: e.Target},
			state: StateResolverUsed,
		}
		if e.Outcome == OutcomeEffected && cur.creates {
			v.occupied[e.Target] = e.ApprovalDigest
		}
	default:
		return fmt.Errorf("unknown state %q", clip(e.State))
	}
	return nil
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
	nv := &view{seq: l.v.seq, head: l.v.head, byApproval: map[string]*rec{}, busy: map[string]string{}, blocked: map[string]string{}, occupied: map[string]string{}}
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

// reserve is the common part of Reserve and ReserveCreate.
func (l *Ledger) reserve(ctx context.Context, ref approvalid.Ref, creates bool) error {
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
	return l.appendLocked(entry{State: StateReserved, ApprovalDigest: ref.ApprovalDigest,
		DecisionDigest: ref.DecisionDigest, Target: ref.Target, Creates: creates})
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
