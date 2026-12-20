package hostsign

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// RecordIntent is the intent a host interaction record carries.
type RecordIntent struct {
	Operation     string `json:"operation"`
	ResourceID    string `json:"resource_id"`
	BindingDigest string `json:"binding_digest"`
	// ApprovalDigest and DecisionDigest name the Approval and the Decision a write was authorised by. They are written only by a
	// policy that records the write link (record_write_link), only for a write, and always together; a record without them
	// digests as before.
	ApprovalDigest *string `json:"approval_digest,omitempty"`
	DecisionDigest *string `json:"decision_digest,omitempty"`
}

// Record is one host-interaction record (wire: host-interaction-record.schema.json, contract SS-04).
// The host writes it, never the guest; every call is recorded, denied and failed ones too.
type Record struct {
	InteractionID        string       `json:"interaction_id"`
	Seq                  int          `json:"seq"`
	Decision             string       `json:"decision"` // allowed | denied | failed
	Code                 *string      `json:"code"`
	Method               string       `json:"method"`
	Host                 string       `json:"host"`
	PathSHA256           string       `json:"path_sha256"`
	RequestBodySHA256    *string      `json:"request_body_sha256"`
	Status               *int         `json:"status"`
	ResponseBodySHA256   *string      `json:"response_body_sha256"`
	PolicyDigest         string       `json:"policy_digest"`
	ProfileDigest        string       `json:"profile_digest"`
	SigningProfileDigest string       `json:"signing_profile_digest"`
	Intent               RecordIntent `json:"intent"`
	// SignedAt is the host clock's time at which the request was signed, RFC 3339 in UTC: the instant the request's date
	// header names. It is not evidence that the request was sent or received. Written only under a policy with record_signed_at; absent, the record's bytes are what they were before the
	// member existed. It is the relay's own clock, not an independent time.
	SignedAt *string `json:"signed_at,omitempty"`
	// RecordVersion names the record form: absent for the form every record had before, RecordFormQuery for the form that carries
	// QuerySHA256. It is written exactly when the pinned policy has the same record_version, so a verifier compares the two and a
	// record of one form is never read under the other's rules.
	RecordVersion int `json:"record_version,omitempty"`
	// QuerySHA256 is the digest of the canonical query of the request that was signed (CanonicalQuery, "" for none), the query
	// counterpart of PathSHA256. It is part of form 2 and only of it. The values themselves never enter the record: a verifier
	// recomputes the digest from the request the execution made.
	QuerySHA256 *string `json:"query_sha256,omitempty"`
	// ResponseHeadersSHA256 is the digest of the response-headers document (ResponseHeadersDocument) of this interaction: for each
	// header the pinned policy names, present, absent or unobservable, bound to the body digest of the same response. Form 3 only.
	ResponseHeadersSHA256 *string `json:"response_headers_sha256,omitempty"`
}

// The record forms. Form 1 is the absence of record_version.
const (
	// RecordFormQuery is record_version 2: record_version and the digest of the request's query.
	RecordFormQuery = 2
	// RecordFormHeaders is record_version 3: form 2 and the digest of the response-headers document.
	RecordFormHeaders = 3
)

// ErrSeqGapOrOrder is returned by InteractionsDigest for a list that is not contiguous from 0.
var ErrSeqGapOrOrder = errors.New("SEQ_GAP_OR_ORDER")

// ErrBadValue is returned by RecordBytes for a value with a line break or a non-ASCII byte.
var ErrBadValue = errors.New("BAD_VALUE")

// recVal is a helper of the cic-flow.send host capability.
func recVal(s *string) string {
	if s == nil {
		return "null"
	}
	return *s
}

// asciiLine is a helper of the cic-flow.send host capability.
func asciiLine(s string) (string, error) {
	if strings.ContainsAny(s, "\n\r") {
		return "", ErrBadValue
	}
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7f {
			return "", ErrBadValue
		}
	}
	return s, nil
}

// RecordBytes is the fixed-order `key=value` line form of a record whose sha256 is the record digest.
func RecordBytes(r Record) ([]byte, error) {
	status := "null"
	if r.Status != nil {
		status = strconv.Itoa(*r.Status)
	}
	pairs := [][2]string{
		{"interaction_id", r.InteractionID}, {"seq", strconv.Itoa(r.Seq)}, {"decision", r.Decision},
		{"code", recVal(r.Code)}, {"method", r.Method}, {"host", r.Host}, {"path_sha256", r.PathSHA256},
		{"request_body_sha256", recVal(r.RequestBodySHA256)}, {"status", status},
		{"response_body_sha256", recVal(r.ResponseBodySHA256)}, {"policy_digest", r.PolicyDigest},
		{"profile_digest", r.ProfileDigest}, {"signing_profile_digest", r.SigningProfileDigest},
		{"intent.operation", r.Intent.Operation}, {"intent.resource_id", r.Intent.ResourceID},
		{"intent.binding_digest", r.Intent.BindingDigest},
	}
	if r.Intent.ApprovalDigest != nil && r.Intent.DecisionDigest != nil {
		pairs = append(pairs, [2]string{"intent.approval_digest", *r.Intent.ApprovalDigest}, [2]string{"intent.decision_digest", *r.Intent.DecisionDigest})
	} else if r.Intent.ApprovalDigest != nil || r.Intent.DecisionDigest != nil {
		return nil, ErrBadValue
	}
	if r.SignedAt != nil {
		pairs = append(pairs, [2]string{"signed_at", *r.SignedAt})
	}
	switch {
	case r.RecordVersion == RecordFormQuery && r.QuerySHA256 != nil && r.ResponseHeadersSHA256 == nil:
		pairs = append(pairs, [2]string{"record_version", strconv.Itoa(r.RecordVersion)}, [2]string{"query_sha256", *r.QuerySHA256})
	case r.RecordVersion == RecordFormHeaders && r.QuerySHA256 != nil && r.ResponseHeadersSHA256 != nil:
		pairs = append(pairs, [2]string{"record_version", strconv.Itoa(r.RecordVersion)}, [2]string{"query_sha256", *r.QuerySHA256},
			[2]string{"response_headers_sha256", *r.ResponseHeadersSHA256})
	case r.RecordVersion != 0 || r.QuerySHA256 != nil || r.ResponseHeadersSHA256 != nil:
		return nil, ErrBadValue // a form is its version and its member together, or neither
	}
	var b strings.Builder
	for _, kv := range pairs {
		v, err := asciiLine(kv[1])
		if err != nil {
			return nil, ErrBadValue
		}
		b.WriteString(kv[0] + "=" + v + "\n")
	}
	return []byte(b.String()), nil
}

// RecordDigest is sha256:<hex> of RecordBytes.
func RecordDigest(r Record) (string, error) {
	b, err := RecordBytes(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// InteractionsDigest is the list digest (the ProofTrace V2 host_interactions.digest):
// sha256 over "CICHOSTINTv1\ncount=<n>\n" and one "<seq>:sha256:<record digest hex>\n" line per
// record. The sequence must be contiguous from 0, in order.
func InteractionsDigest(records []Record) (string, error) {
	for i, r := range records {
		if r.Seq != i {
			return "", ErrSeqGapOrOrder
		}
	}
	var b strings.Builder
	b.WriteString("CICHOSTINTv1\ncount=" + strconv.Itoa(len(records)) + "\n")
	for _, r := range records {
		d, err := RecordDigest(r)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "%d:%s\n", r.Seq, d)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Item is one entry of a step's interaction list: either a send record of this package, or a record of another host
// capability, sealed by its owner into its exact bytes under a header line.
type Item struct {
	// Send is the sign+send record; nil for a sealed item.
	Send *Record
	// Header is the first line of a sealed item's bytes: the name of its record form.
	Header string
	// Sealed are the exact bytes of a sealed item.
	Sealed []byte
}

// MarshalJSON writes a send record as itself and a sealed item as {"<header>": "<bytes>"}.
func (it Item) MarshalJSON() ([]byte, error) {
	if it.Send != nil {
		return json.Marshal(it.Send)
	}
	return json.Marshal(map[string]string{it.Header: string(it.Sealed)})
}

// digest is the item's digest in the list, checked against its position.
func (it Item) digest(pos int) (string, error) {
	if it.Send != nil {
		if it.Send.Seq != pos {
			return "", ErrSeqGapOrOrder
		}
		return RecordDigest(*it.Send)
	}
	if it.Header == "" || !strings.HasPrefix(string(it.Sealed), it.Header+"\n") {
		return "", ErrBadValue
	}
	sum := sha256.Sum256(it.Sealed)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// ItemsDigest is the CICHOSTINTv1 list digest over items of any kind, in one gapless sequence. The sequence number inside a
// sealed item is its owner's to write (AppendSealed hands it out) and the verifier's to check.
func ItemsDigest(items []Item) (string, error) {
	var b strings.Builder
	b.WriteString("CICHOSTINTv1\ncount=" + strconv.Itoa(len(items)) + "\n")
	for i, it := range items {
		d, err := it.digest(i)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "%d:%s\n", i, d)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Log is the ordered host-interaction log of one scope (the WP-05 step binding takes it from
// here: Drain returns the records so far and starts a new list at seq 0).
type Log struct {
	mu    sync.Mutex
	items []Item
	// related holds, by related operation and object, the identifier the host derived in this step from a single-page list answer (see
	// OperationPolicy.RelatedFrom); a later list answer that proves nothing removes it.
	related map[string]string
	// base is the position of the first item: a log that continues the numbering of an earlier life of the same host starts above it.
	base int
}

// logScopeKey is the context key of a scoped log.
type logScopeKey struct{}

// WithLog returns a context whose host interactions are recorded in l instead of the engine's own log.
func WithLog(ctx context.Context, l *Log) context.Context {
	return context.WithValue(ctx, logScopeKey{}, l)
}

// LogFrom returns the scoped log of ctx, if any.
func LogFrom(ctx context.Context) (*Log, bool) {
	l, ok := ctx.Value(logScopeKey{}).(*Log)
	return l, ok && l != nil
}

// NewLog returns an empty log.
func NewLog() *Log { return &Log{} }

// NewLogFrom returns an empty log whose first record takes the position base. A host that keeps its records durably continues the
// numbering after a restart, so that the position of a record says which came first across the restart too. Such a log is not a
// run's list: InteractionsDigest and ItemsDigest, which count from 0, are not defined over it.
func NewLogFrom(base int) *Log {
	if base < 0 {
		base = 0
	}
	return &Log{base: base}
}

// Append assigns seq and interaction_id, stores the record and returns it with its digest.
func (l *Log) Append(r Record) (Record, string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r.Seq = l.base + len(l.items)
	r.InteractionID = fmt.Sprintf("i-%04d", r.Seq+1)
	d, err := RecordDigest(r)
	if err != nil {
		return Record{}, "", err
	}
	stored := r
	l.items = append(l.items, Item{Send: &stored})
	return r, d, nil
}

// AppendSealed gives seal the next position of the list and stores the bytes it returns under header. Nothing is stored if
// seal fails or the bytes do not start with the header line.
func (l *Log) AppendSealed(header string, seal func(seq int) ([]byte, error)) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, err := seal(l.base + len(l.items))
	if err != nil {
		return err
	}
	it := Item{Header: header, Sealed: append([]byte(nil), b...)}
	if _, err := it.digest(len(l.items)); err != nil {
		return err
	}
	l.items = append(l.items, it)
	return nil
}

// Items returns a copy of the whole list so far.
func (l *Log) Items() []Item {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Item(nil), l.items...)
}

// Records returns a copy of the send records so far.
func (l *Log) Records() []Record { return sendRecords(l.Items()) }

// sendRecords picks the send records of a list.
func sendRecords(items []Item) []Record {
	var out []Record
	for _, it := range items {
		if it.Send != nil {
			out = append(out, *it.Send)
		}
	}
	return out
}

// Drain returns the send records so far and resets the log (the next entry gets seq 0).
func (l *Log) Drain() []Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := sendRecords(l.items)
	l.items = nil
	return out
}

// Digest is the list digest of the current list.
func (l *Log) Digest() (string, error) { return ItemsDigest(l.Items()) }
