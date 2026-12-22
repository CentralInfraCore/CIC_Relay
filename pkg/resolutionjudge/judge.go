// Package resolutionjudge decides, from retained evidence, whether an uncertain create took effect. It implements the judge seam of
// the controller (controlledwrite.EvidenceJudge) and of the offline verifier (m5evidence.EvidenceJudge) with one rule, so that the
// run and the audit cannot disagree.
//
// What a listing shows, and what it does not. A listing shows the CURRENT STATE of a scope: which elements it holds now. It does not
// show what caused the state. One element of the name shows that an object of that name exists, not that the create under judgement
// made it (another actor may have, or an earlier request may complete later). No element shows that none is there now, not that the
// create did not happen (it may still be in flight, or may have been made and removed). So the judge separates the observation of
// the present from the causal outcome of the execution:
//
//   - EFFECTED is decided only when the unique element of the name carries the correlation the create put into the object: the member
//     CorrelationField equal to the digest of the uncertain Approval. The marker is the host's own: the controller adds it, at the
//     create target's pinned correlation path, to the desired state it derives the request body from (the caller cannot set it); an element that has the name but not the marker is an object of unproven origin, and the write stays uncertain.
//   - NOT_EFFECTED is never decided from a listing. Absence now is not a closure of the request. The Decision is refused and the write
//     stays UNCERTAIN until a form of evidence that closes the request (not only observes the present) is defined and judged.
//
// Where the listing comes from, and that it is whole. The evidence is a CICResolutionReadV1 document that carries the exact response
// body of the host's list read, the host's interaction record of that read (form 3) and the response-headers document the record
// digests. The judge checks, with the pinned read (operation, path, the scope and name in the query, the paging header), that the
// record is an allowed GET of that read answered 200, that the body and the headers document are the bytes the record digests, that
// the headers document is bound to the same body, and that the paging header is verifiably ABSENT in it (present or unobservable is
// not completeness). Nothing about origin or completeness is read from a claim of the document. The elements, the scope and the name
// are taken from the body and the Decision's target.
//
// Not established here: that the record is the host's own and is part of the run. That is shown by the record's digest being in the
// interaction list of a verified artifact (see ReadInteractionDigest), not by the document that carries it.
package resolutionjudge

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/hostsign"
)

// The two outcomes a ResolutionDecision states.
const (
	// outcomeEffected states that the create took effect.
	outcomeEffected = "EFFECTED"
	// outcomeNotEffected states that it did not.
	outcomeNotEffected = "NOT_EFFECTED"
)

// Kind is the kind of the evidence document.
const Kind = "CICResolutionReadV1"

// Judge judges resolution evidence of creates of one pinned operation, read by one pinned list read.
type Judge struct {
	// Operation is the pinned create operation: the target of a Decision is "<Operation>|create@<scope>/<name>".
	Operation string
	// NameField is the member of a listed element that holds the logical name.
	NameField string
	// CorrelationField is the member of a listed element that holds the marker the create put into the object: the digest of the
	// Approval that authorised it. A dotted path ("freeformTags.cic_approval") names a member of an object member.
	CorrelationField string
	// ReadOperation and ReadPath are the pinned list read: the operation of the send policy and the path it is made at.
	ReadOperation, ReadPath string
	// ScopeQueryKey and NameQueryKey are the query keys that carry the scope and the logical name; the query of the read is exactly these two.
	ScopeQueryKey, NameQueryKey string
	// PagingHeader is the response header whose presence says another page exists; it must be verifiably absent.
	PagingHeader string
}

// ErrEvidence is wrapped by every refusal of the judge.
var ErrEvidence = errors.New("resolutionjudge: the evidence does not decide the outcome")

// refuse builds the judge's refusal.
func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrEvidence, fmt.Sprintf(format, a...))
}

// document is the strict shape of the evidence.
type document struct {
	Kind          string          `json:"kind"`
	ScopeID       string          `json:"scope_id"`
	LogicalTarget string          `json:"logical_target"`
	Interaction   hostsign.Record `json:"interaction"`
	HeadersB64    string          `json:"headers_doc_b64"`
	BodyB64       string          `json:"body_b64"`
}

// sha is the sha256: digest of the bytes.
func sha(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }

// decode reads the evidence of the resolution read strictly.
func decode(evidence []byte) (*document, []byte, []byte, error) { return decodeKind(evidence, Kind) }

// decodeKind reads the evidence strictly as a document of the given kind.
func decodeKind(evidence []byte, kind string) (*document, []byte, []byte, error) {
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	var doc document
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, nil, refuse("not a %s: %v", kind, err)
	}
	if dec.More() {
		return nil, nil, nil, refuse("trailing data after the document")
	}
	if doc.Kind != kind {
		return nil, nil, nil, refuse("kind is %q, not %s", doc.Kind, kind)
	}
	body, err := base64.StdEncoding.Strict().DecodeString(doc.BodyB64)
	if err != nil || doc.BodyB64 == "" {
		return nil, nil, nil, refuse("body_b64 is not standard base64")
	}
	hdoc, err := base64.StdEncoding.Strict().DecodeString(doc.HeadersB64)
	if err != nil || doc.HeadersB64 == "" {
		return nil, nil, nil, refuse("headers_doc_b64 is not standard base64")
	}
	return &doc, body, hdoc, nil
}

// elementValue is the string at the dotted path of an element: "a.b" is the member b of the object member a. A path that leads
// nowhere has no value; a value that is not a string is an error.
func elementValue(el map[string]json.RawMessage, path string) (string, bool, error) {
	cur := el
	parts := strings.Split(path, ".")
	for i, p := range parts {
		raw, has := cur[p]
		if !has {
			return "", false, nil
		}
		if i == len(parts)-1 {
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return "", false, err
			}
			return s, true, nil
		}
		var next map[string]json.RawMessage
		if err := json.Unmarshal(raw, &next); err != nil {
			return "", false, nil
		}
		cur = next
	}
	return "", false, nil
}

// ReadInteractionDigest returns the digest of the host's interaction record the evidence carries: the digest to look for in the
// interaction list of the artifact that made the read.
func ReadInteractionDigest(evidence []byte) (string, error) {
	if list, _, err := SplitAdoption(evidence); err == nil {
		evidence = list
	}
	doc, _, _, err := decode(evidence)
	if err != nil {
		return "", err
	}
	d, err := hostsign.RecordDigest(doc.Interaction)
	if err != nil {
		return "", refuse("the interaction record has no digest: %v", err)
	}
	return d, nil
}

// ReadRecord returns the interaction record the evidence carries, as the document states it. It is not shown to be the host's own.
func ReadRecord(evidence []byte) (hostsign.Record, error) {
	doc, _, _, err := decode(evidence)
	if err != nil {
		return hostsign.Record{}, err
	}
	return doc.Interaction, nil
}

// checkRead binds the record, the headers document and the body to the pinned read and to each other.
func (j Judge) checkRead(doc *document, body, hdoc []byte) error {
	r := doc.Interaction
	query := map[string]string{j.NameQueryKey: doc.LogicalTarget}
	if j.ScopeQueryKey != "" { // a read of a provider that filters by the object alone carries no scope
		query[j.ScopeQueryKey] = doc.ScopeID
	}
	wantQuery := sha([]byte(hostsign.CanonicalQuery(query)))
	if r.Decision != "allowed" || r.Method != "GET" || r.Status == nil || *r.Status != 200 {
		return refuse("the read is not an allowed GET answered 200")
	}
	if r.Intent.Operation != j.ReadOperation {
		return refuse("the read is of %q, not the pinned %q", r.Intent.Operation, j.ReadOperation)
	}
	if r.PathSHA256 != sha([]byte(j.ReadPath)) {
		return refuse("the read is not of the pinned path")
	}
	if r.RecordVersion != hostsign.RecordFormHeaders || r.QuerySHA256 == nil || r.ResponseHeadersSHA256 == nil {
		return refuse("the record is not a form 3 record: the query and the response headers are not bound")
	}
	if *r.QuerySHA256 != wantQuery {
		return refuse("the read was not made for this scope and name")
	}
	if r.ResponseBodySHA256 == nil || *r.ResponseBodySHA256 != sha(body) {
		return refuse("the body is not the response the record digests")
	}
	if *r.ResponseHeadersSHA256 != sha(hdoc) {
		return refuse("the headers document is not the one the record digests")
	}
	var h struct {
		Kind    string  `json:"kind"`
		BodySHA *string `json:"response_body_sha256"`
		Headers map[string]struct {
			State string `json:"state"`
		} `json:"headers"`
	}
	if err := json.Unmarshal(hdoc, &h); err != nil || h.Kind != hostsign.HeadersKind {
		return refuse("the headers document is not a %s", hostsign.HeadersKind)
	}
	if h.BodySHA == nil || *h.BodySHA != sha(body) {
		return refuse("the headers document is bound to another response body")
	}
	hv, named := h.Headers[j.PagingHeader]
	if !named || hv.State != hostsign.HeaderAbsent {
		return refuse("the paging header %q is not verifiably absent (%q): the listing is not shown to be whole", j.PagingHeader, hv.State)
	}
	return nil
}

// Judge implements the seam: nil only when the evidence shows exactly the outcome and the target of the Decision.
func (j Judge) Judge(d *approval.ResolutionDecision, evidence []byte) error {
	if d == nil || j.Operation == "" || j.NameField == "" || j.CorrelationField == "" || j.ReadOperation == "" || j.ReadPath == "" ||
		j.ScopeQueryKey == "" || j.NameQueryKey == "" || j.PagingHeader == "" {
		return refuse("the judge or the Decision is not set")
	}
	doc, body, hdoc, err := decode(evidence)
	if err != nil {
		return err
	}
	if doc.ScopeID == "" || doc.LogicalTarget == "" || strings.ContainsAny(doc.ScopeID+doc.LogicalTarget, "|/") {
		return refuse("scope_id and logical_target are required and carry no separator")
	}
	if want := fmt.Sprintf("%s|create@%s/%s", j.Operation, doc.ScopeID, doc.LogicalTarget); d.Target != want {
		return refuse("the evidence is of %q, the Decision's target is %q", want, d.Target)
	}
	if d.Outcome == outcomeNotEffected {
		return refuse("a listing shows the present, not the request: absence now does not close an uncertain create (in flight, or made and removed), so it stays uncertain")
	}
	if d.Outcome != outcomeEffected {
		return refuse("the Decision's outcome %q is not one the judge knows", d.Outcome)
	}
	if err := j.checkRead(doc, body, hdoc); err != nil {
		return err
	}
	var items []json.RawMessage
	if err := json.Unmarshal(body, &items); err != nil || items == nil {
		return refuse("the response body is not a JSON array of elements")
	}
	named, marked := 0, 0
	for i, raw := range items {
		var el map[string]json.RawMessage
		if err := json.Unmarshal(raw, &el); err != nil {
			return refuse("element %d is not an object", i)
		}
		nameRaw, has := el[j.NameField]
		if !has {
			return refuse("element %d has no %q", i, j.NameField)
		}
		var name string
		if err := json.Unmarshal(nameRaw, &name); err != nil {
			return refuse("element %d: %q is not a string", i, j.NameField)
		}
		if name != doc.LogicalTarget {
			continue
		}
		named++
		mark, _, merr := elementValue(el, j.CorrelationField)
		if merr != nil {
			return refuse("element %d: %q is not a string", i, j.CorrelationField)
		}
		if mark == d.UncertainApprovalDigest {
			marked++
		}
	}
	if named > 1 {
		return refuse("%d elements carry the name: the scope does not hold one object of it", named)
	}
	if named == 0 {
		return refuse("the listing holds no object of the name: the create is not shown to have taken effect")
	}
	if marked == 0 {
		return refuse("an object of the name exists but does not carry the correlation of this create: it is not shown to be its result")
	}
	return nil
}

// Assemble builds the evidence document of a list read: the scope and the logical name it was made for, the host's interaction record
// of the read, the response-headers document the record digests and the exact response body. It judges nothing; the judge does.
func Assemble(scope, name string, rec hostsign.Record, headersDoc, body []byte) ([]byte, error) {
	return json.Marshal(document{Kind: Kind, ScopeID: scope, LogicalTarget: name, Interaction: rec,
		HeadersB64: base64.StdEncoding.EncodeToString(headersDoc), BodyB64: base64.StdEncoding.EncodeToString(body)})
}

// Origin makes a judge accept evidence only of a read the host itself made. The evidence names the digest of the host's
// interaction record of its list read; Known says whether the host holds a record of that digest. Without Known, or when the host
// does not hold it, nothing is decided: a record the document carries proves nothing about who wrote it.
type Origin struct {
	// Inner is the judge of the evidence's content.
	Inner interface {
		Judge(d *approval.ResolutionDecision, evidence []byte) error
	}
	// Known reports whether the host holds an interaction record with this digest; nil knows none.
	Known func(digest string) bool
}

// Judge implements the seam: the origin first, then the content.
func (o Origin) Judge(d *approval.ResolutionDecision, evidence []byte) error {
	digest, err := ReadInteractionDigest(evidence)
	if err != nil {
		return err
	}
	if o.Known == nil || !o.Known(digest) {
		return refuse("the host holds no interaction record %s: the read is not shown to be its own", digest)
	}
	if o.Inner == nil {
		return refuse("no judge of the content is set")
	}
	return o.Inner.Judge(d, evidence)
}
