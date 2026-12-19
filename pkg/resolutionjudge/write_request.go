package resolutionjudge

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/hostsign"
)

// WriteRequestKind is the kind of the evidence of what became of one create or update request: the host's own record of it.
const WriteRequestKind = "CICWriteRequestEvidenceV0"

// WriteRequestJudge decides, for an UNCERTAIN create or update, what the provider answered to the request, from the host's own record
// of that request and from nothing else. It is the delete's DeleteRequestJudge for the other two writes, and it keeps the same three
// claims apart.
//
// Three claims are never one. (1) The provider ACCEPTED the request: an answer the operation pins as an acceptance. (2) The operation
// COMPLETED: the change happened. (3) The state after it is the state the Decision asked for. This judge can say (1), and the
// negative of it, that the provider REFUSED the request, and only that. It says nothing of (2) or (3); an accepted update therefore
// leaves its object held, and a created object is shown by the correlation marker and not by an answer.
//
// What it decides.
//   - For a create, only NOT_EFFECTED: the provider refused the request, by an answer the create operation pins as a refusal. Whether
//     a create took effect is shown by the marker the host put in the body (Judge), under the trust conditions of that judge, never by
//     a status; a request that was accepted (or one whose answer is not pinned) decides nothing here.
//   - For an update, EFFECTED (the provider accepted it) by a pinned acceptance, NOT_EFFECTED (it refused) by a pinned refusal.
//
// Which answers are the one and the other is the SEMANTICS OF THE PINNED PROVIDER OPERATION, set by the operator (AcceptedStatuses,
// RefusedStatuses), never a class of HTTP status: any other status, no status, and a record that is not linked to the very request the
// Decision names decide nothing.
//
// Not established here: that the record is the host's own beyond Known (the host's authenticated log). The request body is tied: the
// record's digest of what it sent must be the digest of the body the host retained of this very write (BodyOf).
type WriteRequestJudge struct {
	// Creates selects the create form: the target is "<Operation>|create@<scope>/<name>" and the request is a POST at Path; otherwise
	// the target is "<Operation>|<resource id>" and the request is Method at PathTemplate with the id put in.
	Creates bool
	// Operation and BindingDigest are the operator's pinned write.
	Operation, BindingDigest string
	// Method is the HTTP method of the write.
	Method string
	// Path is the create's collection path; PathTemplate and Placeholder are the update's path with the id's place.
	Path, PathTemplate, Placeholder string
	// AcceptedStatuses and RefusedStatuses are the operation's pinned answers.
	AcceptedStatuses, RefusedStatuses []int
	// Known reports whether the host's own log holds an interaction record with the digest.
	Known func(digest string) bool
	// BodyOf returns the digest of the request body the host retained of the write an Approval authorised (the exact bytes it handed to
	// the sender). The host's record of the request must digest that same body: a record of another request body is no evidence of this one.
	BodyOf func(approvalDigest string) (string, bool)
}

// writeRequestDoc is the strict shape of the evidence.
type writeRequestDoc struct {
	Kind        string          `json:"kind"`
	Interaction hostsign.Record `json:"interaction"`
}

// AssembleWriteRequest builds the evidence document from the host's record of a write request.
func AssembleWriteRequest(rec hostsign.Record) ([]byte, error) {
	b, err := json.Marshal(writeRequestDoc{Kind: WriteRequestKind, Interaction: rec})
	if err != nil {
		return nil, refuse("the evidence cannot be assembled: %v", err)
	}
	return b, nil
}

// WriteRequestDigest returns the digest of the host's interaction record the evidence carries.
func WriteRequestDigest(evidence []byte) (string, error) {
	doc, err := decodeWriteRequest(evidence)
	if err != nil {
		return "", err
	}
	return hostsign.RecordDigest(doc.Interaction)
}

// decodeWriteRequest reads the evidence strictly: one document, no unknown members, no trailing data.
func decodeWriteRequest(evidence []byte) (*writeRequestDoc, error) {
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	var doc writeRequestDoc
	if err := dec.Decode(&doc); err != nil {
		return nil, refuse("the write-request evidence is not a document of the pinned shape: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, refuse("the write-request evidence has data after the document")
	}
	if doc.Kind != WriteRequestKind {
		return nil, refuse("the evidence is of kind %q, not %q", doc.Kind, WriteRequestKind)
	}
	return &doc, nil
}

// set reports whether the judge is fully pinned.
func (j WriteRequestJudge) set() bool {
	if j.Operation == "" || j.BindingDigest == "" || j.Method == "" || j.Known == nil || j.BodyOf == nil || len(j.AcceptedStatuses) == 0 || len(j.RefusedStatuses) == 0 {
		return false
	}
	if j.Creates {
		return j.Path != ""
	}
	return j.PathTemplate != "" && j.Placeholder != ""
}

// Judge implements the judge seam of the controller for the targets of creates (refusal only) and updates.
func (j WriteRequestJudge) Judge(d *approval.ResolutionDecision, evidence []byte) error {
	if d == nil || !j.set() {
		return refuse("the write-request judge is not set")
	}
	doc, err := decodeWriteRequest(evidence)
	if err != nil {
		return err
	}
	var path, id string
	if j.Creates {
		if !strings.HasPrefix(d.Target, j.Operation+"|create@") {
			return refuse("the target %q is not a create of %s", d.Target, j.Operation)
		}
		if d.Outcome != outcomeNotEffected {
			return refuse("a create took effect is shown by the correlation marker in a listing, not by the provider's answer to the request")
		}
		path = j.Path
	} else {
		id = strings.TrimPrefix(d.Target, j.Operation+"|")
		if id == d.Target || id == "" || strings.ContainsAny(id, "|@/") {
			return refuse("the target %q is not an update of one object of %s", d.Target, j.Operation)
		}
		path = strings.Replace(j.PathTemplate, j.Placeholder, id, 1)
	}
	r := doc.Interaction
	switch {
	case r.Decision != "allowed":
		return refuse("the host's record is %q, not an allowed request", r.Decision)
	case r.Method != j.Method || r.PathSHA256 != sha([]byte(path)):
		return refuse("the record is not the %s of %s", j.Method, path)
	case r.Intent.Operation != j.Operation || r.Intent.BindingDigest != j.BindingDigest || (!j.Creates && r.Intent.ResourceID != id):
		return refuse("the record is not of the pinned operation, object and binding")
	case r.Intent.ApprovalDigest == nil || r.Intent.DecisionDigest == nil ||
		*r.Intent.ApprovalDigest != d.UncertainApprovalDigest || *r.Intent.DecisionDigest != d.UncertainDecisionDigest:
		return refuse("the record is not linked to the write the Decision names: another request is no evidence of this one")
	case r.Status == nil:
		return refuse("the record carries no status: no answer of the provider is shown")
	case r.RequestBodySHA256 == nil:
		return refuse("the record carries no digest of a request body: a write has one")
	}
	if body, ok := j.BodyOf(d.UncertainApprovalDigest); !ok || *r.RequestBodySHA256 != body {
		return refuse("the record digests another request body than the one the host retained of this write")
	}
	digest, err := hostsign.RecordDigest(r)
	if err != nil {
		return refuse("the record has no digest: %v", err)
	}
	if !j.Known(digest) {
		return refuse("the host holds no interaction record %s: the request is not shown to be its own", digest)
	}
	st := *r.Status
	switch d.Outcome {
	case outcomeEffected:
		if !hasInt(j.AcceptedStatuses, st) {
			return refuse("the provider answered %d: that is not an answer the operation pins as an acceptance", st)
		}
	case outcomeNotEffected:
		if !hasInt(j.RefusedStatuses, st) {
			return refuse("the provider answered %d: that is not an answer the operation pins as a refusal", st)
		}
	default:
		return refuse("the outcome %q is neither %s nor %s", d.Outcome, outcomeEffected, outcomeNotEffected)
	}
	return nil
}
