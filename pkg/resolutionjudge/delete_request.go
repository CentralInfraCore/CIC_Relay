package resolutionjudge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/hostsign"
)

// DeleteRequestKind is the kind of the evidence of what became of one delete request.
const DeleteRequestKind = "CICDeleteRequestEvidenceV0"

// DeleteRequestJudge decides, for an UNCERTAIN delete, whether the provider took or refused the DELETE request, from the host's own
// record of that request.
//
// What it does not use. The absence of the object now is never evidence here: an object that is gone may have been removed by this
// request, by another actor, or never have existed as the Decision assumed, and a listing cannot tell them apart. The judge reads no
// listing. It reads one thing: the host's interaction record of the request itself, which carries the request's write link (the
// Approval and the DeleteDecision it was made under) and the provider's status. Without such a record, or with a record that does not
// carry the status of an answer, nothing is decided and the delete stays UNCERTAIN, its object and its logical target blocked.
//
// What it decides. EFFECTED means the provider ACCEPTED the request: the object may still exist, and whether and when it is gone is a
// separate claim, shown later by the absence evidence and a signed closing. NOT_EFFECTED means the provider REFUSED it. Which answers
// are the one and the other is the SEMANTICS OF THE PINNED PROVIDER OPERATION, set by the operator from the operation's contract
// (AcceptedStatuses, RefusedStatuses), never a class of HTTP status: a 4xx the operation does not pin as a refusal, a 2xx it does not
// pin as an acceptance, a 408, a 429, a 5xx, a redirect or no status decide nothing.
//
// Not established here: that the record is the host's own. That is shown by Known, the host's own log, and by the digest of the record
// being in the interaction list of a verified artifact, not by the document that carries it.
type DeleteRequestJudge struct {
	// Operation, PathTemplate and BindingDigest are the operator's pinned delete: the target of a Decision is
	// "<Operation>|delete@<scope>/<logical>/<resource id>", and the request is the DELETE at the template with the id put in.
	Operation, PathTemplate, BindingDigest string
	// Placeholder is the member of PathTemplate the resource id replaces.
	Placeholder string
	// AcceptedStatuses and RefusedStatuses are the operation's pinned answers: the provider took the delete, and the provider
	// definitely did not take it.
	AcceptedStatuses, RefusedStatuses []int
	// Known reports whether the host's own log holds an interaction record with the digest.
	Known func(digest string) bool
}

// deleteRequestDoc is the strict shape of the evidence.
type deleteRequestDoc struct {
	Kind        string          `json:"kind"`
	Interaction hostsign.Record `json:"interaction"`
}

// DeleteRequestDigest returns the digest of the host's interaction record the evidence carries, the digest to look for in the host's log.
func DeleteRequestDigest(evidence []byte) (string, error) {
	doc, err := decodeDeleteRequest(evidence)
	if err != nil {
		return "", err
	}
	return hostsign.RecordDigest(doc.Interaction)
}

// decodeDeleteRequest reads the evidence strictly: one document, no unknown members, no trailing data.
func decodeDeleteRequest(evidence []byte) (*deleteRequestDoc, error) {
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	var doc deleteRequestDoc
	if err := dec.Decode(&doc); err != nil {
		return nil, refuse("the delete-request evidence is not a document of the pinned shape: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, refuse("the delete-request evidence has data after the document")
	}
	if doc.Kind != DeleteRequestKind {
		return nil, refuse("the evidence is of kind %q, not %q", doc.Kind, DeleteRequestKind)
	}
	return &doc, nil
}

// Judge implements the judge seam of the controller for the targets of deletes.
func (j DeleteRequestJudge) Judge(d *approval.ResolutionDecision, evidence []byte) error {
	if j.Operation == "" || j.PathTemplate == "" || j.Placeholder == "" || j.BindingDigest == "" || j.Known == nil || len(j.AcceptedStatuses) == 0 || len(j.RefusedStatuses) == 0 {
		return refuse("the delete-request judge is not set")
	}
	doc, err := decodeDeleteRequest(evidence)
	if err != nil {
		return err
	}
	prefix := j.Operation + "|delete@"
	if !strings.HasPrefix(d.Target, prefix) {
		return refuse("the target %q is not a delete of %s", d.Target, j.Operation)
	}
	rest := strings.TrimPrefix(d.Target, prefix)
	i := strings.LastIndex(rest, "/")
	if i < 0 || i == len(rest)-1 {
		return refuse("the target %q names no object", d.Target)
	}
	id := rest[i+1:]
	r := doc.Interaction
	path := strings.Replace(j.PathTemplate, j.Placeholder, id, 1)
	switch {
	case r.Decision != "allowed":
		return refuse("the host's record is %q, not an allowed request", r.Decision)
	case r.Method != "DELETE" || r.PathSHA256 != sha([]byte(path)):
		return refuse("the record is not the DELETE of %s", path)
	case r.RequestBodySHA256 != nil:
		return refuse("the record carries a request body: a delete has none")
	case r.Intent.Operation != j.Operation || r.Intent.ResourceID != id || r.Intent.BindingDigest != j.BindingDigest:
		return refuse("the record is not of the pinned operation, object and binding")
	case r.Intent.ApprovalDigest == nil || r.Intent.DecisionDigest == nil ||
		*r.Intent.ApprovalDigest != d.UncertainApprovalDigest || *r.Intent.DecisionDigest != d.UncertainDecisionDigest:
		return refuse("the record is not linked to the delete the Decision names: another request is no evidence of this one")
	case r.Status == nil:
		return refuse("the record carries no status: no answer of the provider is shown")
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

// AssembleDeleteRequest builds the evidence document from the host's record of the request.
func AssembleDeleteRequest(rec hostsign.Record) ([]byte, error) {
	b, err := json.Marshal(deleteRequestDoc{Kind: DeleteRequestKind, Interaction: rec})
	if err != nil {
		return nil, fmt.Errorf("resolutionjudge: %w", err)
	}
	return b, nil
}

// hasInt reports whether list holds n.
func hasInt(list []int, n int) bool {
	for _, e := range list {
		if e == n {
			return true
		}
	}
	return false
}
