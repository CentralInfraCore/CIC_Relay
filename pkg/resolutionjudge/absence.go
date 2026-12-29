package resolutionjudge

import (
	"encoding/json"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/hostsign"
)

// What an observation of a deleted object shows. The classes never merge: the provider accepting a delete request is not any of
// them, and only ClassAbsent closes a delete.
const (
	// ClassAbsent: the whole, scope-filtered listing, read by the host after the delete was requested, shows the object gone: it is
	// not listed, or it is listed in a state the pinned provider semantics call terminated.
	ClassAbsent = "ABSENT_CONFIRMED"
	// ClassInProgress: the object is listed in a state the pinned provider semantics call terminating.
	ClassInProgress = "IN_PROGRESS"
	// ClassPresent: the object is listed in any other state.
	ClassPresent = "PRESENT"
	// ClassNotObservable: nothing can be said (a read that is not the pinned one, an incomplete or unbound listing, a record that is not
	// the host's, a read that is not after the request).
	ClassNotObservable = "NOT_OBSERVABLE"
)

// AbsenceKind is the kind of the evidence document that carries the observations that close one delete.
const AbsenceKind = "CICAbsenceEvidenceV1"

// AbsenceJudge classifies list reads of one pinned read, for the objects of one kind. It shares the checks of Judge (the read is the
// pinned one, answered 200, scoped, whole, bound to its body) and adds what is about absence.
type AbsenceJudge struct {
	// Judge holds the pinned read and the name field; its create-side fields (Operation, CorrelationField) are not used here.
	Judge
	// IDField is the member of a listed element that holds the resource id; StateField the member that holds its life-cycle state.
	IDField, StateField string
	// TerminalStates are the states the provider's semantics call gone (the historical record of a gone object may still be listed),
	// ProgressStates the states that call it going. Both are the operator's pin, from the provider's own contract.
	TerminalStates, ProgressStates []string
	// Known reports whether the host holds an interaction record with this digest; nil knows none, and then nothing is observable.
	Known func(digest string) bool
	// RequestOf returns the digest of the host's own interaction record of the delete that an Approval authorised (the record that carries
	// the Approval's write link), so that the request is the host's, not the caller's.
	RequestOf func(approvalDigest string) (string, bool)
	// SeqOf returns the position of a record in the host's own log, so that an observation can be shown to come after the request.
	SeqOf func(digest string) (int, bool)
}

// absenceDoc is the evidence that closes one delete.
type absenceDoc struct {
	Kind         string            `json:"kind"`
	Observations []json.RawMessage `json:"observations"`
}

// AssembleAbsence bundles list-read evidence documents (see Assemble) into the evidence of an absence.
func AssembleAbsence(observations ...[]byte) ([]byte, error) {
	d := absenceDoc{Kind: AbsenceKind}
	for _, o := range observations {
		d.Observations = append(d.Observations, json.RawMessage(o))
	}
	return json.Marshal(d)
}

// contains reports whether list holds s.
func contains(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

// Classify reads one list-read document for the object resourceID of the logical target, requested at the host's record
// requestDigest. The class is ClassNotObservable, with the reason, whenever anything the class would rest on is not shown.
func (j AbsenceJudge) Classify(evidence []byte, scope, logical, resourceID, requestDigest string) (string, error) {
	if j.IDField == "" || j.StateField == "" || len(j.TerminalStates) == 0 || j.ReadOperation == "" || j.ReadPath == "" || j.ScopeQueryKey == "" || j.NameQueryKey == "" || j.PagingHeader == "" || j.NameField == "" {
		return ClassNotObservable, refuse("the absence judge is not set")
	}
	digest, err := ReadInteractionDigest(evidence)
	if err != nil {
		return ClassNotObservable, err
	}
	if j.Known == nil || !j.Known(digest) {
		return ClassNotObservable, refuse("the host holds no interaction record %s: the read is not shown to be its own", digest)
	}
	if j.SeqOf == nil {
		return ClassNotObservable, refuse("the order of the host's records is not known")
	}
	after, aok := j.SeqOf(requestDigest)
	seen, sok := j.SeqOf(digest)
	if !aok || !sok || seen <= after {
		return ClassNotObservable, refuse("the read is not shown to come after the request of the delete")
	}
	return j.classifyRead(evidence, scope, logical, resourceID, "delete")
}

// classifyRead is the part of Classify that is about the listing itself: the read is of the scope and the name, is the pinned one, answered
// 200, whole and bound to its body, and shows the object resourceID present, going or gone. It says nothing about when the read was made;
// what a read is after is the caller's check (Classify: the delete request; JudgeExternalAbsence: a read that showed the object present).
func (j AbsenceJudge) classifyRead(evidence []byte, scope, logical, resourceID, of string) (string, error) {
	doc, body, hdoc, err := decode(evidence)
	if err != nil {
		return ClassNotObservable, err
	}
	if doc.ScopeID != scope || doc.LogicalTarget != logical {
		return ClassNotObservable, refuse("the read is of scope %q name %q, the %s is of %q %q", doc.ScopeID, doc.LogicalTarget, of, scope, logical)
	}
	if err := j.checkRead(doc, body, hdoc); err != nil {
		return ClassNotObservable, err
	}
	var items []json.RawMessage
	if err := json.Unmarshal(body, &items); err != nil || items == nil {
		return ClassNotObservable, refuse("the response body is not a JSON array of elements")
	}
	var states []string
	for i, raw := range items {
		var el map[string]json.RawMessage
		if err := json.Unmarshal(raw, &el); err != nil {
			return ClassNotObservable, refuse("element %d is not an object", i)
		}
		id, ok, err := elementValue(el, j.IDField)
		if err != nil || !ok {
			return ClassNotObservable, refuse("element %d has no string %q", i, j.IDField)
		}
		if id != resourceID {
			continue
		}
		st, ok, err := elementValue(el, j.StateField)
		if err != nil || !ok {
			return ClassNotObservable, refuse("element %d has no string %q", i, j.StateField)
		}
		states = append(states, st)
	}
	if len(states) == 0 {
		return ClassAbsent, nil
	}
	if len(states) > 1 {
		return ClassNotObservable, refuse("%d elements carry the resource id", len(states))
	}
	if contains(j.TerminalStates, states[0]) {
		return ClassAbsent, nil
	}
	if contains(j.ProgressStates, states[0]) {
		return ClassInProgress, nil
	}
	return ClassPresent, nil
}

// JudgeAbsence implements the closing's seam: nil only when the evidence holds at least MinObservations observations of the Decision's
// object, every one ClassAbsent, and the closing names exactly this class and this delete.
func (j AbsenceJudge) JudgeAbsence(d *approval.DeleteDecision, deleteApproval string, c *approval.AbsenceCloseDecision, evidence []byte) error {
	if d == nil || c == nil {
		return refuse("the Decisions are not set")
	}
	if c.Class != approval.AbsenceConfirmed {
		return refuse("only %s closes a delete", approval.AbsenceConfirmed)
	}
	if j.RequestOf == nil {
		return refuse("the host's record of the delete request is not known")
	}
	requestDigest, ok := j.RequestOf(deleteApproval)
	if !ok {
		return refuse("the host holds no record of a delete request under this Approval")
	}
	var doc absenceDoc
	if err := json.Unmarshal(evidence, &doc); err != nil || doc.Kind != AbsenceKind {
		return refuse("not a %s", AbsenceKind)
	}
	if uint64(len(doc.Observations)) < d.MinObservations {
		return refuse("%d observations, the Decision needs %d", len(doc.Observations), d.MinObservations)
	}
	if d.AbsenceOperation != j.ReadOperation {
		return refuse("the Decision names the read %q, the judge is pinned to %q", d.AbsenceOperation, j.ReadOperation)
	}
	seen := map[string]bool{}
	for i, o := range doc.Observations {
		dg, err := ReadInteractionDigest(o)
		if err != nil {
			return err
		}
		if seen[dg] {
			return refuse("observation %d repeats the record of an earlier one", i)
		}
		seen[dg] = true
		class, err := j.Classify(o, d.ScopeID, d.LogicalTarget, d.Target.ResourceID, requestDigest)
		if err != nil {
			return refuse("observation %d is %s: %v", i, class, err)
		}
		if class != ClassAbsent {
			return refuse("observation %d is %s, not %s", i, class, ClassAbsent)
		}
	}
	return nil
}

// ObservationRecords returns the host's interaction records the absence evidence carries, in order.
func ObservationRecords(evidence []byte) ([]hostsign.Record, error) {
	var doc absenceDoc
	if err := json.Unmarshal(evidence, &doc); err != nil || doc.Kind != AbsenceKind {
		return nil, refuse("not a %s", AbsenceKind)
	}
	var out []hostsign.Record
	for _, o := range doc.Observations {
		r, err := ReadRecord(o)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// ExternalAbsenceKind is the kind of the evidence document that carries the reads that end one binding whose object was removed outside the relay.
const ExternalAbsenceKind = "CICExternalAbsenceEvidenceV1"

// externalAbsenceDoc is that evidence: one whole listing that showed the object present, and the later whole listings that show it gone.
type externalAbsenceDoc struct {
	Kind    string            `json:"kind"`
	Present json.RawMessage   `json:"present"`
	Absent  []json.RawMessage `json:"absent"`
}

// AssembleExternalAbsence bundles list-read evidence documents (see Assemble) into the evidence that ends a binding: present is a read that
// showed the object listed, absent the reads made after it that show it gone.
func AssembleExternalAbsence(present []byte, absent ...[]byte) ([]byte, error) {
	d := externalAbsenceDoc{Kind: ExternalAbsenceKind, Present: json.RawMessage(present)}
	for _, o := range absent {
		d.Absent = append(d.Absent, json.RawMessage(o))
	}
	return json.Marshal(d)
}

// ExternalAbsenceRecords returns the host's interaction records the evidence carries: the one that showed the object present first, then the
// ones that show it gone, in order.
func ExternalAbsenceRecords(evidence []byte) ([]hostsign.Record, error) {
	var doc externalAbsenceDoc
	if err := json.Unmarshal(evidence, &doc); err != nil || doc.Kind != ExternalAbsenceKind || len(doc.Present) == 0 {
		return nil, refuse("not a %s", ExternalAbsenceKind)
	}
	var out []hostsign.Record
	for _, o := range append([]json.RawMessage{doc.Present}, doc.Absent...) {
		r, err := ReadRecord(o)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// JudgeExternalAbsence returns nil only when the evidence shows, by the host's own whole listings of the scope and name the Decision names,
// that the object the Decision names was listed and is gone: one read that lists the object (ClassPresent), and at least MinObservations later
// reads, each of the host's own log, none repeating another, each ClassAbsent. The object is the Decision's, never another: a listing in which
// the object is not shown and another one is, an incomplete or unbound listing, a read of another scope or name, a read the host does not hold
// and a read that is not after the one that listed the object are each not observable and refuse. That the Decision is the one of this binding
// is the controller's check against the ledger.
func (j AbsenceJudge) JudgeExternalAbsence(d *approval.ExternalAbsenceDecision, evidence []byte) error {
	if d == nil {
		return refuse("the Decision is not set")
	}
	if d.Class != approval.AbsenceConfirmed {
		return refuse("only %s ends a binding", approval.AbsenceConfirmed)
	}
	if j.IDField == "" || j.StateField == "" || len(j.TerminalStates) == 0 || j.ReadOperation == "" || j.ReadPath == "" || j.ScopeQueryKey == "" || j.NameQueryKey == "" || j.PagingHeader == "" || j.NameField == "" {
		return refuse("the absence judge is not set")
	}
	if j.Known == nil || j.SeqOf == nil {
		return refuse("the host's records and their order are not known")
	}
	var doc externalAbsenceDoc
	if err := json.Unmarshal(evidence, &doc); err != nil || doc.Kind != ExternalAbsenceKind || len(doc.Present) == 0 {
		return refuse("not a %s", ExternalAbsenceKind)
	}
	if uint64(len(doc.Absent)) < d.MinObservations || len(doc.Absent) == 0 {
		return refuse("%d reads that show the object gone, the Decision needs %d", len(doc.Absent), d.MinObservations)
	}
	known := func(o json.RawMessage) (string, int, error) {
		dg, err := ReadInteractionDigest(o)
		if err != nil {
			return "", 0, err
		}
		if !j.Known(dg) {
			return "", 0, refuse("the host holds no interaction record %s: the read is not shown to be its own", dg)
		}
		seq, ok := j.SeqOf(dg)
		if !ok {
			return "", 0, refuse("the order of the host's record %s is not known", dg)
		}
		return dg, seq, nil
	}
	presentDigest, presentSeq, err := known(doc.Present)
	if err != nil {
		return refuse("the read that lists the object: %v", err)
	}
	if class, err := j.classifyRead(doc.Present, d.ScopeID, d.LogicalTarget, d.ResourceID, "binding"); err != nil || class != ClassPresent {
		return refuse("the first read does not show the object listed (%s): %v", class, err)
	}
	seen := map[string]bool{presentDigest: true}
	for i, o := range doc.Absent {
		dg, seq, err := known(o)
		if err != nil {
			return refuse("read %d: %v", i, err)
		}
		if seen[dg] {
			return refuse("read %d repeats the record of an earlier one", i)
		}
		seen[dg] = true
		if seq <= presentSeq {
			return refuse("read %d is not after the read that listed the object", i)
		}
		class, err := j.classifyRead(o, d.ScopeID, d.LogicalTarget, d.ResourceID, "binding")
		if err != nil {
			return refuse("read %d is %s: %v", i, class, err)
		}
		if class != ClassAbsent {
			return refuse("read %d is %s, not %s", i, class, ClassAbsent)
		}
	}
	return nil
}
