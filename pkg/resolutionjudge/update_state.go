package resolutionjudge

import (
	"bytes"
	"encoding/json"
	"sort"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/canonicaljson"
	"centralrelay/pkg/realizationrel"
)

// UpdateStateJudge decides whether the evidence shows that the state of an object, after an update the provider accepted, is the state the
// update's Decision asked for. It is the third of three statements about an update: the provider accepted the request (the request
// judge), and the update's uncertainty was resolved on that (the Resolution); here the host's OWN read of the object, made after the
// request, shows what is there.
//
// The evidence is one list read of the pinned read (the document of Assemble): the host's interaction record, its headers document and
// the exact body. The read must be the pinned one, answered 200, scoped and shown whole (the checks every judge of a list read shares),
// a record the host holds (Known), and made AFTER the host's record of the update request (SeqOf). The element carrying the object's
// resource id must be listed exactly once, and for EVERY change of the SCS the element's field the operator pinned for that logical path
// (Projection) must equal the value the change asks for, compared canonically. A change the operator pinned no field for cannot be
// shown, and then nothing is shown: an unprojectable change is never taken as done. Fields the SCS does not change are not judged.
//
// Not shown here: that nothing else changed (the preserved fields of the observed state are not in a listing), and that the object
// stays in this state; a read is a moment.
type UpdateStateJudge struct {
	// Judge holds the pinned read and the name field; its create-side fields are not used here.
	Judge
	// IDField is the member of a listed element that holds the resource id.
	IDField string
	// Projection maps a logical path of the desired state to the member of a listed element that holds it.
	Projection map[string]string
	// Known reports whether the host holds an interaction record with this digest; nil knows none, and then nothing is shown.
	Known func(digest string) bool
	// RequestOf returns the digest of the host's own record of the update request an Approval authorised.
	RequestOf func(approvalDigest string) (string, bool)
	// SeqOf returns the position of a record in the host's own log.
	SeqOf func(digest string) (int, bool)
	// Scopes are the scopes the read may be of.
	Scopes []string
}

// JudgeUpdateState returns nil only when the evidence shows, for the update the Decision d names, the state its SCS asks for.
func (j UpdateStateJudge) JudgeUpdateState(d *approval.Decision, updateApproval string, scs *realizationrel.SCS, evidence []byte) error {
	if d == nil || scs == nil {
		return refuse("the Decision or the change set is not set")
	}
	if j.IDField == "" || len(j.Projection) == 0 || j.ReadOperation == "" || j.ReadPath == "" || j.ScopeQueryKey == "" || j.NameQueryKey == "" || j.PagingHeader == "" ||
		j.Known == nil || j.RequestOf == nil || j.SeqOf == nil || len(j.Scopes) == 0 {
		return refuse("the update-state judge is not set")
	}
	requestDigest, ok := j.RequestOf(updateApproval)
	if !ok {
		return refuse("the host holds no record of an update request under this Approval")
	}
	digest, err := ReadInteractionDigest(evidence)
	if err != nil {
		return err
	}
	if !j.Known(digest) {
		return refuse("the host holds no interaction record %s: the read is not shown to be its own", digest)
	}
	after, aok := j.SeqOf(requestDigest)
	seen, sok := j.SeqOf(digest)
	if !aok || !sok || seen <= after {
		return refuse("the read is not shown to come after the request of the update")
	}
	doc, body, hdoc, err := decode(evidence)
	if err != nil {
		return err
	}
	if !contains(j.Scopes, doc.ScopeID) {
		return refuse("the read is of scope %q, which is not one the operator pinned", doc.ScopeID)
	}
	if err := j.checkRead(doc, body, hdoc); err != nil {
		return err
	}
	var items []json.RawMessage
	if err := json.Unmarshal(body, &items); err != nil || items == nil {
		return refuse("the response body is not a JSON array of elements")
	}
	var found map[string]json.RawMessage
	for i, raw := range items {
		var el map[string]json.RawMessage
		if err := json.Unmarshal(raw, &el); err != nil {
			return refuse("element %d is not an object", i)
		}
		id, has, err := elementValue(el, j.IDField)
		if err != nil || !has {
			return refuse("element %d has no string %q", i, j.IDField)
		}
		if id != d.Target.ResourceID {
			continue
		}
		if found != nil {
			return refuse("more than one element carries the resource id")
		}
		found = el
	}
	if found == nil {
		return refuse("the listing does not show the object: its state after the update is not shown")
	}
	if len(scs.Changes) == 0 {
		return refuse("the update changes nothing: there is no state to show")
	}
	paths := make([]string, 0, len(scs.Changes))
	for p := range scs.Changes {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		ch := scs.Changes[p]
		field, pinned := j.Projection[p]
		if !pinned {
			return refuse("the change of %q has no listed field the operator pinned: it cannot be shown", p)
		}
		if !ch.HasTo {
			return refuse("the change of %q removes the value: a removal is not shown by a listing", p)
		}
		got, has := lookupPath(found, field)
		if !has {
			return refuse("the listed object carries no %q: the change of %q is not shown", field, p)
		}
		want, err := canonicaljson.ToJSON(ch.To)
		if err != nil {
			return refuse("the value the change of %q asks for cannot be written canonically: %v", p, err)
		}
		var gv any
		dec := json.NewDecoder(bytes.NewReader(got))
		dec.UseNumber()
		if err := dec.Decode(&gv); err != nil {
			return refuse("the listed %q is not a document: %v", field, err)
		}
		have, err := canonicaljson.ToJSON(gv)
		if err != nil || !bytes.Equal(have, want) {
			return refuse("the listed %q is not what the change of %q asks for", field, p)
		}
	}
	return nil
}

// lookupPath returns the raw member of an element at a dotted path.
func lookupPath(el map[string]json.RawMessage, path string) (json.RawMessage, bool) {
	cur := el
	parts := splitDots(path)
	for i, p := range parts {
		raw, has := cur[p]
		if !has {
			return nil, false
		}
		if i == len(parts)-1 {
			return raw, true
		}
		var next map[string]json.RawMessage
		if err := json.Unmarshal(raw, &next); err != nil {
			return nil, false
		}
		cur = next
	}
	return nil, false
}

// splitDots splits a dotted path.
func splitDots(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}
