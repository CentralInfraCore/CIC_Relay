package resolutionjudge

import (
	"encoding/json"

	"centralrelay/pkg/approval"
)

// AdoptJudge decides whether the evidence shows the object an AdoptDecision names, listed under the logical name it names. It is the proof
// of a binding and of nothing else: the object's other fields are not compared with any desired state, so an object that has drifted is
// shown just as well as one that has not.
//
// The evidence is one list read of the pinned read (the document of Assemble): the host's interaction record, its headers document and
// the exact body. The read must be the pinned one, answered 200, of the Decision's own scope and logical name, shown whole (the checks every
// judge of a list read shares) and a record the host holds (Known). The element carrying the resource id must be listed exactly once and
// its name member must be the logical name: an object is adopted under the name the provider lists it by, never under another.
type AdoptJudge struct {
	// Judge holds the pinned read and the name field; its create-side fields are not used here.
	Judge
	// IDField is the member of a listed element that holds the resource id.
	IDField string
	// Known reports whether the host holds an interaction record with this digest; nil knows none, and then nothing is shown.
	Known func(digest string) bool
	// Scopes are the scopes the read may be of.
	Scopes []string
	// ParentFields maps a member of the desired state that refers to a parent to the member of the listed element that holds the parent's
	// provider identifier. The relation is then shown by the same whole read the adoption rests on, never by a name or by the caller.
	ParentFields map[string]string
	// Relations maps a member of the desired state that refers to a parent to the relation the provider keeps in another resource: the
	// parent is derived by the operator's profile rule from the host's own read of that resource, bundled with the read of the object.
	Relations map[string]Relation
}

// JudgeAdopt returns nil only when the evidence shows the object the Decision d names under its logical name.
func (j AdoptJudge) JudgeAdopt(d *approval.AdoptDecision, evidence []byte) error {
	list, _, err := SplitAdoption(evidence)
	if err != nil {
		return err
	}
	_, err = j.judge(d, list)
	return err
}

// ParentsOf returns, for the object the Decision d names, the provider identifier of each parent the listed element shows at the pinned
// members (member of the desired state -> identifier). It judges the evidence first, exactly as JudgeAdopt, and refuses an element that does
// not show every pinned parent member as a non-empty string: an adoption of an object whose relation is not shown carries no relation.
func (j AdoptJudge) ParentsOf(d *approval.AdoptDecision, evidence []byte) (map[string]string, error) {
	listEv, related, err := SplitAdoption(evidence)
	if err != nil {
		return nil, err
	}
	el, err := j.judge(d, listEv)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for member, field := range j.ParentFields {
		v, has, err := elementValue(el, field)
		if err != nil || !has || v == "" {
			return nil, refuse("the listed object does not show its parent at %q (member %q)", field, member)
		}
		out[member] = v
	}
	for member := range related {
		if _, pinned := j.Relations[member]; !pinned {
			return nil, refuse("the evidence carries a relation read for %q, which the operator did not pin", member)
		}
	}
	if len(j.Relations) > 0 {
		doc, _, _, err := decode(listEv)
		if err != nil {
			return nil, err
		}
		for member, rel := range j.Relations {
			ev, has := related[member]
			if !has {
				return nil, refuse("the evidence has no read that shows the relation at %q", member)
			}
			id, err := rel.Derive(ev, d.ScopeID, d.ResourceID, doc.Interaction.Host, doc.Interaction.Intent.BindingDigest, j.Known)
			if err != nil {
				return nil, err
			}
			out[member] = id
		}
	}
	return out, nil
}

// judge is the judgement of an adoption; it returns the listed element of the object.
func (j AdoptJudge) judge(d *approval.AdoptDecision, evidence []byte) (map[string]json.RawMessage, error) {
	if d == nil || j.IDField == "" || j.NameField == "" || j.ReadOperation == "" || j.ReadPath == "" || j.ScopeQueryKey == "" || j.NameQueryKey == "" || j.PagingHeader == "" ||
		j.Known == nil || len(j.Scopes) == 0 {
		return nil, refuse("the adoption judge is not set")
	}
	digest, err := ReadInteractionDigest(evidence)
	if err != nil {
		return nil, err
	}
	if !j.Known(digest) {
		return nil, refuse("the host holds no interaction record %s: the read is not shown to be its own", digest)
	}
	doc, body, hdoc, err := decode(evidence)
	if err != nil {
		return nil, err
	}
	if !contains(j.Scopes, doc.ScopeID) || doc.ScopeID != d.ScopeID {
		return nil, refuse("the read is of scope %q, not the Decision's scope %q or not one the operator pinned", doc.ScopeID, d.ScopeID)
	}
	if doc.LogicalTarget != d.LogicalTarget {
		return nil, refuse("the read is of the name %q, the Decision's logical target is %q", doc.LogicalTarget, d.LogicalTarget)
	}
	if err := j.checkRead(doc, body, hdoc); err != nil {
		return nil, err
	}
	var items []json.RawMessage
	if err := json.Unmarshal(body, &items); err != nil || items == nil {
		return nil, refuse("the response body is not a JSON array of elements")
	}
	found := 0
	var hit map[string]json.RawMessage
	for i, raw := range items {
		var el map[string]json.RawMessage
		if err := json.Unmarshal(raw, &el); err != nil {
			return nil, refuse("element %d is not an object", i)
		}
		id, has, err := elementValue(el, j.IDField)
		if err != nil || !has {
			return nil, refuse("element %d has no string %q", i, j.IDField)
		}
		if id != d.ResourceID {
			continue
		}
		found++
		hit = el
		name, has, err := elementValue(el, j.NameField)
		if err != nil || !has || name != d.LogicalTarget {
			return nil, refuse("the listed object is not listed under the logical name %q", d.LogicalTarget)
		}
	}
	if found != 1 {
		return nil, refuse("the listing shows the object %d times: it must be shown exactly once", found)
	}
	return hit, nil
}
