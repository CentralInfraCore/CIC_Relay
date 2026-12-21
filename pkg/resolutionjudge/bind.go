package resolutionjudge

import (
	"encoding/json"
	"strings"
)

// BindJudge decides which object a create made, from the host's own list read: the one listed element that carries the create's marker, the
// digest of the Approval that authorised it. The identity is what the provider lists, never what a caller says. The read may be made under
// the name the object has now: a renamed object is found by its marker, not by the name it was created under, and its identity does not change.
//
// The evidence is one list read of the pinned read (the document of Assemble): the host's interaction record, its headers document and the
// exact body. The read must be the pinned one, answered 200, of a scope the create's target names, shown whole (the checks every judge of a
// list read shares) and a record the host holds (Known). Exactly one element must carry the marker, and it must carry a resource id.
// Zero or several, or an element without a usable id, shows no identity.
type BindJudge struct {
	// Judge holds the pinned read, the name field and the correlation field.
	Judge
	// IDField is the member of a listed element that holds the resource id.
	IDField string
	// Known reports whether the host holds an interaction record with this digest; nil knows none, and then nothing is shown.
	Known func(digest string) bool
	// Scopes are the scopes the read may be of.
	Scopes []string
}

// maxResourceID bounds the identity a read may name.
const maxResourceID = 256

// JudgeBind returns the resource id of the object the create of approvalDigest made, and nil error, only when the evidence shows it. target is
// the create's ledger target "<operation>|create@<scope>/<name>".
func (j BindJudge) JudgeBind(target, approvalDigest string, evidence []byte) (string, error) {
	if j.IDField == "" || j.CorrelationField == "" || j.NameField == "" || j.Operation == "" || j.ReadOperation == "" || j.ReadPath == "" || j.ScopeQueryKey == "" ||
		j.NameQueryKey == "" || j.PagingHeader == "" || j.Known == nil || len(j.Scopes) == 0 {
		return "", refuse("the binding judge is not set")
	}
	prefix := j.Operation + "|create@"
	if !strings.HasPrefix(target, prefix) {
		return "", refuse("the target %q is not a create of the pinned operation", target)
	}
	scope, _, ok := strings.Cut(strings.TrimPrefix(target, prefix), "/")
	if !ok || scope == "" || !contains(j.Scopes, scope) {
		return "", refuse("the create's scope is not one the operator pinned")
	}
	digest, err := ReadInteractionDigest(evidence)
	if err != nil {
		return "", err
	}
	if !j.Known(digest) {
		return "", refuse("the host holds no interaction record %s: the read is not shown to be its own", digest)
	}
	doc, body, hdoc, err := decode(evidence)
	if err != nil {
		return "", err
	}
	if doc.ScopeID != scope || doc.LogicalTarget == "" || strings.ContainsAny(doc.LogicalTarget, "|/") {
		return "", refuse("the read is of scope %q (the create's is %q) or of no usable name", doc.ScopeID, scope)
	}
	if err := j.checkRead(doc, body, hdoc); err != nil {
		return "", err
	}
	var items []json.RawMessage
	if err := json.Unmarshal(body, &items); err != nil || items == nil {
		return "", refuse("the response body is not a JSON array of elements")
	}
	var id string
	marked := 0
	for i, raw := range items {
		var el map[string]json.RawMessage
		if err := json.Unmarshal(raw, &el); err != nil {
			return "", refuse("element %d is not an object", i)
		}
		mark, _, merr := elementValue(el, j.CorrelationField)
		if merr != nil {
			return "", refuse("element %d: %q is not a string", i, j.CorrelationField)
		}
		if mark != approvalDigest {
			continue
		}
		marked++
		got, has, err := elementValue(el, j.IDField)
		if err != nil || !has || got == "" || len(got) > maxResourceID || strings.ContainsAny(got, "|/ ") {
			return "", refuse("element %d carries the marker but no usable string %q", i, j.IDField)
		}
		id = got
	}
	if marked != 1 {
		return "", refuse("%d elements carry the marker of this create: its object is not shown", marked)
	}
	return id, nil
}
