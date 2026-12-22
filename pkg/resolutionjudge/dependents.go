package resolutionjudge

import (
	"encoding/base64"
	"encoding/json"
	"sort"
	"unicode/utf8"

	"centralrelay/pkg/hostsign"
)

// DependentsKind is the kind of the evidence document of a dependents read.
const DependentsKind = "CICDependentsReadV1"

// DependentsJudge judges the host's read of the objects that depend on one object at the provider (the children a delete would orphan).
// It states what the read shows at the moment it was made, nothing about a later change: the record is an allowed GET of the pinned
// operation and path answered 200, its query is exactly the scope and the parent, the body and the headers document are the bytes
// the record digests, the paging header is verifiably absent, and every element is parsed, has an identifier and names the parent.
// An element that does not name the parent, an element without an identifier or a repeated identifier makes the read ambiguous and
// nothing is decided. Empty is returned only from a whole, bound, parsed, empty answer.
type DependentsJudge struct {
	// ReadOperation and ReadPath are the pinned list read: the operation of the send policy and the path it is made at.
	ReadOperation, ReadPath string
	// ScopeQueryKey and ParentQueryKey are the query keys that carry the scope and the parent object; the query is exactly these two. A read
	// the provider filters by the parent alone has no ScopeQueryKey (""): the query is the parent only, and the evidence still names the scope.
	ScopeQueryKey, ParentQueryKey string
	// PagingHeader is the response header whose presence says another page exists; it must be verifiably absent.
	PagingHeader string
	// IDField is the member of a listed element that holds its identifier; ParentField the member that names the parent. Both may be a
	// dotted path.
	IDField, ParentField string
}

// Judge returns the identifiers of the dependents the evidence shows for the parent in the scope, sorted, and nil; an empty list only
// when the evidence is whole and shows none. Every other outcome is a refusal that wraps ErrEvidence.
func (j DependentsJudge) Judge(scope, parent string, evidence []byte) ([]string, error) {
	if j.ReadOperation == "" || j.ReadPath == "" || j.ParentQueryKey == "" || j.PagingHeader == "" ||
		j.IDField == "" || j.ParentField == "" || scope == "" || parent == "" {
		return nil, refuse("the dependents judge, the scope or the parent is not set")
	}
	doc, body, hdoc, err := decodeKind(evidence, DependentsKind)
	if err != nil {
		return nil, err
	}
	if doc.ScopeID != scope || doc.LogicalTarget != parent {
		return nil, refuse("the evidence is of the parent %q in the scope %q, not of %q in %q", doc.LogicalTarget, doc.ScopeID, parent, scope)
	}
	read := Judge{ReadOperation: j.ReadOperation, ReadPath: j.ReadPath, ScopeQueryKey: j.ScopeQueryKey, NameQueryKey: j.ParentQueryKey, PagingHeader: j.PagingHeader}
	if err := read.checkRead(doc, body, hdoc); err != nil {
		return nil, err
	}
	if !utf8.Valid(body) {
		return nil, refuse("the response body is not valid UTF-8: an identifier would not be the one the provider sent")
	}
	var items []json.RawMessage
	if err := json.Unmarshal(body, &items); err != nil || items == nil {
		return nil, refuse("the response body is not a JSON array of elements")
	}
	ids := make([]string, 0, len(items))
	seen := map[string]bool{}
	for i, raw := range items {
		var el map[string]json.RawMessage
		if err := json.Unmarshal(raw, &el); err != nil {
			return nil, refuse("element %d is not an object", i)
		}
		id, has, err := elementValue(el, j.IDField)
		if err != nil || !has || id == "" {
			return nil, refuse("element %d has no string %q: the dependent is not identified", i, j.IDField)
		}
		if seen[id] {
			return nil, refuse("the identifier %q is listed twice: the listing is ambiguous", id)
		}
		seen[id] = true
		p, has, err := elementValue(el, j.ParentField)
		if err != nil || !has || p != parent {
			return nil, refuse("element %q does not name the parent %q in %q: the read is not shown to be the parent's", id, parent, j.ParentField)
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

// AssembleDependents builds the evidence document of a dependents read: the scope and the parent it was made for, the host's
// interaction record of the read, the response-headers document the record digests and the exact response body. It judges nothing.
func AssembleDependents(scope, parent string, rec hostsign.Record, headersDoc, body []byte) ([]byte, error) {
	return json.Marshal(document{Kind: DependentsKind, ScopeID: scope, LogicalTarget: parent, Interaction: rec,
		HeadersB64: base64.StdEncoding.EncodeToString(headersDoc), BodyB64: base64.StdEncoding.EncodeToString(body)})
}

// DependentsInteractionDigest returns the digest of the host's interaction record the dependents evidence carries: the digest to look
// for in the interaction list of the artifact that made the read, and the digest the observed state binds.
func DependentsInteractionDigest(evidence []byte) (string, error) {
	doc, _, _, err := decodeKind(evidence, DependentsKind)
	if err != nil {
		return "", err
	}
	d, err := hostsign.RecordDigest(doc.Interaction)
	if err != nil {
		return "", refuse("the interaction record has no digest: %v", err)
	}
	return d, nil
}

// DependentsRecord returns the host's interaction record the dependents evidence carries, so a verifier can place the read in the host's
// order. It judges nothing else.
func DependentsRecord(evidence []byte) (hostsign.Record, error) {
	doc, _, _, err := decodeKind(evidence, DependentsKind)
	if err != nil {
		return hostsign.Record{}, err
	}
	return doc.Interaction, nil
}

// DependentsOrigin makes the dependents judge accept evidence only of a read the host itself made: Known says whether the host holds an
// interaction record of the evidence's digest. Without Known, or when the host does not hold it, nothing is decided.
type DependentsOrigin struct {
	// Inner is the judge of the evidence's content.
	Inner DependentsJudge
	// Known reports whether the host holds an interaction record with this digest; nil knows none.
	Known func(digest string) bool
}

// Judge checks the origin first, then the content.
func (o DependentsOrigin) Judge(scope, parent string, evidence []byte) ([]string, error) {
	digest, err := DependentsInteractionDigest(evidence)
	if err != nil {
		return nil, err
	}
	if o.Known == nil || !o.Known(digest) {
		return nil, refuse("the host holds no interaction record %s: the read is not shown to be its own", digest)
	}
	return o.Inner.Judge(scope, parent, evidence)
}
