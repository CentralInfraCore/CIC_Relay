package resolutionjudge

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"

	"centralrelay/pkg/strictjson"
)

// The relation of an object to its parent is, for some kinds, not a member of the object's own listing: the provider keeps it in another
// resource (the VNIC attachment of a compute instance names the instance and the subnet). The operator's effective-configuration profile
// already says how such a value is derived from the list read of that other resource: the select-unique rule, which holds only when the list
// is proven to be one page. An adoption derives the parent by that same rule from the same kind of evidence: the host's own read of the other
// resource, a form 3 record with the headers document that proves the paging header absent, kept with the read of the object itself.

// AdoptionBundleKind is the kind of the evidence of an adoption that rests on more than one read.
const AdoptionBundleKind = "CICAdoptionEvidenceV0"

// adoptionBundle is the strict shape of such evidence: the host's list read of the object and, per member of the desired state that names a
// parent, the host's read of the resource that shows the relation. Every document is an evidence document of Assemble.
type adoptionBundle struct {
	Kind    string                     `json:"kind"`
	List    json.RawMessage            `json:"list"`
	Related map[string]json.RawMessage `json:"related"`
}

// AssembleAdoption bundles the evidence of the list read of an object with the evidence of the reads that show its relations (member of the
// desired state -> evidence). Without relations the evidence is the list read as it is.
func AssembleAdoption(list []byte, related map[string][]byte) ([]byte, error) {
	if len(related) == 0 {
		return list, nil
	}
	b := adoptionBundle{Kind: AdoptionBundleKind, List: list, Related: map[string]json.RawMessage{}}
	for m, ev := range related {
		b.Related[m] = ev
	}
	return json.Marshal(b)
}

// SplitAdoption returns the evidence of the list read and the evidence of each relation read. Evidence that is no bundle is the list read.
func SplitAdoption(evidence []byte) (list []byte, related map[string][]byte, err error) {
	if !bytes.Contains(evidence, []byte(AdoptionBundleKind)) {
		return evidence, nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	var b adoptionBundle
	if err := dec.Decode(&b); err != nil || dec.More() || b.Kind != AdoptionBundleKind || len(b.List) == 0 {
		return nil, nil, refuse("not a %s", AdoptionBundleKind)
	}
	related = map[string][]byte{}
	for m, ev := range b.Related {
		if m == "" || len(ev) == 0 {
			return nil, nil, refuse("a relation read without a member or an evidence")
		}
		related[m] = ev
	}
	return b.List, related, nil
}

// ReadInteractionDigests returns the digests of every host interaction record the evidence of an adoption rests on: the list read first, then
// the relation reads in the order of their members.
func ReadInteractionDigests(evidence []byte) ([]string, error) {
	list, related, err := SplitAdoption(evidence)
	if err != nil {
		return nil, err
	}
	d, err := ReadInteractionDigest(list)
	if err != nil {
		return nil, err
	}
	out := []string{d}
	members := make([]string, 0, len(related))
	for m := range related {
		members = append(members, m)
	}
	sort.Strings(members)
	for _, m := range members {
		d, err := ReadInteractionDigest(related[m])
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// RelationPin pins how one parent is derived from the read of another resource: the profile document that holds the rule, the field of the
// profile whose rule it is, and the pinned read (its path and the query keys that carry the scope and the object).
type RelationPin struct {
	// Profile is the effective-configuration profile (CICEffectiveConfigProfileV1, or V2 whose select-unique rules keep their meaning) that holds the select-unique derivation of Field.
	Profile json.RawMessage `json:"profile"`
	// Field is the field of the profile whose derivation gives the parent's identifier.
	Field string `json:"field"`
	// ReadPath, ScopeQueryKey and NameQueryKey are the path of the relation read and the query keys of the scope and the object.
	ReadPath      string `json:"read_path"`
	ScopeQueryKey string `json:"scope_query_key"`
	NameQueryKey  string `json:"name_query_key"`
	// GrantOperation is the operation of the module's ABI profile under which the gate grants the host this read. The host's record of the read
	// names the same operation (a grant is held only for the operation its record names), so it is also the send-policy operation of the read: the
	// profile's own name for the read (the module's companion read) is a different name for the same GET and is not used here.
	GrantOperation string `json:"grant_operation"`
}

// Relation is a RelationPin made ready to judge.
type Relation struct {
	// Judge holds the pinned read: its operation and paging header are the profile's, its path and query keys the pin's.
	Judge
	// GrantOperation is the ABI operation the host's read is granted under.
	GrantOperation string
	// Where, Require, Pick and Pattern are the rule's, with the placeholders $resource_id and $scope still in place.
	Where, Require map[string]json.RawMessage
	Pick, Pattern  string
}

// relationProfileShape is the strict shape of the part of a profile this reads.
var relationProfileShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{
		"kind": nil, "resource_kind": nil, "doc": nil, "operations": nil, "projection": nil,
		"derivations": {Elem: &strictjson.Shape{
			Keys: map[string]*strictjson.Shape{"field": nil, "from": nil, "rule": nil, "read": nil, "where": {Free: true}, "require": {Free: true}, "pick": nil, "pattern": nil,
				"single_page_header": nil, "doc": nil, "then_read": nil, "then_id": nil, "then_pick": nil},
			Required: []string{"field", "rule"},
		}},
	},
	Required: []string{"kind", "operations", "projection", "derivations"},
}

// Parse reads the pinned profile and returns the relation: the derivation of Field must be a select-unique rule that names its read, the
// element's member it picks and the header that announces a further page.
func (p RelationPin) Parse() (Relation, error) {
	if p.Field == "" || p.ReadPath == "" || p.ScopeQueryKey == "" || p.NameQueryKey == "" || p.GrantOperation == "" {
		return Relation{}, refuse("a relation pin names the field, the path of the read and its query keys")
	}
	if strictjson.Scan(p.Profile, relationProfileShape) != nil {
		return Relation{}, refuse("the relation profile is not a profile document")
	}
	var doc struct {
		Kind        string `json:"kind"`
		Derivations []struct {
			Field            string                     `json:"field"`
			Rule             string                     `json:"rule"`
			Read             string                     `json:"read"`
			Where            map[string]json.RawMessage `json:"where"`
			Require          map[string]json.RawMessage `json:"require"`
			Pick             string                     `json:"pick"`
			Pattern          string                     `json:"pattern"`
			SinglePageHeader string                     `json:"single_page_header"`
		} `json:"derivations"`
	}
	if err := json.Unmarshal(p.Profile, &doc); err != nil || (doc.Kind != "CICEffectiveConfigProfileV1" && doc.Kind != "CICEffectiveConfigProfileV2") {
		return Relation{}, refuse("the relation profile is not a CICEffectiveConfigProfileV1 or V2")
	}
	for _, d := range doc.Derivations {
		if d.Field != p.Field {
			continue
		}
		if d.Rule != "select-unique" || d.Read == "" || d.Pick == "" || d.SinglePageHeader == "" || len(d.Where) == 0 {
			return Relation{}, refuse("the derivation of %q is not a select-unique rule with a read, a pick, a paging header and a condition", p.Field)
		}
		return Relation{GrantOperation: p.GrantOperation, Judge: Judge{ReadOperation: p.GrantOperation, ReadPath: p.ReadPath, ScopeQueryKey: p.ScopeQueryKey, NameQueryKey: p.NameQueryKey, PagingHeader: d.SinglePageHeader},
			Where: d.Where, Require: d.Require, Pick: d.Pick, Pattern: d.Pattern}, nil
	}
	return Relation{}, refuse("the profile has no derivation of %q", p.Field)
}

// bind replaces the placeholders of the conditions by the object and the scope.
func bind(in map[string]json.RawMessage, object, scope string) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(in))
	for k, v := range in {
		switch strings.Trim(string(v), `"`) {
		case "$resource_id":
			v, _ = json.Marshal(object)
		case "$scope":
			v, _ = json.Marshal(scope)
		}
		out[k] = v
	}
	return out
}

// Derive returns the parent identifier the relation read shows for the object in the scope. The evidence is judged as every list read is: the
// pinned read, answered 200, a form 3 record whose query is this scope and this object, the body and the headers document the record
// digests, the paging header verifiably absent. The host must hold the record (known), and it must be a read of this object by the same host
// and binding as the read of the object itself (host, binding). Nothing is derived from a list that is paged, incomplete, ambiguous or whose
// one live element is not the required one.
func (r Relation) Derive(evidence []byte, scope, object, host, binding string, known func(digest string) bool) (string, error) {
	digest, err := ReadInteractionDigest(evidence)
	if err != nil {
		return "", err
	}
	if known == nil || !known(digest) {
		return "", refuse("the host holds no interaction record %s: the relation read is not shown to be its own", digest)
	}
	doc, body, hdoc, err := decode(evidence)
	if err != nil {
		return "", err
	}
	if doc.ScopeID != scope || doc.LogicalTarget != object {
		return "", refuse("the relation read is of scope %q and object %q, not %q and %q", doc.ScopeID, doc.LogicalTarget, scope, object)
	}
	if doc.Interaction.Host != host || doc.Interaction.Intent.BindingDigest != binding || doc.Interaction.Intent.ResourceID != object {
		return "", refuse("the relation read is not of the same host, binding and object as the read of the object")
	}
	if err := r.Judge.checkRead(doc, body, hdoc); err != nil {
		return "", err
	}
	var list []map[string]json.RawMessage
	if err := json.Unmarshal(body, &list); err != nil || list == nil {
		return "", refuse("the relation read's body is not a JSON array of objects")
	}
	if strictjson.Unique(body) != nil {
		return "", refuse("the relation read's body repeats a member")
	}
	v, ok := SelectUnique(list, bind(r.Where, object, scope), bind(r.Require, object, scope), r.Pick, r.Pattern)
	if !ok {
		return "", refuse("the relation read does not show a single live primary relation of the object: omission is not proof")
	}
	var id string
	if json.Unmarshal(v, &id) != nil || id == "" {
		return "", refuse("the relation read's value is not an identifier")
	}
	return id, nil
}
