// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/resolutionjudge"
	"centralrelay/pkg/strictjson"
)

// controlledWriteKindName names the default resource kind, the one the environment configures; controlledWriteKindsEnv names the document
// of the further kinds. A kind is a set of pinned targets (update, create, delete, the list read and the request pins) of one kind of
// provider resource; every kind runs on the same controller, ledger, sender and retention directory, and a provider object has one binding
// across all of them.
const (
	// controlledWriteKindNameEnv renames the default kind.
	controlledWriteKindNameEnv = "CIC_CONTROLLED_WRITE_KIND"
	// controlledWriteKindsEnv names the document of the further kinds.
	controlledWriteKindsEnv = "CIC_CONTROLLED_WRITE_KINDS"
	// defaultKindName is the name of the kind the environment configures, unless renamed.
	defaultKindName = "default"
)

// kindEnvKeys are the settings a kind owns: its member contract, the pinned targets and, for a further kind, the policy its packages verify under. Everything else (the ledger, the approver keys,
// the sender, the retention) is shared and cannot be set per kind.
var kindEnvKeys = map[string]bool{
	controlledWriteContractEnv: true, controlledWritePinsEnv: true, controlledWriteEvidenceDirEnv: true, controlledWriteTargetEnv: true,
	controlledWriteCreateTargetEnv: true, controlledWriteJudgeEnv: true, controlledWriteDeleteTargetEnv: true, controlledWriteRequestPinsEnv: true,
	controlledWritePackagePolicyEnv: true, controlledWriteReferencesEnv: true,
}

// controlledWriteReferencesEnv is the path of the document that pins the references of a kind: which members of its desired state name a parent
// object, and the kind of that parent. A kind without one has no parents.
const controlledWriteReferencesEnv = "CIC_CONTROLLED_WRITE_REFERENCES"

// referencesDoc is the wire form of that document.
type referencesDoc struct {
	References []struct {
		Member     string `json:"member"`
		ParentKind string `json:"parent_kind"`
		// ListingField is the member of the provider's listed element that shows the parent's identifier: the relation of an object that
		// already existed is shown by the host's own list read at this member. Without it the kind adopts nothing.
		ListingField string `json:"listing_field"`
		// Relation names, instead, the relation the provider keeps in another resource: the operator's effective-configuration profile (a file),
		// the profile field whose select-unique rule derives the parent, and the pinned read of that resource. The adoption then rests on the
		// host's own read of that resource as well.
		Relation *struct {
			ProfileFile   string `json:"profile_file"`
			Field         string `json:"field"`
			ReadPath      string `json:"read_path"`
			ScopeQueryKey string `json:"scope_query_key"`
			NameQueryKey  string `json:"name_query_key"`
			// GrantOperation is the ABI operation the gate grants the host's read of that resource under.
			GrantOperation string `json:"grant_operation"`
		} `json:"relation"`
	} `json:"references"`
}

// loadReferencePins reads the references of one kind: member -> name of the parent's kind. Nothing is read for a kind that has none.
func loadReferencePins(src kindSource) (map[string]string, map[string]string, map[string]resolutionjudge.Relation, error) {
	p := strings.TrimSpace(src.get(controlledWriteReferencesEnv))
	if p == "" {
		return nil, nil, nil, nil
	}
	raw, err := readStrictFile(p, &strictjson.Shape{Free: true})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%s: %w", controlledWriteReferencesEnv, err)
	}
	var d referencesDoc
	if err := decodeAllMembers(raw, &d); err != nil {
		return nil, nil, nil, fmt.Errorf("%s: %w", controlledWriteReferencesEnv, err)
	}
	out, fields, relations := map[string]string{}, map[string]string{}, map[string]resolutionjudge.Relation{}
	for _, r := range d.References {
		if r.Member == "" || !kindNameRE.MatchString(r.ParentKind) || out[r.Member] != "" {
			return nil, nil, nil, fmt.Errorf("%s: a reference needs a member (once) and the name of its parent's kind", controlledWriteReferencesEnv)
		}
		out[r.Member] = r.ParentKind
		if r.ListingField != "" && r.Relation != nil {
			return nil, nil, nil, fmt.Errorf("%s: %q shows its parent by the listing or by a relation read, not both", controlledWriteReferencesEnv, r.Member)
		}
		if r.ListingField != "" {
			fields[r.Member] = r.ListingField
		}
		if r.Relation != nil {
			profile, err := readStrictFile(r.Relation.ProfileFile, &strictjson.Shape{Free: true})
			if err != nil {
				return nil, nil, nil, fmt.Errorf("%s: the profile of %q: %w", controlledWriteReferencesEnv, r.Member, err)
			}
			rel, err := resolutionjudge.RelationPin{Profile: profile, Field: r.Relation.Field, ReadPath: r.Relation.ReadPath, ScopeQueryKey: r.Relation.ScopeQueryKey,
				NameQueryKey: r.Relation.NameQueryKey, GrantOperation: r.Relation.GrantOperation}.Parse()
			if err != nil {
				return nil, nil, nil, fmt.Errorf("%s: the relation of %q: %w", controlledWriteReferencesEnv, r.Member, err)
			}
			relations[r.Member] = rel
		}
	}
	if len(out) == 0 {
		return nil, nil, nil, fmt.Errorf("%s: no reference", controlledWriteReferencesEnv)
	}
	return out, fields, relations, nil
}

// pinReferences gives every kind with references the create operation of each parent's kind, once all kinds are loaded: a parent must be
// another kind of the set that pins a create, and a kind is not its own parent.
func (s *kindSet) pinReferences() error {
	for _, k := range s.byName {
		if len(k.refKinds) == 0 {
			continue
		}
		ops := map[string]string{}
		for member, parent := range k.refKinds {
			pk, ok := s.byName[parent]
			if !ok || pk == k || pk.files == nil || pk.files.createOperation == "" {
				return fmt.Errorf("kind %q: the parent kind %q of %q is not another configured kind that pins a create", k.name, parent, member)
			}
			ops[member] = pk.files.createOperation
		}
		k.writer.SetReferences(ops)
	}
	return nil
}

// kindNameRE is the closed form of a kind name.
var kindNameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// kindSource is where the settings of one kind come from.
type kindSource struct {
	name string
	vals map[string]string // nil: the process environment
}

// get reads one setting of the kind: from its own document, or from the environment for the default kind.
func (s kindSource) get(key string) string {
	if s.vals == nil {
		return os.Getenv(key)
	}
	return s.vals[key]
}

// kindsDoc is the wire form of the document of the further kinds.
type kindsDoc struct {
	Kinds []struct {
		Name string            `json:"name"`
		Env  map[string]string `json:"env"`
	} `json:"kinds"`
}

// kindSources lists the settings of every kind: the default kind from the environment, then the kinds of the document. A name twice, a
// name that is not closed, or a setting the kind does not own is an error.
func kindSources() ([]kindSource, error) {
	name := strings.TrimSpace(os.Getenv(controlledWriteKindNameEnv))
	if name == "" {
		name = defaultKindName
	}
	if !kindNameRE.MatchString(name) {
		return nil, fmt.Errorf("%s: %q is not a kind name", controlledWriteKindNameEnv, name)
	}
	out := []kindSource{{name: name}}
	p := strings.TrimSpace(os.Getenv(controlledWriteKindsEnv))
	if p == "" {
		return out, nil
	}
	raw, err := readStrictFile(p, &strictjson.Shape{Free: true})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", controlledWriteKindsEnv, err)
	}
	var d kindsDoc
	if err := decodeAllMembers(raw, &d); err != nil {
		return nil, fmt.Errorf("%s: %w", controlledWriteKindsEnv, err)
	}
	if len(d.Kinds) == 0 {
		return nil, fmt.Errorf("%s: no kind", controlledWriteKindsEnv)
	}
	for _, k := range d.Kinds {
		if !kindNameRE.MatchString(k.Name) {
			return nil, fmt.Errorf("%s: %q is not a kind name", controlledWriteKindsEnv, k.Name)
		}
		for key := range k.Env {
			if !kindEnvKeys[key] {
				return nil, fmt.Errorf("%s: kind %q sets %s, which is shared by all kinds and is not a setting of a kind", controlledWriteKindsEnv, k.Name, key)
			}
		}
		out = append(out, kindSource{name: k.Name, vals: k.Env})
	}
	return out, nil
}

// writeKind is the configuration of one resource kind.
type writeKind struct {
	name string
	// contractID and measured are the admitted member contract and whether it is measured, for the log.
	contractID, measured string
	writer               *controlledwrite.Controller
	files                *writeFiles
	pins                 *readPins
	del                  *deleteConfig
	judges               *requestJudges
	judgeDoc             *judgeDoc
	// ops are the operations of the kind's pinned write targets (update, create, delete).
	ops []string
	// updateOp is the operation of the pinned update target.
	updateOp string
	// contract is the admitted member contract and updateTarget the pinned update target: the projection of an observed object and its read path.
	contract     *realizationrel.Admitted
	updateTarget controlledwrite.Target
	// refKinds pins the references of the kind: member of the desired state -> name of the parent's kind.
	refKinds map[string]string
}

// kindSet is the set of the configured kinds.
type kindSet struct {
	byName map[string]*writeKind
	byOp   map[string]*writeKind
	first  *writeKind
}

// writeKinds is the configured set; nil when the controlled write is not configured.
var writeKinds *kindSet

// add registers a kind. A kind name or a write operation that two kinds claim is an error: the target a request takes must be one.
func (s *kindSet) add(k *writeKind) error {
	if _, dup := s.byName[k.name]; dup {
		return fmt.Errorf("controlled write kind %q is configured twice", k.name)
	}
	for _, op := range k.ops {
		if other, dup := s.byOp[op]; dup {
			return fmt.Errorf("controlled write operation %q is pinned by the kinds %q and %q: a request must select one target", op, other.name, k.name)
		}
	}
	s.byName[k.name] = k
	for _, op := range k.ops {
		s.byOp[op] = k
	}
	if s.first == nil {
		s.first = k
	}
	return nil
}

// loadKind builds the controller of one kind from its settings, on the shared ledger, sender and retention.
func loadKind(src kindSource, base *writeFiles, keys map[string][]byte, led *approvalledger.Ledger, sender controlledwrite.Sender, view func() (approval.View, error), now func() time.Time) (*writeKind, error) {
	contractPath := strings.TrimSpace(src.get(controlledWriteContractEnv))
	targetPath := strings.TrimSpace(src.get(controlledWriteTargetEnv))
	var pins []string
	for _, p := range strings.Split(src.get(controlledWritePinsEnv), ",") {
		if p = strings.TrimSpace(p); p != "" {
			pins = append(pins, p)
		}
	}
	if contractPath == "" || targetPath == "" || len(pins) == 0 {
		return nil, fmt.Errorf("kind %q needs %s, %s and %s", src.name, controlledWriteContractEnv, controlledWritePinsEnv, controlledWriteTargetEnv)
	}
	contractRaw, err := os.ReadFile(contractPath) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, fmt.Errorf("kind %q: %s: %w", src.name, controlledWriteContractEnv, err)
	}
	contract, err := controlledwrite.AdmitContract(contractRaw, pins, evidenceDirSource(strings.TrimSpace(src.get(controlledWriteEvidenceDirEnv))))
	if err != nil {
		return nil, fmt.Errorf("kind %q: member contract admission: %w", src.name, err)
	}
	traw, err := readStrictFile(targetPath, &strictjson.Shape{Keys: map[string]*strictjson.Shape{"operation": nil, "method": nil, "path_template": nil, "binding_digest": nil},
		Required: []string{"operation", "method", "path_template", "binding_digest"}})
	if err != nil {
		return nil, fmt.Errorf("kind %q: %s: %w", src.name, controlledWriteTargetEnv, err)
	}
	var td targetDoc
	if err := json.Unmarshal(traw, &td); err != nil {
		return nil, fmt.Errorf("kind %q: %s: %w", src.name, controlledWriteTargetEnv, err)
	}
	x, err := loadKindExtras(src)
	if err != nil {
		return nil, fmt.Errorf("kind %q: %w", src.name, err)
	}
	reqJudges, err := loadRequestJudges(src, x.judgeD, x.ct, td)
	if err != nil {
		return nil, fmt.Errorf("kind %q: %w", src.name, err)
	}
	refKinds, listingFields, relations, err := loadReferencePins(src)
	if err != nil {
		return nil, fmt.Errorf("kind %q: %w", src.name, err)
	}
	if aj, ok := adoptJudgeOf(x.del).(resolutionjudge.AdoptJudge); ok && (len(listingFields) > 0 || len(relations) > 0) {
		aj.ParentFields, aj.Relations = listingFields, relations
		x.del.adoptJudge = aj
	}
	realizationDigest := ""
	if admittedRealization != nil {
		realizationDigest = admittedRealization.Digest
	}
	c, err := controlledwrite.New(controlledwrite.Config{
		Realization: realizationDigest, Contract: contract, Ledger: led,
		Target: controlledwrite.Target{Operation: td.Operation, Method: td.Method, PathTemplate: td.PathTemplate, BindingDigest: td.BindingDigest},
		View:   view, Sender: sender, Now: now, CreateTarget: x.ct, Judge: x.judge, DeleteTarget: deleteTargetOf(x.del), AbsenceJudge: absenceJudgeOf(x.del), DependentsJudge: dependentsJudgeOf(x.del), DeleteJudge: deleteJudgeOf(x.del),
		CreateRequestJudge: createRequestJudgeOf(reqJudges), UpdateRequestJudge: updateRequestJudgeOf(reqJudges), UpdateStateJudge: updateStateJudgeOf(reqJudges), AdoptJudge: adoptJudgeOf(x.del), BindJudge: bindJudgeOf(x.del), ExternalAbsenceJudge: externalAbsenceJudgeOf(x.del),
	})
	if err != nil {
		return nil, fmt.Errorf("kind %q: %w", src.name, err)
	}
	wf := *base
	wf.scopes, wf.createOperation, wf.contract = x.scopes, x.createO, contractRaw
	if err := wf.kindPolicy(src); err != nil {
		return nil, fmt.Errorf("kind %q: %w", src.name, err)
	}
	k := &writeKind{name: src.name, contractID: contract.ID(), measured: contract.Measured(), writer: c, files: &wf, pins: x.pins, del: x.del, judges: reqJudges, judgeDoc: x.judgeD, updateOp: td.Operation, refKinds: refKinds,
		contract: contract, updateTarget: controlledwrite.Target{Operation: td.Operation, Method: td.Method, PathTemplate: td.PathTemplate, BindingDigest: td.BindingDigest}}
	k.ops = []string{td.Operation}
	if x.ct != nil {
		k.ops = append(k.ops, x.ct.Operation)
	}
	if x.del != nil {
		k.ops = append(k.ops, x.del.op)
	}
	return k, nil
}

// opsOfDecision lists the pinned write operations a Decision names, whatever its kind: the operation member of a create, delete or adoption
// Decision, the operation of the target of an update Decision, or the operation of the target string of a resolution or closing. It is
// only the routing of the request; the controller verifies the Decision and its pins in full.
func opsOfDecision(raw []byte) []string {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	var ops []string
	if v, ok := m["operation"]; ok {
		var s string
		if json.Unmarshal(v, &s) == nil && s != "" {
			ops = append(ops, s)
		}
	}
	if v, ok := m["target"]; ok {
		var s string
		var t struct {
			Operation string `json:"operation"`
		}
		switch {
		case json.Unmarshal(v, &s) == nil:
			if i := strings.IndexByte(s, '|'); i > 0 {
				ops = append(ops, s[:i])
			}
		case json.Unmarshal(v, &t) == nil && t.Operation != "":
			ops = append(ops, t.Operation)
		}
	}
	return ops
}

// kindError is a refusal to select a target.
type kindError struct{ code, detail string }

// Error is the code and the detail.
func (e *kindError) Error() string { return e.code + ": " + e.detail }

// pick selects the one kind a request is for. The kind the request names (empty: not named), and every operation the request's Decisions
// name, must lead to the same kind; an unknown kind, an unknown operation, operations of two kinds, or a name that disagrees with the
// operations is refused. Without a name and without an operation the kind is the only one, and refused when there are several. With one
// kind configured an operation it does not pin is left to its controller, which refuses it.
func (s *kindSet) pick(name string, ops ...string) (*writeKind, *kindError) {
	var k *writeKind
	if name != "" {
		var ok bool
		if k, ok = s.byName[name]; !ok {
			return nil, &kindError{"UNKNOWN_KIND", fmt.Sprintf("no resource kind %q is configured", name)}
		}
	}
	for _, op := range ops {
		o, ok := s.byOp[op]
		if !ok && len(s.byName) == 1 {
			// one kind: there is nothing to select between, and the controller refuses an operation it does not pin with its own code
			o, ok = s.first, true
		}
		if !ok {
			return nil, &kindError{"UNKNOWN_OPERATION", fmt.Sprintf("no resource kind pins the operation %q", op)}
		}
		if k != nil && o != k {
			if name != "" {
				return nil, &kindError{"KIND_MISMATCH", fmt.Sprintf("the request names the kind %q but the operation %q is pinned by %q", name, op, o.name)}
			}
			return nil, &kindError{"MIXED_KIND", fmt.Sprintf("the request names operations of the kinds %q and %q", k.name, o.name)}
		}
		k = o
	}
	if k == nil {
		if len(s.byName) != 1 {
			names := make([]string, 0, len(s.byName))
			for n := range s.byName {
				names = append(names, n)
			}
			sort.Strings(names)
			return nil, &kindError{"KIND_REQUIRED", fmt.Sprintf("several resource kinds are configured (%s): the request must name one", strings.Join(names, ", "))}
		}
		return s.first, nil
	}
	return k, nil
}

// kindFor selects the kind of a request and answers the refusal itself: nothing is reserved or sent for a request without one target.
func kindFor(w http.ResponseWriter, name string, decisions ...[]byte) (*writeKind, bool) {
	var ops []string
	for _, d := range decisions {
		ops = append(ops, opsOfDecision(d)...)
	}
	return kindForOps(w, name, ops...)
}

// kindForOps is kindFor for operations the host read from its own ledger rather than from a Decision of the caller.
func kindForOps(w http.ResponseWriter, name string, ops ...string) (*writeKind, bool) {
	if writeKinds == nil {
		writeError(w, http.StatusServiceUnavailable, "controlled_write_not_configured", "the controlled write is not configured on this relay")
		return nil, false
	}
	k, err := writeKinds.pick(name, ops...)
	if err != nil {
		writeJSONStatus(w, http.StatusUnprocessableEntity, map[string]any{"error": controlledWriteError{Stage: controlledwrite.StageEnforcement, Code: err.code, Detail: err.detail}})
		return nil, false
	}
	return k, true
}

// kindPolicy gives a further kind the package policy of its own: the pins of a package (its create, delete and absence targets, its contract) are
// the kind's, so a package of one kind is never verified under the pins of another. The default kind keeps the shared policy; a further kind
// without one keeps it too, and a policy with no package directory is refused, as for the shared one.
func (wf *writeFiles) kindPolicy(src kindSource) error {
	path := strings.TrimSpace(src.get(controlledWritePackagePolicyEnv))
	if src.vals == nil || path == "" {
		return nil
	}
	if wf.packageDir == "" {
		return fmt.Errorf("%s needs %s", controlledWritePackagePolicyEnv, controlledWritePackageDirEnv)
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path
	if err != nil {
		return fmt.Errorf("%s: %w", controlledWritePackagePolicyEnv, err)
	}
	pol, err := m5evidence.ParsePolicy(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", controlledWritePackagePolicyEnv, err)
	}
	wf.policy = &pol
	return nil
}
