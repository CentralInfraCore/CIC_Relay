package hostsign

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Limits are the timeout and size caps of one call. The operator policy gives the upper bound;
// a profile can only narrow it; a guest request carries no limit at all (SS-05).
type Limits struct {
	TimeoutMS        int `json:"timeout_ms"`
	MaxRequestBytes  int `json:"max_request_bytes"`
	MaxResponseBytes int `json:"max_response_bytes"`
}

// ErrLimitExceedsOperatorCap is returned when a profile limit is wider than the operator cap.
var ErrLimitExceedsOperatorCap = errors.New("LIMIT_EXCEEDS_OPERATOR_CAP")

// effectiveLimits is min(operator, profile) per field; a zero profile field does not narrow.
// It fails if the profile limit is wider than the operator cap.
func effectiveLimits(operator, profile Limits) (Limits, error) {
	pick := func(op, pr int) (int, error) {
		if pr == 0 {
			return op, nil
		}
		if pr > op {
			return 0, ErrLimitExceedsOperatorCap
		}
		return pr, nil
	}
	var out Limits
	var err error
	if out.TimeoutMS, err = pick(operator.TimeoutMS, profile.TimeoutMS); err != nil {
		return Limits{}, err
	}
	if out.MaxRequestBytes, err = pick(operator.MaxRequestBytes, profile.MaxRequestBytes); err != nil {
		return Limits{}, err
	}
	if out.MaxResponseBytes, err = pick(operator.MaxResponseBytes, profile.MaxResponseBytes); err != nil {
		return Limits{}, err
	}
	return out, nil
}

// AlsoPath is one further exact path template of an operation, for the kind of object whose resource ids start with IDPrefix.
type AlsoPath struct {
	// PathTemplate holds exactly one {resource_id}.
	PathTemplate string `json:"path_template"`
	// IDPrefix is what the resource id has to start with.
	IDPrefix string `json:"id_prefix"`
}

// OperationPolicy is what the operator allows for one intent operation.
type OperationPolicy struct {
	Methods      []string `json:"methods"`
	PathTemplate string   `json:"path_template"` // contains exactly one {resource_id}
	// IDPrefix is what the resource id of this operation's PathTemplate has to start with (the kind of object an OCID names: ocid1.vcn.).
	// Required when AlsoPaths is not empty, so that the binding of one kind of object cannot be used on the path of another.
	IDPrefix string `json:"id_prefix,omitempty"`
	// AlsoPaths are further exact templates of a read the module makes under one operation name for several kinds of object (the module's
	// observe names no kind). Each holds exactly one {resource_id} like PathTemplate, has its own IDPrefix, and a request path has to equal
	// the template of the kind its resource id is of. Not allowed on a collection operation and omitted when empty, so the digest of a
	// policy without it is unchanged.
	AlsoPaths []AlsoPath `json:"also_paths,omitempty"`
	QueryKeys []string   `json:"query_keys,omitempty"`
	// RetainResponse is the operator's decision to keep the raw response body of the operation as evidence. The body may
	// hold sensitive data. Only a GET operation without query keys may be retained: the record names neither.
	RetainResponse bool `json:"retain_response,omitempty"`
	// Collection makes the operation a request on a collection path (a list read, a create): the path_template then holds no
	// {resource_id}, the request path must equal it exactly, and the intent's resource_id names the object the request is
	// about (an instance whose attachments are listed, the logical target a create is made for). The resource_id still needs
	// its binding digest in Bindings. Omitted when false, so the digest of a policy without it is unchanged.
	Collection bool `json:"collection,omitempty"`
	// QueryBind makes a query key of a collection operation carry exactly the intent's resource_id (the value "resource_id") or
	// the realization context's scope (the value "scope"), so the query of an execution is fully determined by what the execution
	// is about and the context it runs in.
	QueryBind map[string]string `json:"query_bind,omitempty"`
	// QueryPin makes a query key of a collection operation carry one of the listed values and no other; it is how the operator
	// pins a scope (a compartment) instead of leaving the value to the guest.
	QueryPin map[string][]string `json:"query_pin,omitempty"`
	// ReadsFor makes the operation a companion read of the named operation: a list read the guest may make INSIDE an authorized step of
	// that operation (an external-read step, such as the observation of an instance, that needs the list of the instance's attachments
	// too), under its own entry here with its own path, query and binding, and not as a step of its own. It is a collection read of method GET
	// alone; the named operation is another operation of the policy that is not itself a companion. Omitted when empty, so the digest of a
	// policy without it is unchanged.
	ReadsFor string `json:"reads_for,omitempty"`
	// PagingHeader names the response header whose presence says the list has a further page. A companion read must name one, and the
	// policy must both pass it back to the guest (response_header_allowlist) and record its state (record_response_headers, record_version
	// 3): then a guest that sees no such header sees the real absence of it, never a header the policy hid, and the record says the same
	// to an offline reader. Absence of paging evidence is therefore never taken for a whole list.
	PagingHeader string `json:"paging_header,omitempty"`
	// RelatedFrom makes the operation a read of one object that an earlier companion read of the same step named (the boot volume an
	// attachment list names): the request path holds {related_id} instead of {resource_id}, the intent's resource_id is still the
	// object the step is about (the instance, with its binding), and the identifier in the path is admitted only when the host itself
	// derived it, in this step, from the single-page answer of the operation RelatedFrom names, as the member RelatedPick of the one element
	// that satisfies RelatedWhere and RelatedRequire (a value "$resource_id" stands for the intent's object) and has the form RelatedPattern. So the permission is for that one identifier, in this step, for this object and scope: not for
	// any other object of the kind, and not for an identifier the guest or an earlier step supplied. A companion read of method GET alone,
	// with no query. Omitted when empty, so the digest of a policy without it is unchanged.
	RelatedFrom    string            `json:"related_from,omitempty"`
	RelatedPick    string            `json:"related_pick,omitempty"`
	RelatedWhere   map[string]string `json:"related_where,omitempty"`
	RelatedRequire map[string]string `json:"related_require,omitempty"`
	RelatedPattern string            `json:"related_pattern,omitempty"`
}

// Policy is the operator-owned deployment policy the host validates every request against.
// It is NOT guest-supplied and not part of the module artifact.
type Policy struct {
	Hosts      []string                   `json:"hosts"`
	Operations map[string]OperationPolicy `json:"operations"`
	Bindings   map[string]string          `json:"bindings"` // resource_id -> binding digest
	// HeldBindings are the binding digests of the objects the operator's own ledger holds, by identifier prefix ("ocid1.vcn." -> digest): an
	// object a create made has an identifier nobody could write into Bindings beforehand. A prefix binds an identifier only while the engine's
	// Held says the ledger holds that identifier as bound, so the prefix alone allows nothing. Omitted when empty, so the digest of a policy
	// without it is unchanged.
	HeldBindings            map[string]string `json:"held_bindings,omitempty"`
	ResponseHeaderAllowlist []string          `json:"response_header_allowlist"`
	// ObservationOnly makes the policy an observation profile: no method but GET/HEAD leaves the
	// host, whatever the operations list allows.
	ObservationOnly bool `json:"observation_only"`
	// RecordSignedAt makes the host write the time of a signed request into its record. Omitted when false, so the
	// digest of a policy without it is unchanged.
	RecordSignedAt bool `json:"record_signed_at,omitempty"`
	// RecordVersion is the record form the host writes under this policy: absent (0) is the form every existing record has; 2 adds
	// record_version and the digest of the request's canonical query to every record. No other value is a policy. Omitted when 0,
	// so the digest of a policy without it, and the bytes of the records it produces, are unchanged.
	RecordVersion int `json:"record_version,omitempty"`
	// RecordWriteLink makes the host require, for every write (any method but GET), the digests of the Approval and the Decision
	// that authorised it, and record them in the intent of the interaction record; a GET carries none. It needs record_version 2 or
	// 3. A policy without it, and the records it produces, are unchanged.
	RecordWriteLink bool `json:"record_write_link,omitempty"`
	// RecordResponseHeaders names the response headers whose presence or value carries meaning for a verifier (a paging
	// marker, say). Under record_version 3 the host writes, for every record, the digest of a headers document that says for each
	// name whether it was present (with its values), absent (the response was observed and does not have it) or unobservable
	// (no response was observed). It is the operator's list, never a guest's, and only with record_version 3.
	RecordResponseHeaders []string `json:"record_response_headers,omitempty"`
	Limits                Limits   `json:"limits"`
}

var (
	// sha256Re is a package-level table or pattern of the cic-flow.send host capability.
	sha256Re = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// pathTrickRe is a package-level table or pattern of the cic-flow.send host capability.
	headerNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	// pathTrickRe is a package-level table or pattern of the cic-flow.send host capability.
	pathTrickRe = regexp.MustCompile(`(?i)(^|/)\.\.?(/|$)|//|%2[ef]|%5c|\\`)
	// validMethods is a package-level table or pattern of the cic-flow.send host capability.
	validMethods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}
)

// alsoTemplates are the further templates of an operation.
func alsoTemplates(op OperationPolicy) []string {
	out := make([]string, 0, len(op.AlsoPaths))
	for _, a := range op.AlsoPaths {
		out = append(out, a.PathTemplate)
	}
	return out
}

// templateFor is the one template the operation admits for a resource id: the id's own kind decides, so that the binding of an object of
// one kind is never used on the path of another. Without further paths it is the PathTemplate, whatever the id (the policy's old form).
func (op OperationPolicy) templateFor(resourceID string) (string, bool) {
	if len(op.AlsoPaths) == 0 {
		return op.PathTemplate, true
	}
	if strings.HasPrefix(resourceID, op.IDPrefix) {
		return op.PathTemplate, true
	}
	for _, a := range op.AlsoPaths {
		if strings.HasPrefix(resourceID, a.IDPrefix) {
			return a.PathTemplate, true
		}
	}
	return "", false
}

// TemplateFor is templateFor for a reader outside the host (the independent verifier): the one path template the operation admits for the
// resource id, by the kind the id is of.
func (op OperationPolicy) TemplateFor(resourceID string) (string, bool) {
	return op.templateFor(resourceID)
}

// resourcePlaceholder is a named constant of the cic-flow.send host capability.
const resourcePlaceholder = "{resource_id}"

// relatedPlaceholder is the place of the identifier a related read names in its path_template.
const relatedPlaceholder = "{related_id}"

// Validate rejects a policy that cannot be enforced unambiguously (fail-closed at configuration).
func (p Policy) Validate() error {
	if p.RecordVersion != 0 && p.RecordVersion != RecordFormQuery && p.RecordVersion != RecordFormHeaders {
		return fmt.Errorf("policy: record_version %d is not a record form", p.RecordVersion)
	}
	if p.RecordWriteLink && p.RecordVersion == 0 {
		return errors.New("policy: record_write_link needs record_version 2 or 3")
	}
	if (p.RecordVersion == RecordFormHeaders) != (len(p.RecordResponseHeaders) != 0) {
		return errors.New("policy: record_response_headers belong to record_version 3, and record_version 3 needs at least one")
	}
	seenHeader := map[string]bool{}
	for _, h := range p.RecordResponseHeaders {
		if !headerNameRe.MatchString(h) || contains(ForbiddenResponseHeaders, h) || seenHeader[h] {
			return fmt.Errorf("policy: record_response_headers: %q is not a distinct, lowercase, recordable header name", h)
		}
		seenHeader[h] = true
	}
	if len(p.Hosts) == 0 {
		return errors.New("policy: no hosts")
	}
	for _, h := range p.Hosts {
		if h == "" || h != strings.ToLower(h) || strings.ContainsAny(h, "*/ ?#") {
			return fmt.Errorf("policy: host %q must be an exact lowercase host name", h)
		}
	}
	if len(p.Operations) == 0 {
		return errors.New("policy: no operations")
	}
	for name, op := range p.Operations {
		if name == "" || len(op.Methods) == 0 {
			return fmt.Errorf("policy: operation %q needs methods", name)
		}
		for _, m := range op.Methods {
			if !validMethods[m] {
				return fmt.Errorf("policy: operation %q: unknown method %q", name, m)
			}
		}
		if op.RetainResponse && ((len(op.QueryKeys) != 0 && !op.Collection) || len(op.Methods) != 1 || op.Methods[0] != "GET") {
			return fmt.Errorf("policy: operation %q: retain_response needs the method GET alone and, outside a collection operation, no query keys", name)
		}
		if op.RelatedFrom != "" {
			if err := p.validateRelated(name, op); err != nil {
				return err
			}
			continue
		}
		if op.RelatedPick != "" || len(op.RelatedWhere) != 0 || len(op.RelatedRequire) != 0 || op.RelatedPattern != "" {
			return fmt.Errorf("policy: operation %q: related_pick, related_where, related_require and related_pattern belong to a related read", name)
		}
		if op.ReadsFor != "" {
			host, ok := p.Operations[op.ReadsFor]
			if !op.Collection || len(op.Methods) != 1 || op.Methods[0] != "GET" || op.ReadsFor == name || !ok || host.ReadsFor != "" {
				return fmt.Errorf("policy: operation %q: reads_for makes a GET collection read a companion of another operation of the policy that is not itself a companion", name)
			}
			if op.PagingHeader == "" || op.PagingHeader != strings.ToLower(op.PagingHeader) || !contains(p.ResponseHeaderAllowlist, op.PagingHeader) ||
				!contains(p.RecordResponseHeaders, op.PagingHeader) || p.RecordVersion != RecordFormHeaders {
				return fmt.Errorf("policy: operation %q: a companion read names its paging header, which the policy must pass to the guest and record (record_version 3)", name)
			}
		} else if op.PagingHeader != "" {
			return fmt.Errorf("policy: operation %q: paging_header belongs to a companion read", name)
		}
		if op.Collection && (len(op.AlsoPaths) != 0 || op.IDPrefix != "") {
			return fmt.Errorf("policy: operation %q: also_path_templates belong to an operation on one object", name)
		}
		if !op.Collection && (len(op.QueryBind) != 0 || len(op.QueryPin) != 0) {
			return fmt.Errorf("policy: operation %q: query_bind and query_pin belong to a collection operation", name)
		}
		if op.Collection {
			if strings.Contains(op.PathTemplate, resourcePlaceholder) || !strings.HasPrefix(op.PathTemplate, "/") ||
				strings.ContainsAny(op.PathTemplate, "?#{}") || pathTrickRe.MatchString(op.PathTemplate) {
				return fmt.Errorf("policy: operation %q: a collection path_template must start with / and hold no placeholder", name)
			}
			for _, k := range op.QueryKeys {
				_, bound := op.QueryBind[k]
				pins, pinned := op.QueryPin[k]
				if bound == pinned { // neither (free value) or both (ambiguous)
					return fmt.Errorf("policy: operation %q: query key %q of a collection operation needs exactly one of query_bind and query_pin", name, k)
				}
				if pinned && len(pins) == 0 {
					return fmt.Errorf("policy: operation %q: query key %q is pinned to no value", name, k)
				}
			}
			for k, v := range op.QueryBind {
				if (v != QueryBindResource && v != QueryBindScope) || !contains(op.QueryKeys, k) {
					return fmt.Errorf("policy: operation %q: query_bind %q must bind a listed query key to resource_id or scope", name, k)
				}
			}
			for k := range op.QueryPin {
				if !contains(op.QueryKeys, k) {
					return fmt.Errorf("policy: operation %q: query_pin %q is not a listed query key", name, k)
				}
			}
			continue
		}
		for _, tmpl := range append([]string{op.PathTemplate}, alsoTemplates(op)...) {
			if strings.Count(tmpl, resourcePlaceholder) != 1 || !strings.HasPrefix(tmpl, "/") || strings.ContainsAny(tmpl, "?#") || pathTrickRe.MatchString(tmpl) {
				return fmt.Errorf("policy: operation %q: path_template must start with / and hold exactly one %s", name, resourcePlaceholder)
			}
		}
		if len(op.AlsoPaths) != 0 {
			prefixes := map[string]bool{op.IDPrefix: true}
			for _, a := range op.AlsoPaths {
				if prefixes[a.IDPrefix] {
					return fmt.Errorf("policy: operation %q: every template of an operation with also_paths has its own non-empty id_prefix", name)
				}
				prefixes[a.IDPrefix] = true
			}
			if op.IDPrefix == "" {
				return fmt.Errorf("policy: operation %q: id_prefix is required with also_paths", name)
			}
			for prefix := range prefixes {
				for other := range prefixes {
					if prefix != other && strings.HasPrefix(other, prefix) {
						return fmt.Errorf("policy: operation %q: the id_prefix %q is a prefix of %q", name, prefix, other)
					}
				}
			}
		} else if op.IDPrefix != "" && !strings.HasPrefix(op.IDPrefix, "ocid1.") {
			return fmt.Errorf("policy: operation %q: id_prefix %q is not an identifier prefix", name, op.IDPrefix)
		}
	}
	for prefix, d := range p.HeldBindings {
		if !strings.HasPrefix(prefix, "ocid1.") || !strings.HasSuffix(prefix, ".") || !sha256Re.MatchString(d) {
			return fmt.Errorf("policy: held binding %q is not an identifier prefix (ocid1.<kind>.) with a sha256 digest", prefix)
		}
	}
	for id, d := range p.Bindings {
		if id == "" || pathTrickRe.MatchString(id) || strings.ContainsAny(id, "/?#% ") {
			return fmt.Errorf("policy: resource id %q is not path-safe", id)
		}
		if !sha256Re.MatchString(d) {
			return fmt.Errorf("policy: binding digest of %q is not sha256:<hex>", id)
		}
	}
	for _, h := range p.ResponseHeaderAllowlist {
		if h != strings.ToLower(h) {
			return fmt.Errorf("policy: response header %q must be lowercase", h)
		}
	}
	l := p.Limits
	if l.TimeoutMS <= 0 || l.MaxRequestBytes <= 0 || l.MaxResponseBytes <= 0 {
		return errors.New("policy: operator limits must be positive")
	}
	return nil
}

// Bytes is the domain-separated canonical form of the policy (encoding/json sorts map keys; list fields are sorted copies);
// its content address is the policy digest.
func (p Policy) Bytes() []byte {
	c := p
	c.Hosts = sortedCopy(p.Hosts)
	c.ResponseHeaderAllowlist = sortedCopy(p.ResponseHeaderAllowlist)
	c.Operations = map[string]OperationPolicy{}
	for k, op := range p.Operations {
		op.Methods = sortedCopy(op.Methods)
		op.QueryKeys = sortedCopy(op.QueryKeys)
		c.Operations[k] = op
	}
	b, _ := json.Marshal(c)
	return append([]byte(PolicyHeader), b...)
}

// Digest is the policy digest recorded in every host interaction: sha256 over Bytes.
func (p Policy) Digest() string {
	sum := sha256.Sum256(p.Bytes())
	return "sha256:" + hex.EncodeToString(sum[:])
}

// PolicyHeader is the domain line of the canonical policy form.
const PolicyHeader = "CICHOSTPOLICYv1\n"

// sortedCopy is a helper of the cic-flow.send host capability.
func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

// contains is a helper of the cic-flow.send host capability.
func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// TargetIntent is the intent part of a request as the target validation sees it.
type TargetIntent struct {
	Operation     string
	ResourceID    string
	BindingDigest string
}

// ValidateTarget is the normative host-side target validation (contract SS-03). It returns "" when
// the request is within the policy, else the POLICY_* code of the first failing step, in the
// fixed order: (1) operation, (2) host, (3) method, (4) resource, (5) binding digest, (6) path+query.
func (p Policy) ValidateTarget(in TargetIntent, method, host, path string, query map[string]string) string {
	return p.ValidateTargetIn("", in, method, host, path, query)
}

// ValidateTargetIn is ValidateTarget in a realization context of the given scope. A query key bound to the scope must carry
// exactly it; with no scope (an empty string) such a key can carry nothing, so the request is refused.
func (p Policy) ValidateTargetIn(scope string, in TargetIntent, method, host, path string, query map[string]string) string {
	op, ok := p.Operations[in.Operation]
	if !ok {
		return CodePolicyTarget
	}
	if !contains(p.Hosts, host) {
		return CodePolicyHost
	}
	if !contains(op.Methods, method) || (p.ObservationOnly && method != "GET" && method != "HEAD") {
		return CodePolicyMethod
	}
	want, ok := p.Bindings[in.ResourceID]
	if !ok {
		return CodePolicyTarget
	}
	if want != in.BindingDigest {
		return CodePolicyBinding
	}
	if op.RelatedFrom != "" {
		return op.relatedPathDenial(path, query)
	}
	tmpl, ok := op.templateFor(in.ResourceID)
	if !ok || pathTrickRe.MatchString(path) || path != strings.Replace(tmpl, resourcePlaceholder, in.ResourceID, 1) {
		return CodePolicyPath
	}
	for k, v := range query {
		if !contains(op.QueryKeys, k) {
			return CodePolicyPath
		}
		if !op.Collection {
			continue
		}
		if kind, bound := op.QueryBind[k]; bound {
			want, ok := bindValue(kind, in.ResourceID, scope)
			if !ok || v != want {
				return CodePolicyPath
			}
		} else if !contains(op.QueryPin[k], v) {
			return CodePolicyPath
		}
	}
	if op.Collection { // every bound or pinned key must be present: a missing scope is not a wider one
		for k := range op.QueryBind {
			if _, ok := query[k]; !ok {
				return CodePolicyPath
			}
		}
		for k := range op.QueryPin {
			if _, ok := query[k]; !ok {
				return CodePolicyPath
			}
		}
	}
	return ""
}

// The values of query_bind.
const (
	// QueryBindResource binds a query key to the intent's resource_id.
	QueryBindResource = "resource_id"
	// QueryBindScope binds a query key to the realization context's scope.
	QueryBindScope = "scope"
)

// bindValue is the value a bound query key carries: the resource or the scope. A scope bound to no scope is no value.
func bindValue(kind, resourceID, scope string) (string, bool) {
	switch kind {
	case QueryBindResource:
		return resourceID, resourceID != ""
	case QueryBindScope:
		return scope, scope != ""
	}
	return "", false
}

// ExpectedQuery returns the one query an execution about resourceID in scope sends under this operation: a bound key takes the
// resource or the scope, a pinned key its one pinned value; an operation with no query keys sends none. It returns false when the
// query is not determined by the execution: a key that is neither bound nor pinned (free), or pinned to more than one value (the
// execution's choice is then not recoverable from what the verifier holds), or a bound key with nothing to bind to. A verifier
// refuses to call such a query bound.
func (op OperationPolicy) ExpectedQuery(resourceID, scope string) (map[string]string, bool) {
	if len(op.QueryKeys) == 0 {
		return map[string]string{}, true
	}
	if !op.Collection {
		return nil, false
	}
	q := make(map[string]string, len(op.QueryKeys))
	for _, k := range op.QueryKeys {
		if kind, bound := op.QueryBind[k]; bound {
			v, ok := bindValue(kind, resourceID, scope)
			if !ok {
				return nil, false
			}
			q[k] = v
		} else if len(op.QueryPin[k]) == 1 {
			q[k] = op.QueryPin[k][0]
		} else {
			return nil, false
		}
	}
	return q, true
}

// ExpectedQueryDigest is the digest of ExpectedQuery's canonical form, as a record of form 2 carries it.
func (op OperationPolicy) ExpectedQueryDigest(resourceID, scope string) (string, bool) {
	q, ok := op.ExpectedQuery(resourceID, scope)
	if !ok {
		return "", false
	}
	return sha([]byte(CanonicalQuery(q))), true
}

// withHeld is the policy with the binding of one identifier added, when a prefix of HeldBindings names it and held says the ledger holds it.
// An identifier the policy binds exactly keeps its own binding.
func (p Policy) withHeld(id string, held func(string) bool) Policy {
	if _, exact := p.Bindings[id]; exact || held == nil || len(p.HeldBindings) == 0 || !held(id) {
		return p
	}
	for prefix, d := range p.HeldBindings {
		if strings.HasPrefix(id, prefix) {
			bound := make(map[string]string, len(p.Bindings)+1)
			for k, v := range p.Bindings {
				bound[k] = v
			}
			bound[id] = d
			p.Bindings = bound
			return p
		}
	}
	return p
}

// validateRelated judges a related read at configuration: a GET with no query, of the same step operation as the companion list it is
// derived from, whose path holds exactly one {related_id} and no {resource_id}, and which says how the identifier is picked.
func (p Policy) validateRelated(name string, op OperationPolicy) error {
	src, ok := p.Operations[op.RelatedFrom]
	if !ok || op.RelatedFrom == name || !src.Collection || src.ReadsFor == "" || src.ReadsFor != op.ReadsFor || src.PagingHeader == "" {
		return fmt.Errorf("policy: operation %q: related_from names a companion list read of the same operation as this read", name)
	}
	if len(op.Methods) != 1 || op.Methods[0] != "GET" || len(op.QueryKeys) != 0 || op.Collection || len(op.AlsoPaths) != 0 || op.IDPrefix != "" ||
		len(op.QueryBind) != 0 || len(op.QueryPin) != 0 || op.PagingHeader != "" {
		return fmt.Errorf("policy: operation %q: a related read is a GET with no query, on one path", name)
	}
	if strings.Count(op.PathTemplate, relatedPlaceholder) != 1 || strings.Contains(op.PathTemplate, resourcePlaceholder) || !strings.HasPrefix(op.PathTemplate, "/") ||
		strings.ContainsAny(op.PathTemplate, "?#") || pathTrickRe.MatchString(op.PathTemplate) {
		return fmt.Errorf("policy: operation %q: the path_template of a related read holds exactly one %s and no %s", name, relatedPlaceholder, resourcePlaceholder)
	}
	if op.RelatedPick == "" || len(op.RelatedWhere) == 0 || op.RelatedPattern == "" {
		return fmt.Errorf("policy: operation %q: a related read names its pick, its where-conditions and the form of the identifier", name)
	}
	if _, err := regexp.Compile(op.RelatedPattern); err != nil || !strings.HasPrefix(op.RelatedPattern, "^") || !strings.HasSuffix(op.RelatedPattern, "$") {
		return fmt.Errorf("policy: operation %q: related_pattern is an anchored regular expression (^...$)", name)
	}
	return nil
}

// relatedPathDenial judges the request path of a related read: the template with one identifier of the declared form in the place of
// {related_id}, and nothing else. That the host derived that identifier is the engine's check, made once per request.
func (op OperationPolicy) relatedPathDenial(path string, query map[string]string) string {
	if len(query) != 0 {
		return CodePolicyPath
	}
	if _, ok := op.relatedID(path); !ok {
		return CodePolicyPath
	}
	return ""
}

// relatedID is the identifier a path carries in the place of {related_id}.
func (op OperationPolicy) relatedID(path string) (string, bool) {
	prefix, suffix, found := strings.Cut(op.PathTemplate, relatedPlaceholder)
	if !found || !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) || len(path) <= len(prefix)+len(suffix) {
		return "", false
	}
	id := path[len(prefix) : len(path)-len(suffix)]
	if strings.ContainsAny(id, "/?#% ") || pathTrickRe.MatchString(id) || !regexp.MustCompile(op.RelatedPattern).MatchString(id) {
		return "", false
	}
	return id, true
}

// RelatedPathID is the identifier a request path of a related read carries in the place of {related_id}, and whether the path is the
// template with one identifier of the declared form: the one rule the host applies to a request and the offline verifier to a record.
func (op OperationPolicy) RelatedPathID(path string) (string, bool) { return op.relatedID(path) }
