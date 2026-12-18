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

// OperationPolicy is what the operator allows for one intent operation.
type OperationPolicy struct {
	Methods      []string `json:"methods"`
	PathTemplate string   `json:"path_template"` // contains exactly one {resource_id}
	QueryKeys    []string `json:"query_keys,omitempty"`
	// RetainResponse is the operator's decision to keep the raw response body of the operation as evidence. The body may
	// hold sensitive data. Only a GET operation without query keys may be retained: the record names neither.
	RetainResponse bool `json:"retain_response,omitempty"`
	// Collection makes the operation a request on a collection path (a list read, a create): the path_template then holds no
	// {resource_id}, the request path must equal it exactly, and the intent's resource_id names the object the request is
	// about (an instance whose attachments are listed, the logical target a create is made for). The resource_id still needs
	// its binding digest in Bindings. Omitted when false, so the digest of a policy without it is unchanged.
	Collection bool `json:"collection,omitempty"`
	// QueryBind makes a query key of a collection operation carry exactly the intent's resource_id (the value is "resource_id").
	QueryBind map[string]string `json:"query_bind,omitempty"`
	// QueryPin makes a query key of a collection operation carry one of the listed values and no other; it is how the operator
	// pins a scope (a compartment) instead of leaving the value to the guest.
	QueryPin map[string][]string `json:"query_pin,omitempty"`
}

// Policy is the operator-owned deployment policy the host validates every request against.
// It is NOT guest-supplied and not part of the module artifact.
type Policy struct {
	Hosts                   []string                   `json:"hosts"`
	Operations              map[string]OperationPolicy `json:"operations"`
	Bindings                map[string]string          `json:"bindings"` // resource_id -> binding digest
	ResponseHeaderAllowlist []string                   `json:"response_header_allowlist"`
	// ObservationOnly makes the policy an observation profile: no method but GET/HEAD leaves the
	// host, whatever the operations list allows.
	ObservationOnly bool `json:"observation_only"`
	// RecordSignedAt makes the host write the time of a signed request into its record. Omitted when false, so the
	// digest of a policy without it is unchanged.
	RecordSignedAt bool `json:"record_signed_at,omitempty"`
	// RecordQuery makes the host write the digest of the request's canonical query into every record (record form 2). Omitted
	// when false, so the digest of a policy without it, and the bytes of the records it produces, are unchanged.
	RecordQuery bool   `json:"record_query,omitempty"`
	Limits      Limits `json:"limits"`
}

var (
	// sha256Re is a package-level table or pattern of the cic-flow.send host capability.
	sha256Re = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// pathTrickRe is a package-level table or pattern of the cic-flow.send host capability.
	pathTrickRe = regexp.MustCompile(`(?i)(^|/)\.\.?(/|$)|//|%2[ef]|%5c|\\`)
	// validMethods is a package-level table or pattern of the cic-flow.send host capability.
	validMethods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}
)

// resourcePlaceholder is a named constant of the cic-flow.send host capability.
const resourcePlaceholder = "{resource_id}"

// Validate rejects a policy that cannot be enforced unambiguously (fail-closed at configuration).
func (p Policy) Validate() error {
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
		if op.RetainResponse && (len(op.QueryKeys) != 0 || len(op.Methods) != 1 || op.Methods[0] != "GET") {
			return fmt.Errorf("policy: operation %q: retain_response needs the method GET alone and no query keys", name)
		}
		if !op.Collection && (len(op.QueryBind) != 0 || len(op.QueryPin) != 0) {
			return fmt.Errorf("policy: operation %q: query_bind and query_pin belong to a collection operation", name)
		}
		if op.Collection {
			if strings.Contains(op.PathTemplate, resourcePlaceholder) || !strings.HasPrefix(op.PathTemplate, "/") ||
				strings.ContainsAny(op.PathTemplate, "?#{}") || pathTrickRe.MatchString(op.PathTemplate) {
				return fmt.Errorf("policy: operation %q: a collection path_template must start with / and hold no placeholder", name)
			}
			if op.RetainResponse {
				return fmt.Errorf("policy: operation %q: a collection operation keeps no raw response", name)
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
				if v != "resource_id" || !contains(op.QueryKeys, k) {
					return fmt.Errorf("policy: operation %q: query_bind %q must bind a listed query key to resource_id", name, k)
				}
			}
			for k := range op.QueryPin {
				if !contains(op.QueryKeys, k) {
					return fmt.Errorf("policy: operation %q: query_pin %q is not a listed query key", name, k)
				}
			}
			continue
		}
		if strings.Count(op.PathTemplate, resourcePlaceholder) != 1 || !strings.HasPrefix(op.PathTemplate, "/") ||
			strings.ContainsAny(op.PathTemplate, "?#") {
			return fmt.Errorf("policy: operation %q: path_template must start with / and hold exactly one %s", name, resourcePlaceholder)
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
	wantPath := strings.Replace(op.PathTemplate, resourcePlaceholder, in.ResourceID, 1)
	if pathTrickRe.MatchString(path) || path != wantPath {
		return CodePolicyPath
	}
	for k, v := range query {
		if !contains(op.QueryKeys, k) {
			return CodePolicyPath
		}
		if !op.Collection {
			continue
		}
		if _, bound := op.QueryBind[k]; bound {
			if v != in.ResourceID {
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

// maxQueryCandidates bounds the queries an operation can be checked against: a larger set is not enumerated.
const maxQueryCandidates = 256

// QueryDigests returns the digest of every canonical query the operation allows for resourceID, in the form a record of form 2
// carries it, and true only when the allowed queries are a finite set that can be listed. A key bound to the resource takes the
// resource id, a pinned key takes each of its pinned values (the product of the pinned lists); an operation with no query keys
// allows exactly the empty query. An operation whose query values are free (a query key that is neither bound nor pinned) or
// whose set exceeds maxQueryCandidates cannot be checked, and returns false: a verifier then refuses to call the query bound.
func (op OperationPolicy) QueryDigests(resourceID string) ([]string, bool) {
	if len(op.QueryKeys) == 0 {
		return []string{sha([]byte(""))}, true
	}
	if !op.Collection {
		return nil, false
	}
	combos := []map[string]string{{}}
	for _, k := range op.QueryKeys {
		var values []string
		switch {
		case op.QueryBind[k] == "resource_id":
			values = []string{resourceID}
		case len(op.QueryPin[k]) > 0:
			values = op.QueryPin[k]
		default:
			return nil, false
		}
		next := make([]map[string]string, 0, len(combos)*len(values))
		for _, c := range combos {
			for _, v := range values {
				n := make(map[string]string, len(c)+1)
				for ck, cv := range c {
					n[ck] = cv
				}
				n[k] = v
				next = append(next, n)
			}
		}
		if len(next) > maxQueryCandidates {
			return nil, false
		}
		combos = next
	}
	out := make([]string, 0, len(combos))
	for _, c := range combos {
		out = append(out, sha([]byte(CanonicalQuery(c))))
	}
	return out, true
}
