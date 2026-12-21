// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/realization"
)

const (
	originRes   = "ocid1.vcn.oc1.eu-frankfurt-1.aaaa"
	originScope = "ocid1.compartment.oc1..bbbb"
	originHost  = "iaas.eu-frankfurt-1.oraclecloud.com"
	originBind  = "sha256:abababababababababababababababababababababababababababababababab"
	originBody  = `{"id":"` + originRes + `","compartmentId":"` + originScope + `","displayName":"prod","mtu":9000}`
)

// originEvidence resolves objects from a map; an entry under another digest is a store that was altered.
type originEvidence map[string][]byte

func (m originEvidence) Get(d string) ([]byte, error) {
	b, ok := m[d]
	if !ok {
		return nil, &evidencestore.Error{Code: evidencestore.CodeMissing, Digest: d}
	}
	return b, nil
}

// refusingEvidence is a store that checks its own objects, as the real one does.
type refusingEvidence struct{}

func (refusingEvidence) Get(d string) ([]byte, error) {
	return nil, &evidencestore.Error{Code: evidencestore.CodeMismatch, Digest: d}
}

// originCase is a workflow of one read (step 0) and one evaluation of its answer (step 1), and what the operator pinned.
type originCase struct {
	policy      hostsign.Policy
	context     string
	body        string
	result      string
	record      map[string]any
	sendStep    map[string]any
	evalContext string
	pinPolicy   bool
	pinContext  bool
	scope       string
	resource    string
	// more are further records of the read step's interactions, after the first
	more []map[string]any
	// profiles are effective-configuration profile documents the operator pinned and the evidence retains
	profiles [][]byte
	// extraPolicies are further send policies the operator pinned and the evidence retains
	extraPolicies []hostsign.Policy
	// after changes the evidence once it is complete
	after func(c *originCase, ev originEvidence)
}

func goodOrigin() *originCase {
	return &originCase{
		policy: hostsign.Policy{Hosts: []string{originHost}, Bindings: map[string]string{originRes: originBind},
			Operations: map[string]hostsign.OperationPolicy{"observe": {Methods: []string{"GET"}, PathTemplate: "/20160918/vcns/{resource_id}", RetainResponse: true}},
			Limits:     hostsign.Limits{TimeoutMS: 1, MaxRequestBytes: 1, MaxResponseBytes: 4096}},
		context: `{"kind":"CICRealizationContext","version":1,"context_id":"o","provider":"oci","region":"eu-frankfurt-1","host":"` + originHost +
			`","base_path":"/20160918","scope_id":"` + originScope + `"}`,
		body:   originBody,
		result: `{"state":` + originBody + `,"effective_config":{"anything":1},"provider_metadata":{"resource_id":"x"}}`,
		record: map[string]any{"decision": "allowed", "method": "GET", "host": originHost, "status": json.Number("200"),
			"path_sha256": sha([]byte("/20160918/vcns/" + originRes)), "request_body_sha256": nil,
			"intent": map[string]any{"operation": "observe", "resource_id": originRes, "binding_digest": originBind}},
		sendStep:  map[string]any{"outcome": map[string]any{"execution": "SUCCEEDED", "authorization": "ALLOWED"}},
		pinPolicy: true, pinContext: true, scope: originScope, resource: originRes,
	}
}

// run completes the case and binds the observation of step 1.
func (c *originCase) run() observationOrigin {
	policy := c.policy.Bytes()
	contextDigest := realization.Digest([]byte(c.context))
	if _, set := c.record["policy_digest"]; !set {
		c.record["policy_digest"] = c.policy.Digest()
	}
	if _, set := c.record["response_body_sha256"]; !set {
		c.record["response_body_sha256"] = sha([]byte(c.body))
	}
	if c.evalContext == "" {
		c.evalContext = contextDigest
	}
	ev := originEvidence{c.policy.Digest(): policy, contextDigest: []byte(c.context), sha([]byte(c.body)): []byte(c.body)}
	for _, raw := range c.profiles {
		ev[sha(raw)] = raw
	}
	for _, p := range c.extraPolicies {
		ev[p.Digest()] = p.Bytes()
	}
	if c.after != nil {
		c.after(c, ev)
	}
	c.sendStep["references"] = map[string]any{"execution_context": map[string]any{"digest": "send"}, "host_interactions": map[string]any{"digest": "list"}}
	opt := Options{Evidence: ev, HostInteractions: map[string][]map[string]any{"list": append([]map[string]any{c.record}, c.more...)},
		ExecutionContexts: map[string]map[string]any{"send": {"realization_context_digest": contextDigest}, "eval": {"realization_context_digest": c.evalContext}}}
	for _, raw := range c.profiles {
		opt.AcceptedEffectiveConfigProfiles = append(opt.AcceptedEffectiveConfigProfiles, sha(raw))
	}
	if c.pinPolicy {
		opt.AcceptedSendPolicies = []string{c.policy.Digest()}
		for _, p := range c.extraPolicies {
			opt.AcceptedSendPolicies = append(opt.AcceptedSendPolicies, p.Digest())
		}
	}
	if c.pinContext {
		opt.AcceptedRealizationContexts = []string{contextDigest}
	}
	steps := []any{c.sendStep, map[string]any{"references": map[string]any{"execution_context": map[string]any{"digest": "eval"}}}}
	return bindObservations(steps, opt, []int{1}, []observed{{pos: 1, result: []byte(c.result), resourceID: c.resource, scope: c.scope}})
}

func TestAnObservationOfTheRecordedResponseIsBound(t *testing.T) {
	c := goodOrigin()
	got := c.run()
	assert.Empty(t, got.reason)
	assert.Equal(t, []string{"realization_context=" + realization.Digest([]byte(c.context)), "send_policy=" + c.policy.Digest()}, got.basis)
}

// positive control of the signed_at cases: the same recording policy with a well-formed member binds.
func TestARecordingPolicyWithAWellFormedSignedAtBinds(t *testing.T) {
	c := goodOrigin()
	c.policy.RecordSignedAt = true
	c.record["signed_at"] = "2026-12-11T19:00:06Z"
	assert.Empty(t, c.run().reason)
}

// a policy that does not record the time does not require it (the evidence made before the member existed).
func TestAPolicyThatDoesNotRecordTheTimeDoesNotRequireIt(t *testing.T) {
	c := goodOrigin()
	assert.Empty(t, c.run().reason)
}

// positive control of the query cases: the same recording policy with the digest of the empty query (a read of one object takes
// no query) binds.
func TestARecordingPolicyWithTheEmptyQueryDigestBinds(t *testing.T) {
	c := goodOrigin()
	c.policy.RecordVersion = 2
	c.record["record_version"] = json.Number("2")
	c.record["query_sha256"] = sha([]byte(""))
	assert.Empty(t, c.run().reason)
}

func TestEveryBrokenLinkLeavesTheObservationUnbound(t *testing.T) {
	foreign := strings.Replace(originBody, `"prod"`, `"other"`, 1)
	cases := map[string]struct {
		mutate func(c *originCase)
		want   string
	}{
		"a response of another execution": {func(c *originCase) { c.result = `{"state":` + foreign + `}` }, ReasonStateMismatch},
		"a modified raw response": {func(c *originCase) {
			c.after = func(c *originCase, ev originEvidence) { ev[sha([]byte(c.body))] = []byte(foreign) }
		}, ReasonEvidenceAltered},
		"the response not retained": {func(c *originCase) {
			c.after = func(c *originCase, ev originEvidence) { delete(ev, sha([]byte(c.body))) }
		}, ReasonEvidenceNotRetained},
		"the policy not retained": {func(c *originCase) {
			c.after = func(c *originCase, ev originEvidence) { delete(ev, c.policy.Digest()) }
		}, ReasonEvidenceNotRetained},
		"the context not retained": {func(c *originCase) { c.after = func(c *originCase, ev originEvidence) { delete(ev, c.evalContext) } }, ReasonEvidenceNotRetained},
		"another scope was asked":  {func(c *originCase) { c.scope = "ocid1.compartment.oc1..cccc" }, ReasonScopeMismatch},
		"the answer is of another scope": {func(c *originCase) {
			c.body = strings.Replace(originBody, originScope, "ocid1.compartment.oc1..cccc", 1)
			c.result = `{"state":` + c.body + `}`
		}, ReasonScopeMismatch},
		"the answer is of another object": {func(c *originCase) {
			c.body = strings.Replace(originBody, originRes, "ocid1.vcn.oc1.eu-frankfurt-1.zzzz", 1)
			c.result = `{"state":` + c.body + `}`
		}, ReasonTargetMismatch},
		"a differing state":                 {func(c *originCase) { c.result = `{"state":` + strings.Replace(originBody, "9000", "1500", 1) + `}` }, ReasonStateMismatch},
		"a number written another way":      {func(c *originCase) { c.result = `{"state":` + strings.Replace(originBody, "9000", "9e3", 1) + `}` }, ReasonStateMismatch},
		"no state at all":                   {func(c *originCase) { c.result = `{"effective_config":{}}` }, ReasonStateMismatch},
		"a repeated key in the response":    {func(c *originCase) { c.body = strings.Replace(originBody, `"mtu"`, `"displayName":"x","mtu"`, 1) }, ReasonDuplicateKey},
		"a repeated key in the observation": {func(c *originCase) { c.result = `{"state":{},"state":` + originBody + `}` }, ReasonDuplicateKey},
		"a response that is no object":      {func(c *originCase) { c.body = `[]` }, ReasonDuplicateKey},
		"no read at all":                    {func(c *originCase) { c.record["method"] = "DELETE" }, ReasonNoSendRecord},
		"a denied read":                     {func(c *originCase) { c.record["decision"] = "denied" }, ReasonNoSendRecord},
		"a read of another object":          {func(c *originCase) { c.resource = "ocid1.vcn.oc1.eu-frankfurt-1.zzzz" }, ReasonNoSendRecord},
		"an unanswered read":                {func(c *originCase) { c.record["status"] = json.Number("404") }, ReasonNoSendRecord},
		"a status that is no number":        {func(c *originCase) { c.record["status"] = "200" }, ReasonNoSendRecord},
		"the reading step failed": {func(c *originCase) {
			c.sendStep["outcome"] = map[string]any{"execution": "FAILED", "authorization": "ALLOWED"}
		}, ReasonNoSendRecord},
		"the reading step was not allowed": {func(c *originCase) {
			c.sendStep["outcome"] = map[string]any{"execution": "SUCCEEDED", "authorization": "DENIED"}
		}, ReasonNoSendRecord},
		"a recording policy and no signed_at": {func(c *originCase) { c.policy.RecordSignedAt = true }, ReasonSignedAtMissing},
		"a signed_at that is no text": {func(c *originCase) {
			c.policy.RecordSignedAt = true
			c.record["signed_at"] = json.Number("1")
		}, ReasonSignedAtMissing},
		"a signed_at with a space": {func(c *originCase) {
			c.policy.RecordSignedAt = true
			c.record["signed_at"] = "2026-12-11 19:00:06"
		}, ReasonSignedAtMissing},
		"a signed_at with an offset": {func(c *originCase) {
			c.policy.RecordSignedAt = true
			c.record["signed_at"] = "2026-12-11T20:00:06+01:00"
		}, ReasonSignedAtMissing},
		"a form 2 policy and a form 1 record": {func(c *originCase) { c.policy.RecordVersion = 2 }, ReasonQueryMismatch},
		"a form 2 policy, the version but no query": {func(c *originCase) {
			c.policy.RecordVersion = 2
			c.record["record_version"] = json.Number("2")
		}, ReasonQueryMismatch},
		"a form 2 policy, the query but no version": {func(c *originCase) {
			c.policy.RecordVersion = 2
			c.record["query_sha256"] = sha([]byte(""))
		}, ReasonQueryMismatch},
		"a form 2 policy and another version": {func(c *originCase) {
			c.policy.RecordVersion = 2
			c.record["record_version"] = json.Number("3")
			c.record["query_sha256"] = sha([]byte(""))
		}, ReasonQueryMismatch},
		"a form 2 policy and a version that is text": {func(c *originCase) {
			c.policy.RecordVersion = 2
			c.record["record_version"] = "2"
			c.record["query_sha256"] = sha([]byte(""))
		}, ReasonQueryMismatch},
		"a query digest of another query": {func(c *originCase) {
			c.policy.RecordVersion = 2
			c.record["record_version"] = json.Number("2")
			c.record["query_sha256"] = sha([]byte("compartmentId=x"))
		}, ReasonQueryMismatch},
		"a query digest that is malformed": {func(c *originCase) {
			c.policy.RecordVersion = 2
			c.record["record_version"] = json.Number("2")
			c.record["query_sha256"] = "sha256:x"
		}, ReasonQueryMismatch},
		"a query digest that is no text": {func(c *originCase) {
			c.policy.RecordVersion = 2
			c.record["record_version"] = json.Number("2")
			c.record["query_sha256"] = json.Number("1")
		}, ReasonQueryMismatch},
		"a query digest under a form 1 policy": {func(c *originCase) {
			c.record["record_version"] = json.Number("2")
			c.record["query_sha256"] = sha([]byte(""))
		}, ReasonQueryMismatch},
		"a version alone under a form 1 policy": {func(c *originCase) { c.record["record_version"] = json.Number("2") }, ReasonQueryMismatch},
		"an unpinned send policy":               {func(c *originCase) { c.pinPolicy = false }, ReasonSendPolicyNotPinned},
		"an unpinned context":                   {func(c *originCase) { c.pinContext = false }, ReasonRealizationNotPinned},
		"two contexts in one workflow":          {func(c *originCase) { c.evalContext = "sha256:" + strings.Repeat("0", 64) }, ReasonRealizationNotPinned},
		"a context that is not one":             {func(c *originCase) { c.context = `{"kind":"x"}` }, ReasonTargetMismatch},
		"another host":                          {func(c *originCase) { c.record["host"] = "evil.example.com" }, ReasonTargetMismatch},
		"another path":                          {func(c *originCase) { c.record["path_sha256"] = sha([]byte("/20160918/vcns/x")) }, ReasonTargetMismatch},
		"a path outside the context":            {func(c *originCase) { c.context = strings.Replace(c.context, `"/20160918"`, `"/20200101"`, 1) }, ReasonTargetMismatch},
		"a request with a body":                 {func(c *originCase) { c.record["request_body_sha256"] = originBind }, ReasonTargetMismatch},
		"an operation the policy has not":       {func(c *originCase) { c.record["intent"].(map[string]any)["operation"] = "other" }, ReasonTargetMismatch},
		"another binding":                       {func(c *originCase) { c.record["intent"].(map[string]any)["binding_digest"] = "sha256:x" }, ReasonTargetMismatch},
		"an object the policy has not bound":    {func(c *originCase) { c.policy.Bindings = map[string]string{} }, ReasonTargetMismatch},
		"a policy that allows a query": {func(c *originCase) {
			op := c.policy.Operations["observe"]
			op.QueryKeys = []string{"lifecycleState"}
			c.policy.Operations["observe"] = op
		}, ReasonQueryMismatch},
	}
	for name, tc := range cases {
		c := goodOrigin()
		tc.mutate(c)
		assert.Equal(t, observationOrigin{reason: tc.want}, c.run(), name)
	}
}

func TestTheLatestReadIsTheOneTheObservationIsBoundTo(t *testing.T) {
	c := goodOrigin()
	older := map[string]any{}
	newer := strings.Replace(originBody, `"prod"`, `"changed"`, 1)
	c.after = func(c *originCase, ev originEvidence) {
		for k, v := range c.record {
			older[k] = v
		}
		ev[sha([]byte(newer))] = []byte(newer)
	}
	// the list is built after "after": the older answer suits the observation, the newer one is the one that counts
	policyDigest := c.policy.Digest()
	assert.Empty(t, c.run().reason)
	latest := map[string]any{}
	for k, v := range c.record {
		latest[k] = v
	}
	latest["response_body_sha256"] = sha([]byte(newer))
	ev := originEvidence{policyDigest: c.policy.Bytes(), c.evalContext: []byte(c.context), sha([]byte(c.body)): []byte(c.body), sha([]byte(newer)): []byte(newer)}
	opt := Options{Evidence: ev, HostInteractions: map[string][]map[string]any{"list": {c.record, latest}},
		ExecutionContexts:    map[string]map[string]any{"send": {"realization_context_digest": c.evalContext}, "eval": {"realization_context_digest": c.evalContext}},
		AcceptedSendPolicies: []string{policyDigest}, AcceptedRealizationContexts: []string{c.evalContext}}
	steps := []any{c.sendStep, map[string]any{"references": map[string]any{"execution_context": map[string]any{"digest": "eval"}}}}
	one := observed{pos: 1, result: []byte(c.result), resourceID: originRes, scope: originScope}
	assert.Equal(t, ReasonStateMismatch, bindObservations(steps, opt, []int{1}, []observed{one}).reason)

	t.Run("a read of the evaluating step itself or of a later one does not count", func(t *testing.T) {
		first := one
		first.pos = 0
		assert.Equal(t, ReasonNoSendRecord, bindObservations(steps, opt, []int{0}, []observed{first}).reason)
	})
	t.Run("every evaluated step has to be bound", func(t *testing.T) {
		assert.Equal(t, ReasonNoSendRecord, bindObservations(steps, opt, []int{1, 1}, []observed{one}).reason)
		opt.HostInteractions["list"] = []map[string]any{c.record}
		assert.Empty(t, bindObservations(steps, opt, []int{1}, []observed{one}).reason)
		elsewhere := one
		elsewhere.resourceID = "ocid1.vcn.oc1.eu-frankfurt-1.zzzz"
		assert.Equal(t, ReasonNoSendRecord, bindObservations(steps, opt, []int{1, 1}, []observed{one, elsewhere}).reason)
		assert.Len(t, bindObservations(steps, opt, []int{1, 1}, []observed{one, one}).basis, 2, "a pin is named once")
	})
	t.Run("without a store nothing is retained", func(t *testing.T) {
		opt.Evidence = nil
		assert.Equal(t, ReasonEvidenceNotRetained, bindObservations(steps, opt, []int{1}, []observed{one}).reason)
		opt.Evidence = refusingEvidence{}
		assert.Equal(t, ReasonEvidenceAltered, bindObservations(steps, opt, []int{1}, []observed{one}).reason)
	})
}

// A read the module makes under one operation name for several kinds of object has one template for each kind: the observation of an object
// of the second kind is bound by the template of its own kind, and the first kind's template is no path of it.
func TestAnObservationUnderAnOperationOfSeveralKindsIsBoundByTheTemplateOfItsKind(t *testing.T) {
	const subnet = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaexample"
	multi := func(c *originCase) {
		c.policy.Bindings[subnet] = originBind
		c.policy.Operations["observe"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vcns/{resource_id}", IDPrefix: "ocid1.vcn.", RetainResponse: true,
			AlsoPaths: []hostsign.AlsoPath{{PathTemplate: "/20160918/subnets/{resource_id}", IDPrefix: "ocid1.subnet."}}}
	}
	c := goodOrigin()
	multi(c)
	ofSubnet := func(c *originCase, path string) {
		c.resource = subnet
		c.body = `{"id":"` + subnet + `","compartmentId":"` + originScope + `","displayName":"prod"}`
		c.result = `{"state":` + c.body + `,"effective_config":{"anything":1},"provider_metadata":{"resource_id":"x"}}`
		c.record["intent"] = map[string]any{"operation": "observe", "resource_id": subnet, "binding_digest": originBind}
		c.record["path_sha256"] = sha([]byte(path))
	}
	ofSubnet(c, "/20160918/subnets/"+subnet)
	assert.Empty(t, c.run().reason, "the subnet's own template binds")

	other := goodOrigin()
	multi(other)
	ofSubnet(other, "/20160918/vcns/"+subnet)
	assert.Equal(t, ReasonTargetMismatch, other.run().reason, "a subnet read on the VCN's path is not a read of this object")

	vcn := goodOrigin()
	multi(vcn)
	assert.Empty(t, vcn.run().reason, "the first kind keeps its template")
}
