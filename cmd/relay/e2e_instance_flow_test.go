package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/realizationrel"
)

// The second resource kind of the relay: an Oracle instance, configured beside the VCN as a further kind of the same controlled write. Everything
// in this file is the instance's own: its documents (member contract, create, update and delete targets, judge, pins, package policy), its
// names, and the operator-side helpers that build its Decisions. The relay's mechanisms are the VCN's.
const (
	instanceName = "prod-instance"
	// instanceID is a well-formed instance OCID; the subnet its primary VNIC is in is subnetID.
	instanceID         = "ocid1.instance.oc1.eu-frankfurt-1.aaaa"
	instanceRenamed    = "renamed-instance"
	instanceEtagBefore = "etag-observed-before-s1"
	instanceShape      = "VM.Standard.E4.Flex"
	instanceAD         = "AD-1"
	instanceKind       = "instance"
)

// instanceCreateTarget is the pinned create target of the instance: its operation, the scope (the compartment) and the paths of the name and the marker.
func instanceCreateTarget() map[string]any {
	return map[string]any{"operation": "create_instance", "method": "POST", "path": "/20160918/instances", "binding_digest": cwBind,
		"scopes": []string{vcnCompartment}, "scope_path": "compartment", "name_path": "name", "correlation_path": "tags.cic_approval"}
}

// instanceJudge is the operator's judge of the instance: the provider's own list read of the compartment under the name.
func instanceJudge() map[string]string {
	return map[string]string{"operation": "create_instance", "name_field": "displayName", "correlation_field": "freeformTags.cic_approval", "read_operation": "list_instances",
		"read_path": "/20160918/instances", "scope_query_key": "compartmentId", "name_query_key": "displayName", "paging_header": "opc-next-page"}
}

// instanceDeleteTarget is the pinned delete target of the instance.
func instanceDeleteTarget() map[string]any {
	d := deleteTargetDocument()
	d["operation"], d["path_template"], d["absence_operation"], d["accepted_statuses"] = "delete_instance", "/20160918/instances/{resource_id}", "list_instances", []int{204}
	return d
}

// instanceUpdateTarget is the pinned update target of the instance.
func instanceUpdateTarget() map[string]string {
	return map[string]string{"operation": "update_instance", "method": "PUT", "path_template": "/20160918/instances/{resource_id}", "binding_digest": cwBind}
}

// instancePins are the pins of the request judges: the statuses the instance's create and update take and the projection of its state.
func instancePins() map[string]any {
	return map[string]any{"create": map[string]any{"accepted_statuses": []int{200}, "refused_statuses": []int{400, 404, 409}},
		"update":       map[string]any{"accepted_statuses": []int{200}, "refused_statuses": []int{412}},
		"update_state": map[string]any{"id_field": "id", "projection": map[string]any{"name": "displayName"}}}
}

// instanceSigningOperations adds the instance's operations and names to the operator's signing policy.
func instanceSigningOperations(p hostsign.Policy) hostsign.Policy {
	p.Operations["create_instance"] = hostsign.OperationPolicy{Methods: []string{"POST"}, PathTemplate: "/20160918/instances", Collection: true}
	p.Operations["update_instance"] = hostsign.OperationPolicy{Methods: []string{"PUT"}, PathTemplate: "/20160918/instances/{resource_id}"}
	p.Operations["delete_instance"] = hostsign.OperationPolicy{Methods: []string{"DELETE"}, PathTemplate: "/20160918/instances/{resource_id}"}
	p.Operations["list_instances"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/instances", Collection: true, QueryKeys: []string{"compartmentId", "displayName"},
		QueryBind: map[string]string{"compartmentId": "scope", "displayName": "resource_id"}, RetainResponse: true}
	for _, n := range []string{instanceName, instanceRenamed, instanceID} {
		p.Bindings[n] = cwBind
	}
	return p
}

// oracleInstanceContractDoc is a SYNTHETIC member contract for the launch body of an Oracle compute instance (compartment, availability
// domain, name, shape, the subnet of its primary VNIC and free-form tags, all fixed when the instance is launched; the name is the one mutable
// member). It is a model: nothing measured it against the provider, and "measured" says so. The subnet member is the launch's input-only
// subnetId; where the instance is attached afterwards is a fact of the VNIC attachment, not of this contract.
func oracleInstanceContractDoc() map[string]any {
	member := func(body string, covers, mutable, createOnly []string) map[string]any {
		return map[string]any{"body_member": body, "covers": covers, "semantics": realizationrel.SemReplaceScalar, "unchanged": realizationrel.UnchangedOmit,
			"mutable": mutable, "create_only": createOnly, "carried": []string{}, "reserved": []string{}, "volatile": []string{}}
	}
	tags := member("freeformTags", []string{"tags.*"}, []string{}, []string{"freeformTags.*"})
	tags["semantics"] = realizationrel.SemMergeKeys
	members := []any{
		member("compartmentId", []string{"compartment"}, []string{}, []string{"compartmentId"}),
		member("availabilityDomain", []string{"availability_domain"}, []string{}, []string{"availabilityDomain"}),
		member("displayName", []string{"name"}, []string{"displayName"}, []string{}),
		member("shape", []string{"shape"}, []string{}, []string{"shape"}),
		member("subnetId", []string{"subnet"}, []string{}, []string{"subnetId"}),
		tags}
	id := "oracle-instance-synthetic"
	if realParams() != nil {
		// the real launch also needs the image and boot volume, the shape configuration and the VNIC details: each is a create-only member
		// of the contract the Decision pins, so a value reaches the provider only through the approved change set. The semantics stay a
		// model (measured: synthetic): no provider write measured them.
		id = "oracle-instance-v0-real"
		members = append(members, member("sourceDetails", []string{"source_details"}, []string{}, []string{"sourceDetails"}))
		if realParams().ShapeConfig != nil {
			members = append(members, member("shapeConfig", []string{"shape_config"}, []string{}, []string{"shapeConfig"}))
		}
		members = append(members, member("createVnicDetails", []string{"vnic"}, []string{}, []string{"createVnicDetails"}))
	}
	return map[string]any{"kind": realizationrel.KindContractV3, "contract_id": id, "version": "0.1.0", "serializer_id": realizationrel.SerializerCanonicalV1,
		"measured": realizationrel.MeasuredSynthetic, "members": members}
}

// newWithInstance is the relay with the VCN as its default kind and the subnet and the compute instance as further kinds. It configures the
// instance beside the others: its own documents, its own package policy, its signing operations and its entry in the kinds document.
// Nothing of the relay changes; only configuration is added.
func newWithInstance(t *testing.T) *beside {
	t.Helper()
	k := newBeside(t)
	e := k.engineFlow
	contract, err := json.Marshal(oracleInstanceContractDoc())
	require.NoError(t, err)
	digest, err := realizationrel.DigestOf(contract)
	require.NoError(t, err)
	e.write("instance-contract.json", contract)
	e.write("instance-create-target.json", synthetic.Bytes(t, instanceCreateTarget()))
	operatorJudge := map[string]string{"read_binding_digest": cwBind}
	for key, v := range instanceJudge() {
		operatorJudge[key] = v
	}
	e.write("instance-judge.json", synthetic.Bytes(t, operatorJudge))
	e.write("instance-update-target.json", synthetic.Bytes(t, instanceUpdateTarget()))
	e.write("instance-delete-target.json", synthetic.Bytes(t, instanceDeleteTarget()))
	e.write("instance-request-pins.json", synthetic.Bytes(t, instancePins()))

	raw, err := os.ReadFile(filepath.Join(e.dir, "subnet-package-policy.json"))
	require.NoError(t, err)
	var pol map[string]any
	require.NoError(t, json.Unmarshal(raw, &pol))
	d := instanceDeleteTarget()
	pol["pinned_contract_digests"] = []string{digest}
	pol["create_target"], pol["resolution_judge"], pol["update_operation"] = instanceCreateTarget(), instanceJudge(), "update_instance"
	pol["delete_target"] = map[string]any{"operation": d["operation"], "path_template": d["path_template"], "binding_digest": d["binding_digest"], "effects": d["effects"],
		"absence_operation": d["absence_operation"], "min_observations": d["min_observations"], "dependents_path": d["dependents_path"], "adopted": d["adopted"],
		"accepted_statuses": d["accepted_statuses"], "refused_statuses": d["refused_statuses"]}
	pol["absence_judge"] = map[string]any{"id_field": d["id_field"], "state_field": d["state_field"], "terminal_states": d["terminal_states"], "progress_states": d["progress_states"]}
	pol["write_request"] = map[string]any{"create": instancePins()["create"], "update": map[string]any{"operation": "update_instance", "method": "PUT",
		"path_template": "/20160918/instances/{resource_id}", "binding_digest": cwBind, "accepted_statuses": []int{200}, "refused_statuses": []int{412}}}
	pol["update_state"] = instancePins()["update_state"]
	e.write("instance-package-policy.json", synthetic.Bytes(t, pol))

	file := func(n string) string { return filepath.Join(e.dir, n) }
	kinds, err := os.ReadFile(os.Getenv(controlledWriteKindsEnv))
	require.NoError(t, err)
	var doc struct {
		Kinds []any `json:"kinds"`
	}
	require.NoError(t, json.Unmarshal(kinds, &doc))
	doc.Kinds = append(doc.Kinds, map[string]any{"name": instanceKind, "env": map[string]string{
		controlledWriteContractEnv: file("instance-contract.json"), controlledWritePinsEnv: digest, controlledWriteTargetEnv: file("instance-update-target.json"),
		controlledWriteCreateTargetEnv: file("instance-create-target.json"), controlledWriteJudgeEnv: file("instance-judge.json"),
		controlledWriteDeleteTargetEnv: file("instance-delete-target.json"), controlledWriteRequestPinsEnv: file("instance-request-pins.json"),
		controlledWritePackagePolicyEnv: file("instance-package-policy.json")}})
	e.write("kinds.json", synthetic.Bytes(t, doc))
	hs, err := os.ReadFile(file("hostsign.json"))
	require.NoError(t, err)
	var pl hostsign.Policy
	require.NoError(t, json.Unmarshal(hs, &pl))
	e.write("hostsign.json", synthetic.Bytes(t, instanceSigningOperations(pl)))
	e.restart(t)
	k.instanceContractDigest = digest
	return k
}

// instanceDocuments is the operator's side of the create of the instance: desired state, Decision and Approval; the marker is the Approval's digest.
func (k *beside) instanceDocuments(name string) (decision, apr, scs, absence []byte, approvalDigest string) {
	t := k.t
	k.tag++
	scs = synthetic.Bytes(t, map[string]any{"kind": realizationrel.KindSCS, "preserve": map[string]any{}, "changes": map[string]any{
		"compartment": map[string]any{"to": vcnCompartment}, "availability_domain": map[string]any{"to": instanceAD}, "name": map[string]any{"to": name},
		"shape": map[string]any{"to": instanceShape}, "subnet": map[string]any{"to": parentOr(k.subnetRef, subnetID)}}})
	parsed, err := realizationrel.ParseSCS(scs)
	require.NoError(t, err)
	scsDigest, err := parsed.Digest()
	require.NoError(t, err)
	absence = synthetic.Bytes(t, map[string]any{"kind": "CICAbsenceEvidenceV0", "scope_id": vcnCompartment, "logical_target": name})
	decision = synthetic.Bytes(t, map[string]any{"kind": approval.KindCreateDecision, "scope_id": vcnCompartment, "logical_target": name, "operation": "create_instance",
		"binding_digest": cwBind, "absence_digest": cwHex(absence), "scs_digest": scsDigest, "member_contract_digest": k.instanceContractDigest,
		"derivation_id": realizationrel.DeriveCreateID, "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": k.w.Current.Version})
	cd, err := approval.ParseCreateDecision(decision)
	require.NoError(t, err)
	dd, err := cd.Digest()
	require.NoError(t, err)
	k.sc.ApprovalNonce = "nonce-instance-" + string(rune('a'+k.tag)) + "-0123456789"
	apr = k.sc.ApprovalFor(dd, k.w.Approver, k.w.Approver.ID)
	pa, err := approval.ParseApproval(apr)
	require.NoError(t, err)
	approvalDigest, err = pa.Payload.Digest()
	require.NoError(t, err)
	return decision, apr, scs, absence, approvalDigest
}

// instancePayload is a payload of the module's instance schemas.
func instancePayload(id string, data map[string]any) map[string]any {
	return map[string]any{"schema_id": id, "schema_version": "v0.1.0", "schema_hash": "abc123", "encoding": "canonical-json", "data": data}
}

// instanceModuleInput is what the operator hands the module's create of a compute instance: the plan the module derived locally for the desired state that
// carries the marker (the digest of the Approval).
func (k *beside) instanceModuleInput(name, marker string) json.RawMessage {
	t := k.t
	data := map[string]any{"compartmentId": vcnCompartment, "availabilityDomain": instanceAD, "displayName": name, "shape": instanceShape, "subnetId": parentOr(k.subnetIn, subnetID), "freeformTags": map[string]any{"cic_approval": marker}}
	desired, observed := instancePayload("cic:compute:instance-config", data), instancePayload("cic:compute:instance-state", map[string]any{})
	target := map[string]any{"host": sendHost, "base_path": "/20160918", "key_id": vcnKeyID, "binding_digest": sendBind}
	planReq, err := json.Marshal(map[string]any{"kind": "cic:compute:instance", "desired": desired, "observed": observed, "target": target})
	require.NoError(t, err)
	res, err := cabinet.RunLocalOperation(context.Background(), k.o.svc, k.o.mod.ID(), "plan", planReq)
	require.NoError(t, err)
	var env struct {
		Status string          `json:"status"`
		Result json.RawMessage `json:"result"`
	}
	require.NoError(t, json.Unmarshal(res.Response, &env))
	require.Equal(t, "ok", env.Status, string(res.Response))
	in, err := json.Marshal(map[string]any{"kind": "cic:compute:instance", "plan": json.RawMessage(env.Result), "desired": desired, "observed": observed, "config": desired,
		"binding": map[string]any{"host": sendHost, "base_path": "/20160918", "key_id": vcnKeyID, "binding_digest": sendBind, "resource_id": "", "revision": ""}})
	require.NoError(t, err)
	return in
}

// createInstance posts the create of a compute instance.
func (k *beside) createInstance(decision, apr, scs, absence []byte, input json.RawMessage) (int, map[string]any) {
	return k.post("/v1/controlled-write/create", map[string]any{"module_id": k.o.mod.ID(), "decision": json.RawMessage(decision), "approval": json.RawMessage(apr),
		"scs": json.RawMessage(scs), "absence": json.RawMessage(absence), "module_input": input})
}

// instanceListing is a provider listing of one instance carrying the marker of a create.
func instanceListing(name, marker, state string) string {
	return `[{"id":"` + instanceID + `","displayName":"` + name + `","lifecycleState":"` + state + `","freeformTags":{"cic_approval":"` + marker + `"}}]`
}

func instancePolicy() *m5evidence.Policy { return writeKinds.byName[instanceKind].files.policy }

// instanceBefore is the observed projection of the instance before a write: the state the operator observed and the Decision binds.
func instanceBefore(name, marker string) map[string]any {
	return map[string]any{"compartment": vcnCompartment, "availability_domain": instanceAD, "name": name, "shape": instanceShape, "subnet": subnetID, "tags.cic_approval": marker}
}

// instanceDeleteDocs builds the delete Decision of the instance bound by an origin ("create" with the create's Approval as its evidence, or
// "adopted" with the adoption's), its Approval, and the observed state.
func (k *beside) instanceDeleteDocs(origin, evidence, name string) deleteDocs {
	t := k.t
	k.tag++
	obs := instanceBefore(name, evidence)
	obs["dependents"] = []any{}
	d := deleteDocs{observed: synthetic.Bytes(t, obs)}
	po, err := realizationrel.ParseObserved(d.observed)
	require.NoError(t, err)
	od, err := realizationrel.ObservedDigest(po)
	require.NoError(t, err)
	d.decision = synthetic.Bytes(t, map[string]any{"kind": approval.KindDeleteDecision, "scope_id": vcnCompartment, "logical_target": name, "operation": "delete_instance",
		"resource_id": instanceID, "binding_digest": cwBind, "observe_digest": od, "etag": instanceEtagBefore, "member_contract_digest": k.instanceContractDigest,
		"derivation_id": realizationrel.DeriveDeleteID, "binding_origin": origin, "binding_evidence": evidence, "declared_effects": []any{},
		"absence_operation": "list_instances", "min_observations": 1, "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": k.w.Current.Version})
	pd, err := approval.ParseDeleteDecision(d.decision)
	require.NoError(t, err)
	dd, err := pd.Digest()
	require.NoError(t, err)
	k.sc.ApprovalNonce = "nonce-instance-del-" + string(rune('a'+k.tag)) + "-0123456789"
	d.approval = k.sc.ApprovalFor(dd, k.w.Approver, k.w.Approver.ID)
	pa, err := approval.ParseApproval(d.approval)
	require.NoError(t, err)
	d.approvalDigest, err = pa.Payload.Digest()
	require.NoError(t, err)
	return d
}

// instanceDeleteInput is what the operator hands the module's delete of the instance.
func instanceDeleteInput(t *testing.T) json.RawMessage {
	in, err := json.Marshal(map[string]any{"kind": "cic:compute:instance", "binding": map[string]any{"host": sendHost, "base_path": "/20160918", "key_id": vcnKeyID,
		"binding_digest": sendBind, "resource_id": instanceID, "revision": instanceEtagBefore}})
	require.NoError(t, err)
	return in
}

// deleteInstance posts the delete of a compute instance.
func (k *beside) deleteInstance(d deleteDocs) (int, map[string]any) {
	return k.post("/v1/controlled-write/delete", map[string]any{"module_id": k.o.mod.ID(), "decision": json.RawMessage(d.decision), "approval": json.RawMessage(d.approval),
		"observed": json.RawMessage(d.observed), "module_input": instanceDeleteInput(k.t)})
}

// closeInstance observes the absence of the deleted instance and closes the delete on it, and returns the package of the closing.
func (k *beside) closeInstance(d deleteDocs) map[string]any {
	t := k.t
	k.d.list = `[]`
	code, o := k.postKind("/v1/controlled-write/absence", instanceKind, map[string]any{"module_id": k.o.mod.ID(), "approval_digest": d.approvalDigest, "previous": []string{}})
	require.Equal(t, 200, code, "%v", o)
	ev, err := base64.StdEncoding.DecodeString(o["evidence_base64"].(string))
	require.NoError(t, err)
	body := k.closing(t, d, ev, o["evidence_base64"].(string), nil)
	body["kind"] = instanceKind
	code, out := k.post("/v1/controlled-write/close", body)
	require.Equal(t, 200, code, "%v", out)
	return out["package"].(map[string]any)
}

// observeInstance reads the listing under a name through the host and returns the evidence.
func (k *beside) observeInstance(name string) (string, []byte) {
	code, obs := k.postKind("/v1/controlled-write/observe", instanceKind, map[string]any{"module_id": k.o.mod.ID(), "scope_id": vcnCompartment, "logical_target": name})
	require.Equal(k.t, 200, code, "%v", obs)
	b64 := obs["evidence_base64"].(string)
	ev, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(k.t, err)
	return b64, ev
}

// A instance goes through the whole life the VCN does, on the same route and controller: created, its object identity bound from the host's
// own read (after the provider renamed it), the same object refused to another binding, the delete that names the create, the closing on the
// verified absence, the name and the object free again, and the offline verification of every package under the instance's own policy.
func TestAInstanceRunsItsWholeLifeBesideTheVCN(t *testing.T) {
	k := newWithInstance(t)
	dec, apr, scs, abs, ad := k.instanceDocuments(instanceName)
	code, body := k.createInstance(dec, apr, scs, abs, k.instanceModuleInput(instanceName, ad))
	require.Equal(t, 200, code, "%v", body)
	createPkg := body["package"].(map[string]any)["path"].(string)
	res, _ := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(createPkg), *instancePolicy())
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.False(t, m5evidence.VerifyCreate(os.DirFS(createPkg), *writeKinds.byName["vcn"].files.policy).Accepted, "a compute instance package is not a VCN package: the VCN's pins refuse it")

	// the provider renamed it; the host's read of the new name shows the object by the marker, and only that binds it
	k.d.list = instanceListing(instanceRenamed, ad, "AVAILABLE")
	b64, ev := k.observeInstance(instanceRenamed)
	code, out := k.postKind("/v1/controlled-write/bind-created", instanceKind, map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	require.Equal(t, 200, code, "%v", out)
	assert.Equal(t, controlledwrite.ObjectKey(instanceID), out["object"])
	bindPkg := out["package"].(map[string]any)["path"].(string)
	bres, _ := m5evidence.VerifyFacts(m5evidence.KindBinding, os.DirFS(bindPkg), *instancePolicy())
	require.True(t, bres.Accepted, "%s: %s (after %v)", bres.Code, bres.Detail, bres.Checks)

	// held across a restart: the same object is not bound twice, nor adopted under either name
	k.restart(t)
	code, out = k.postKind("/v1/controlled-write/bind-created", instanceKind, map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	assert.NotEqual(t, 200, code, "%v", out)
	for _, name := range []string{instanceName, instanceRenamed} {
		adopt, _ := k.instanceAdoptBody(instanceID, ev, b64, name)
		code, out = k.post("/v1/controlled-write/adopt", adopt)
		assert.NotEqual(t, 200, code, "the bound object is not adopted as %s: %v", name, out)
	}

	// the delete that names the create, closed on the host's own read of the absence
	k.d.writeStatus = 204
	d := k.instanceDeleteDocs(approval.OriginCreate, ad, instanceName)
	code, out = k.deleteInstance(d)
	require.Equal(t, 200, code, "%v", out)
	assert.Equal(t, "REQUESTED", out["state"])
	assert.Equal(t, "DELETE", k.d.seen[len(k.d.seen)-1].Method)
	assert.Equal(t, "/20160918/instances/"+instanceID, k.d.seen[len(k.d.seen)-1].URL.Path)
	pk := k.closeInstance(d)
	dres, _ := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(pk["path"].(string)), *instancePolicy())
	require.True(t, dres.Accepted, "%s: %s (after %v)", dres.Code, dres.Detail, dres.Checks)

	// the name and the object are free: the same instance is created again under the same name and bound again
	dec, apr, scs, abs, ad2 := k.instanceDocuments(instanceName)
	k.d.writeStatus = 0
	code, body = k.createInstance(dec, apr, scs, abs, k.instanceModuleInput(instanceName, ad2))
	require.Equal(t, 200, code, "%v", body)
	k.d.list = instanceListing(instanceName, ad2, "AVAILABLE")
	b64, _ = k.observeInstance(instanceName)
	code, out = k.postKind("/v1/controlled-write/bind-created", instanceKind, map[string]any{"create_approval_digest": ad2, "evidence_base64": b64})
	assert.Equal(t, 200, code, "the object the delete released is bound again: %v", out)
}

// instanceAdoptBody builds the adoption of a compute instance object on the evidence it names.
func (k *beside) instanceAdoptBody(resource string, ev []byte, evB64, name string) (map[string]any, string) {
	t := k.t
	raw := synthetic.Bytes(t, map[string]any{"kind": approval.KindAdoptDecision, "operation": "create_instance", "binding_digest": cwBind, "scope_id": vcnCompartment, "logical_target": name,
		"resource_id": resource, "evidence_digest": "sha256:" + sha(ev), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": k.w.Current.Version})
	d, err := approval.ParseAdopt(raw)
	require.NoError(t, err)
	dg, err := d.Digest()
	require.NoError(t, err)
	k.tag++
	k.sc.ApprovalNonce = "nonce-instance-adopt-" + string(rune('a'+k.tag)) + "-0123456789"
	ap := k.sc.ApprovalFor(dg, k.w.Approver, k.w.Approver.ID)
	pa, err := approval.ParseApproval(ap)
	require.NoError(t, err)
	ad, err := pa.Payload.Digest()
	require.NoError(t, err)
	return map[string]any{"decision": json.RawMessage(raw), "approval": json.RawMessage(ap), "evidence_base64": evB64}, ad
}

// A instance create whose answer the controller lost is UNCERTAIN; it is resolved from the host's own listing by the marker (and not from the
// request's record), after a restart; the same object binding then holds, and the instance's resolution package verifies offline.
func TestAnUncertainInstanceCreateIsResolvedBoundAndDeleted(t *testing.T) {
	k := newWithInstance(t)
	dec, apr, scs, abs, ad := k.instanceDocuments(instanceName)
	k.d.writeStatus = 201
	losingTheAnswers(t)
	k.restart(t)
	code, body := k.createInstance(dec, apr, scs, abs, k.instanceModuleInput(instanceName, ad))
	require.Equal(t, 202, code, "%v", body)
	require.Equal(t, "UNCERTAIN", body["state"])
	cd, err := approval.ParseCreateDecision(dec)
	require.NoError(t, err)
	dd, err := cd.Digest()
	require.NoError(t, err)
	target := cd.TargetString()
	controlledWriteSenderTap = nil
	k.restart(t)
	assert.Equal(t, string(approvalledger.StateUncertain), k.ledgerState(ad))

	// not bound while unresolved; the name stays closed to another create
	k.d.list = instanceListing(instanceName, ad, "AVAILABLE")
	b64, ev := k.observeInstance(instanceName)
	code, out := k.postKind("/v1/controlled-write/bind-created", instanceKind, map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	assert.NotEqual(t, 200, code, "%v", out)
	dec2, apr2, scs2, abs2, ad2 := k.instanceDocuments(instanceName)
	code, _ = k.createInstance(dec2, apr2, scs2, abs2, k.instanceModuleInput(instanceName, ad2))
	assert.NotEqual(t, 200, code, "an UNCERTAIN create closes its name")

	code, out = k.post("/v1/controlled-write/resolve", k.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "s"))
	require.Equal(t, 200, code, "%v", out)
	rpkg := out["package"].(map[string]any)
	require.Equal(t, true, rpkg["written"], "%v", rpkg)
	rres, _ := m5evidence.VerifyFacts(m5evidence.KindResolution, os.DirFS(rpkg["path"].(string)), *instancePolicy())
	assert.True(t, rres.Accepted, "%s: %s (after %v)", rres.Code, rres.Detail, rres.Checks)

	code, out = k.postKind("/v1/controlled-write/bind-created", instanceKind, map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	require.Equal(t, 200, code, "%v", out)
	bres, _ := m5evidence.VerifyFacts(m5evidence.KindBinding, os.DirFS(out["package"].(map[string]any)["path"].(string)), *instancePolicy())
	require.True(t, bres.Accepted, "%s: %s (after %v)", bres.Code, bres.Detail, bres.Checks)
	k.restart(t)
	adopt, _ := k.instanceAdoptBody(instanceID, ev, b64, instanceRenamed)
	code, _ = k.post("/v1/controlled-write/adopt", adopt)
	assert.NotEqual(t, 200, code, "the resolved create's object is not adopted under another name")

	k.d.writeStatus = 204
	d := k.instanceDeleteDocs(approval.OriginCreate, ad, instanceName)
	code, out = k.deleteInstance(d)
	require.Equal(t, 200, code, "%v", out)
	pk := k.closeInstance(d)
	dres, _ := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(pk["path"].(string)), *instancePolicy())
	assert.True(t, dres.Accepted, "%s: %s (after %v)", dres.Code, dres.Detail, dres.Checks)
}

// An object that already exists is taken into management by an authorised adoption, not by a write; the delete that ends it names the adoption,
// and after it the object is free to be adopted again. The adoption's package verifies offline under the instance's policy.
func TestAnExistingInstanceIsAdoptedAndDeletedBesideTheVCN(t *testing.T) {
	k := newWithInstance(t)
	k.d.list = instanceListing(instanceName, "sha256:"+strings.Repeat("9", 64), "AVAILABLE")
	code, obs := k.postKind("/v1/controlled-write/adopt-observe", instanceKind, map[string]any{"module_id": k.o.mod.ID(), "scope_id": vcnCompartment, "logical_target": instanceName, "resource_id": instanceID})
	require.Equal(t, 200, code, "%v", obs)
	require.Equal(t, true, obs["shown"], "%v", obs)
	b64 := obs["evidence_base64"].(string)
	ev, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(t, err)
	body, ad := k.instanceAdoptBody(instanceID, ev, b64, instanceName)
	sent := len(k.d.seen)
	code, out := k.post("/v1/controlled-write/adopt", body)
	require.Equal(t, 200, code, "%v", out)
	assert.Len(t, k.d.seen, sent, "an adoption sends nothing")
	apkg := out["package"].(map[string]any)
	ares, _ := m5evidence.VerifyFacts(m5evidence.KindAdoption, os.DirFS(apkg["path"].(string)), *instancePolicy())
	require.True(t, ares.Accepted, "%s: %s (after %v)", ares.Code, ares.Detail, ares.Checks)
	// held: the same object again, a create of the name
	again, _ := k.instanceAdoptBody(instanceID, ev, b64, instanceName)
	code, _ = k.post("/v1/controlled-write/adopt", again)
	assert.NotEqual(t, 200, code)
	dec, apr, scs, abs, ad2 := k.instanceDocuments(instanceName)
	code, _ = k.createInstance(dec, apr, scs, abs, k.instanceModuleInput(instanceName, ad2))
	assert.NotEqual(t, 200, code, "an adopted name is not created")

	k.d.writeStatus = 204
	d := k.instanceDeleteDocs(approval.OriginAdopted, ad, instanceName)
	code, out = k.deleteInstance(d)
	require.Equal(t, 200, code, "%v", out)
	pk := k.closeInstance(d)
	dres, _ := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(pk["path"].(string)), *instancePolicy())
	require.True(t, dres.Accepted, "%s: %s (after %v)", dres.Code, dres.Detail, dres.Checks)
	k.d.list = instanceListing(instanceName, "sha256:"+strings.Repeat("9", 64), "AVAILABLE")
	_, obs = k.postKind("/v1/controlled-write/adopt-observe", instanceKind, map[string]any{"module_id": k.o.mod.ID(), "scope_id": vcnCompartment, "logical_target": instanceName, "resource_id": instanceID})
	b64 = obs["evidence_base64"].(string)
	ev, _ = base64.StdEncoding.DecodeString(b64)
	body, _ = k.instanceAdoptBody(instanceID, ev, b64, instanceName)
	code, out = k.post("/v1/controlled-write/adopt", body)
	assert.Equal(t, 200, code, "the delete released the object: %v", out)
}

// instanceUpdate builds the update of the instance's name against the state the operator observed, and the module's input for it.
func (k *beside) instanceUpdate(to string) (docs updateDocs, input json.RawMessage) {
	t := k.t
	k.tag++
	docs.observed = synthetic.Bytes(t, instanceBefore(instanceName, "sha256:"+strings.Repeat("c", 64)))
	docs.scs = synthetic.Bytes(t, map[string]any{"kind": realizationrel.KindSCS, "changes": map[string]any{"name": map[string]any{"from": instanceName, "to": to}},
		"preserve": map[string]any{"compartment": vcnCompartment, "availability_domain": instanceAD, "shape": instanceShape, "subnet": subnetID}})
	scs, err := realizationrel.ParseSCS(docs.scs)
	require.NoError(t, err)
	scsDigest, err := scs.Digest()
	require.NoError(t, err)
	obs, err := realizationrel.ParseObserved(docs.observed)
	require.NoError(t, err)
	obsDigest, err := realizationrel.ObservedDigest(obs)
	require.NoError(t, err)
	docs.decision = synthetic.Bytes(t, map[string]any{"kind": approval.KindDecision, "scs_digest": scsDigest, "observe_digest": obsDigest, "etag": instanceEtagBefore,
		"target":                 map[string]any{"operation": "update_instance", "resource_id": instanceID, "binding_digest": cwBind},
		"member_contract_digest": k.instanceContractDigest, "derivation_id": realizationrel.DerivationID,
		"not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": k.w.Current.Version})
	pd, err := approval.ParseDecision(docs.decision)
	require.NoError(t, err)
	dd, err := pd.Digest()
	require.NoError(t, err)
	k.sc.ApprovalNonce = "nonce-instance-upd-" + string(rune('a'+k.tag)) + "-0123456789"
	docs.approval = k.sc.ApprovalFor(dd, k.w.Approver, k.w.Approver.ID)

	desired := instancePayload("cic:compute:instance-config", map[string]any{"displayName": to})
	observed := instancePayload("cic:compute:instance-state", map[string]any{"displayName": instanceName})
	target := map[string]any{"host": sendHost, "base_path": "/20160918", "key_id": vcnKeyID, "binding_digest": sendBind, "resource_id": instanceID, "revision": instanceEtagBefore}
	planReq, err := json.Marshal(map[string]any{"kind": "cic:compute:instance", "desired": desired, "observed": observed, "target": target})
	require.NoError(t, err)
	res, err := cabinet.RunLocalOperation(context.Background(), k.o.svc, k.o.mod.ID(), "plan", planReq)
	require.NoError(t, err)
	var env struct {
		Status string          `json:"status"`
		Result json.RawMessage `json:"result"`
	}
	require.NoError(t, json.Unmarshal(res.Response, &env))
	require.Equal(t, "ok", env.Status, string(res.Response))
	input, err = json.Marshal(map[string]any{"kind": "cic:compute:instance", "plan": json.RawMessage(env.Result), "desired": desired, "observed": observed, "config": desired, "binding": target})
	require.NoError(t, err)
	return docs, input
}

// An update of a compute instance goes through the same execute route: the request is the module's, conditional on the etag the Decision names, a
// body of the changed field only; the state after it, read by the operator, closes the evidence, and the package verifies under the instance's policy.
func TestAInstanceIsUpdatedBesideTheVCN(t *testing.T) {
	k := newWithInstance(t)
	docs, input := k.instanceUpdate(instanceRenamed)
	code, body := k.post("/v1/controlled-write/execute", map[string]any{"module_id": k.o.mod.ID(), "decision": json.RawMessage(docs.decision), "approval": json.RawMessage(docs.approval),
		"scs": json.RawMessage(docs.scs), "observed": json.RawMessage(docs.observed), "module_input": input})
	require.Equal(t, 200, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	rec := body["record"].(map[string]any)
	assert.Equal(t, instanceEtagBefore, rec["if_match"])
	assert.Equal(t, "/20160918/instances/"+instanceID, rec["path"])
	assert.Equal(t, "update_instance", body["module"].(map[string]any)["Operation"])
	assert.JSONEq(t, `{"displayName":"renamed-instance"}`, k.d.bodies[len(k.d.bodies)-1])
	// the state after the write is the host's own read of the object, not the operator's word that it looks as asked. This synthetic relay's
	// observe policy names the VCN's path only, so the host has no read to stand on here: the package is refused. The positive path of this kind's
	// update package is measured on the live relay (measure/kind-recovery.sh, three-objects.sh), whose observe operation covers every kind.
	after := instanceBefore(instanceRenamed, "sha256:"+strings.Repeat("c", 64))
	code, ev := k.postKind("/v1/controlled-write/update-evidence", instanceKind, map[string]any{"approval_digest": rec["approval_digest"], "observed_after": after, "etag_after": "etag-after-1"})
	assert.Equal(t, 422, code, "%v", ev)
	assert.Equal(t, "OBSERVED_AFTER_NOT_HOST_READ", errCodeOf(ev))
}

// instanceUncertainUpdate makes an update of the instance the provider answered with status, whose answer the controller lost, restarts the
// relay, and returns what a resolution names. The instance is observed under its name; the update is the module's.
func (k *beside) instanceUncertainUpdate(status int) (ad, dd, target string) {
	t := k.t
	k.d.writeStatus = status
	losingTheAnswers(t)
	k.restart(t)
	docs, input := k.instanceUpdate(instanceRenamed)
	code, body := k.post("/v1/controlled-write/execute", map[string]any{"module_id": k.o.mod.ID(), "decision": json.RawMessage(docs.decision), "approval": json.RawMessage(docs.approval),
		"scs": json.RawMessage(docs.scs), "observed": json.RawMessage(docs.observed), "module_input": input})
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	require.Equal(t, "UNCERTAIN", body["state"])
	pd, err := approval.ParseDecision(docs.decision)
	require.NoError(t, err)
	d, err := pd.Digest()
	require.NoError(t, err)
	controlledWriteSenderTap = nil
	k.restart(t)
	return body["record"].(map[string]any)["approval_digest"].(string), d, pd.TargetString()
}

// instanceKept is the evidence document of the record the host kept of the write an Approval authorised.
func (k *beside) instanceKept(ad string) []byte {
	code, ev := k.postKind("/v1/controlled-write/request-evidence", instanceKind, map[string]any{"approval_digest": ad})
	require.Equal(k.t, http.StatusOK, code, "%v", ev)
	b, err := base64.StdEncoding.DecodeString(ev["write_request_evidence_base64"].(string))
	require.NoError(k.t, err)
	return b
}

// instanceUpdateState asks the host to read the updated instance after the request.
func (k *beside) instanceUpdateState(ad string) (int, map[string]any) {
	return k.postKind("/v1/controlled-write/update-state", instanceKind, map[string]any{"module_id": k.o.mod.ID(), "approval_digest": ad, "scope_id": vcnCompartment, "logical_target": instanceName})
}

// An update of a compute instance the provider accepted, whose answer was lost, is resolved from the kept record (HELD, the package says so); only the
// host's own read after the request, showing the changed field, and a closing Approval of its own release the object; then the closed
// package verifies offline under the instance's policy.
func TestAnAcceptedInstanceUpdateIsResolvedHeldAndClosedOnTheStateAfterIt(t *testing.T) {
	k := newWithInstance(t)
	ad, dd, target := k.instanceUncertainUpdate(200)
	assert.Equal(t, string(approvalledger.StateUncertain), k.ledgerState(ad))
	ev := k.instanceKept(ad)
	code, out := k.post("/v1/controlled-write/resolve", k.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	held := out["package"].(map[string]any)
	require.Equal(t, true, held["written"], "%v", held)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindWriteResolution, os.DirFS(held["path"].(string)), *instancePolicy())
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.True(t, facts.Held, "the package of an accepted, unclosed update says HELD")
	assert.Equal(t, "EFFECTED", facts.Outcome)
	assert.False(t, m5evidence.Verify(os.DirFS(held["path"].(string)), *writeKinds.byName["vcn"].files.policy).Accepted, "not under the VCN pins")

	// the listing still shows the old name: the state asked for is not shown, and nothing is closed
	k.d.list = instanceListing(instanceName, "sha256:"+strings.Repeat("c", 64), "AVAILABLE")
	code, st := k.instanceUpdateState(ad)
	require.Equal(t, http.StatusOK, code, "%v", st)
	assert.Equal(t, false, st["shown"], "%v", st)
	stEv, err := base64.StdEncoding.DecodeString(st["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = k.post("/v1/controlled-write/update-close", k.updateCloseBody(t, ad, dd, target, stEv, st["evidence_base64"].(string), nil))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, string(approvalledger.StateResolved), k.ledgerState(ad), "the object stays held")

	// the listing shows the new name
	k.d.list = instanceListing(instanceRenamed, "sha256:"+strings.Repeat("c", 64), "AVAILABLE")
	code, st = k.instanceUpdateState(ad)
	require.Equal(t, http.StatusOK, code, "%v", st)
	assert.Equal(t, true, st["shown"], "%v", st)
	stEv, err = base64.StdEncoding.DecodeString(st["evidence_base64"].(string))
	require.NoError(t, err)

	// evidence the closing does not name, and the update's own Approval reused as the closing: refused, still held
	code, out = k.post("/v1/controlled-write/update-close", k.updateCloseBody(t, ad, dd, target, []byte("something else"), st["evidence_base64"].(string), nil))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	code, out = k.post("/v1/controlled-write/update-close", k.updateCloseBody(t, ad, dd, target, stEv, st["evidence_base64"].(string), func(m map[string]any) { m["target"] = "close-update|" + ad }))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, string(approvalledger.StateResolved), k.ledgerState(ad))

	code, out = k.post("/v1/controlled-write/update-close", k.updateCloseBody(t, ad, dd, target, stEv, st["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, "RELEASED", out["state"])
	assert.Equal(t, string(approvalledger.StateReleased), k.ledgerState(ad))
	closed := out["package"].(map[string]any)
	require.Equal(t, true, closed["written"], "%v", closed)
	res, facts = m5evidence.VerifyFacts(m5evidence.KindWriteResolution, os.DirFS(closed["path"].(string)), *instancePolicy())
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.False(t, facts.Held)
	assert.NotEmpty(t, facts.StateInteractionDigest)
	assert.NotEmpty(t, facts.ReleaseApproval)

	// the object is free again: the next update of it goes through
	k.d.writeStatus = 200
	docs, input := k.instanceUpdate("another-instance")
	code, body := k.post("/v1/controlled-write/execute", map[string]any{"module_id": k.o.mod.ID(), "decision": json.RawMessage(docs.decision), "approval": json.RawMessage(docs.approval),
		"scs": json.RawMessage(docs.scs), "observed": json.RawMessage(docs.observed), "module_input": input})
	assert.Equal(t, http.StatusOK, code, "%v", body)
}

// A instance update the provider refused is resolved NOT_EFFECTED from the kept record, its package carries no closing, and there is no
// state to close.
func TestARefusedInstanceUpdateHasAPackageAndNoClosing(t *testing.T) {
	k := newWithInstance(t)
	ad, dd, target := k.instanceUncertainUpdate(412)
	ev := k.instanceKept(ad)
	code, out := k.post("/v1/controlled-write/resolve", k.resolveWriteBody(t, ad, dd, target, "NOT_EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	pkg := out["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindWriteResolution, os.DirFS(pkg["path"].(string)), *instancePolicy())
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.False(t, facts.Held)
	assert.Equal(t, "NOT_EFFECTED", facts.Outcome)
	k.d.list = instanceListing(instanceRenamed, "sha256:"+strings.Repeat("c", 64), "AVAILABLE")
	code, st := k.instanceUpdateState(ad)
	assert.NotEqual(t, http.StatusOK, code, "%v", st)
}

// The provider answers a launch before the instance exists in its final state. What the host holds then is an ACCEPTED request, and nothing
// more: the create is COMPLETED as a request the provider took, the object is shown to exist only by the host's own read, and only a read that
// shows the marker binds it. The binding is the object's IDENTITY, not its state: it is made whatever lifecycle state that read shows, and the
// package carries the read by its digest, not the instance's state. Whether the instance is RUNNING is a separate observation, and nothing in
// the create or the binding says it.
func TestALaunchIsAcceptedBeforeTheInstanceExistsAndTheBindingIsItsIdentityNotItsState(t *testing.T) {
	k := newWithInstance(t)
	dec, apr, scs, abs, ad := k.instanceDocuments(instanceName)
	code, body := k.createInstance(dec, apr, scs, abs, k.instanceModuleInput(instanceName, ad))
	require.Equal(t, 200, code, "%v", body)
	assert.Equal(t, string(approvalledger.StateCompleted), k.ledgerState(ad), "a request the provider took")
	createPkg := body["package"].(map[string]any)["path"].(string)
	assert.NotContains(t, readAll(t, createPkg), "RUNNING", "the create's package says nothing of the instance's state")

	// the provider has not shown the instance yet: nothing to bind, and the create stays bindable
	k.d.list = `[]`
	b64, _ := k.observeInstance(instanceName)
	code, out := k.postKind("/v1/controlled-write/bind-created", instanceKind, map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	require.Equal(t, 422, code, "%v", out)
	assert.Equal(t, "BIND_NOT_SHOWN", errCodeOf(out))
	assert.Equal(t, string(approvalledger.StateCompleted), k.ledgerState(ad))

	// shown while still provisioning: bound, and the package carries no state
	k.d.list = instanceListing(instanceName, ad, "PROVISIONING")
	b64, _ = k.observeInstance(instanceName)
	code, out = k.postKind("/v1/controlled-write/bind-created", instanceKind, map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	require.Equal(t, 200, code, "%v", out)
	bindPkg := out["package"].(map[string]any)["path"].(string)
	res, _ := m5evidence.VerifyFacts(m5evidence.KindBinding, os.DirFS(bindPkg), *instancePolicy())
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.NotContains(t, readAll(t, bindPkg), "PROVISIONING", "the binding package names the read by its digest and carries no state of the instance")

	// a later read shows it running: a further observation, which changes no state of the ledger
	k.d.list = instanceListing(instanceName, ad, "RUNNING")
	b64, _ = k.observeInstance(instanceName)
	assert.NotEmpty(t, b64)
	assert.Equal(t, string(approvalledger.StateCompleted), k.ledgerState(ad))

	// the binding is of identity: an object a read shows in any other state, terminated included, binds the same way (each in its own relay)
	for _, st := range []string{"RUNNING", "STOPPED", "TERMINATING", "TERMINATED"} {
		k2 := newWithInstance(t)
		dec, apr, scs, abs, ad2 := k2.instanceDocuments(instanceName)
		code, body := k2.createInstance(dec, apr, scs, abs, k2.instanceModuleInput(instanceName, ad2))
		require.Equal(t, 200, code, "%v", body)
		k2.d.list = instanceListing(instanceName, ad2, st)
		b64, _ := k2.observeInstance(instanceName)
		code, out := k2.postKind("/v1/controlled-write/bind-created", instanceKind, map[string]any{"create_approval_digest": ad2, "evidence_base64": b64})
		assert.Equal(t, 200, code, "%s: %v", st, out)
	}
}

// readAll is the text of every file of a package, for a test that asks whether a word is in it.
func readAll(t *testing.T, dir string) string {
	t.Helper()
	var all strings.Builder
	require.NoError(t, filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, rerr := os.ReadFile(p)
		all.Write(b)
		return rerr
	}))
	return all.String()
}

// The provider answers a terminate before the instance is gone: the delete is REQUESTED, and the host's own reads after it decide. A listing
// that still shows the instance running, or terminating, closes nothing and the object stays held; the instance shown terminated, or no longer
// listed, closes the delete; the closed package verifies offline, and only then is the name free.
func TestATerminateIsAcceptedBeforeTheInstanceIsGoneAndOnlyTheHostsReadsClose(t *testing.T) {
	for _, c := range []struct {
		listing string
		closes  bool
		code    string
	}{{"RUNNING", false, "ABSENCE_NOT_SHOWN"}, {"STOPPING", false, "ABSENCE_NOT_SHOWN"}, {"TERMINATING", false, "ABSENCE_NOT_SHOWN"}, {"TERMINATED", true, ""}, {"", true, ""}} {
		k := newWithInstance(t)
		dec, apr, scs, abs, ad := k.instanceDocuments(instanceName)
		code, body := k.createInstance(dec, apr, scs, abs, k.instanceModuleInput(instanceName, ad))
		require.Equal(t, 200, code, "%v", body)
		k.d.list = instanceListing(instanceName, ad, "RUNNING")
		b64, _ := k.observeInstance(instanceName)
		code, out := k.postKind("/v1/controlled-write/bind-created", instanceKind, map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
		require.Equal(t, 200, code, "%v", out)
		k.d.writeStatus = 204
		d := k.instanceDeleteDocs(approval.OriginCreate, ad, instanceName)
		code, out = k.deleteInstance(d)
		require.Equal(t, 200, code, "%s: %v", c.listing, out)
		assert.Equal(t, "REQUESTED", out["state"], "a terminate the provider took is a request, not a gone instance")
		if c.listing == "" {
			k.d.list = `[]`
		} else {
			k.d.list = instanceListing(instanceName, ad, c.listing)
		}
		_, o := k.postKind("/v1/controlled-write/absence", instanceKind, map[string]any{"module_id": k.o.mod.ID(), "approval_digest": d.approvalDigest, "previous": []string{}})
		ev, err := base64.StdEncoding.DecodeString(o["evidence_base64"].(string))
		require.NoError(t, err)
		cl := k.closing(t, d, ev, o["evidence_base64"].(string), nil)
		cl["kind"] = instanceKind
		code, out = k.post("/v1/controlled-write/close", cl)
		if !c.closes {
			assert.Equal(t, 422, code, "%s: %v", c.listing, out)
			assert.Equal(t, c.code, errCodeOf(out), c.listing)
			// still held: the name is not free
			dec2, apr2, scs2, abs2, ad2 := k.instanceDocuments(instanceName)
			code, _ = k.createInstance(dec2, apr2, scs2, abs2, k.instanceModuleInput(instanceName, ad2))
			assert.NotEqual(t, 200, code, "%s: the delete is not closed", c.listing)
			continue
		}
		require.Equal(t, 200, code, "%s: %v", c.listing, out)
		assert.Equal(t, "RELEASED", out["state"])
		pk := out["package"].(map[string]any)["path"].(string)
		res, _ := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(pk), *instancePolicy())
		assert.True(t, res.Accepted, "%s: %s: %s (after %v)", c.listing, res.Code, res.Detail, res.Checks)
	}
}

// The three kinds run in one relay and are kept apart: the instance takes the target of its own operation, a name or a module input of
// another kind is refused in every pairing before anything is sent, and a package of the instance does not verify under the pins of the
// others, nor theirs under its.
func TestTheVCNTheSubnetAndTheInstanceAreNotMixedUp(t *testing.T) {
	k := newWithInstance(t)
	dec, apr, scs, abs, ad := k.instanceDocuments(instanceName)
	code, body := k.createInstance(dec, apr, scs, abs, k.instanceModuleInput(instanceName, ad))
	require.Equal(t, 200, code, "%v", body)
	instPkg := body["package"].(map[string]any)["path"].(string)
	sdec, sapr, sscs, sabs, sad := k.subnetDocuments(instanceName)
	code, body = k.createSubnet(sdec, sapr, sscs, sabs, k.subnetModuleInput(instanceName, sad))
	require.Equal(t, 200, code, "%v", body)
	subPkg := body["package"].(map[string]any)["path"].(string)
	k.documents()
	code, body = k.create(t, k.moduleInput(t, k.approval))
	require.Equal(t, 200, code, "%v", body)
	vcnPkg := body["package"].(map[string]any)["path"].(string)
	assert.Equal(t, "/20160918/instances", k.d.seen[0].URL.Path)
	assert.Equal(t, "/20160918/subnets", k.d.seen[1].URL.Path)
	assert.Equal(t, "/20160918/vcns", k.d.seen[2].URL.Path)

	pols := map[string]*m5evidence.Policy{"vcn": writeKinds.byName["vcn"].files.policy, subnetKind: subnetPolicy(), instanceKind: instancePolicy()}
	pkgs := map[string]string{"vcn": vcnPkg, subnetKind: subPkg, instanceKind: instPkg}
	for pk, dir := range pkgs {
		for polk, pol := range pols {
			assert.Equal(t, pk == polk, m5evidence.VerifyCreate(os.DirFS(dir), *pol).Accepted, "the %s package under the %s pins", pk, polk)
		}
	}

	sent := len(k.d.seen)
	refuse := func(what string, kind string, decision []byte, want string) {
		t.Helper()
		code, out := k.post("/v1/controlled-write/create", map[string]any{"kind": kind, "decision": json.RawMessage(decision)})
		assert.Equal(t, 422, code, "%s: %v", what, out)
		assert.Equal(t, want, errCodeOf(out), what)
	}
	refuse("an instance Decision named for the subnet", subnetKind, dec, "KIND_MISMATCH")
	refuse("a subnet Decision named for the instance", instanceKind, sdec, "KIND_MISMATCH")
	refuse("an instance Decision named for the VCN", "vcn", dec, "KIND_MISMATCH")
	_, _, _, _, ad2 := k.instanceDocuments("another-instance")
	for what, in := range map[string]json.RawMessage{"the subnet's input": k.subnetModuleInput("another-instance", ad2), "the VCN's input": k.moduleInput(t, ad2)} {
		dec2, apr2, scs2, abs2, ad3 := k.instanceDocuments("another-instance-2")
		_ = ad3
		code, out := k.createInstance(dec2, apr2, scs2, abs2, in)
		assert.NotEqual(t, 200, code, "an instance create with %s: %v", what, out)
	}
	assert.Len(t, k.d.seen, sent, "no refused pairing reached the provider")
	// a terminate input of another kind
	k.d.writeStatus = 204
	d := k.instanceDeleteDocs(approval.OriginCreate, ad, instanceName)
	code, out := k.post("/v1/controlled-write/delete", map[string]any{"module_id": k.o.mod.ID(), "decision": json.RawMessage(d.decision), "approval": json.RawMessage(d.approval),
		"observed": json.RawMessage(d.observed), "module_input": subnetDeleteInput(t)})
	assert.NotEqual(t, 200, code, "an instance terminate with a subnet's module input: %v", out)
	assert.Len(t, k.d.seen, sent)
}
