package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/resolutionjudge"
)

// The lifecycle steps of the demonstration's driver, for each resource kind of the relay (vcn, subnet, instance): create (with the binding of
// what the create made), adopt, delete and the closing of the delete. A step is named "<operation>:<kind>". The driver is an orchestrator
// and nothing more: it builds the Decisions of the step for the instant it runs, has the run's approver key sign the Approvals, calls the
// relay's own routes in order and prints what they answered. Whether the relay admits a step, which object a reference names, whether an
// absence is shown and what the ledger holds are the relay's decisions; no provider identifier is ever put into an intent that names a parent
// (the intent carries the role, the relay's ledger resolves it).
const (
	// demoOriginEnv, demoResourceEnv and demoExpectEnv are the inputs of a step that continues an earlier one: the binding origin ("create" or
	// "adopted") and the Approval digest that made it, the provider identifier of the object, and, for an adoption, the role the signer
	// expects of the object's relation ("cic-ref:<scope>:<logical name>").
	demoOriginEnv   = "CIC_DEMO_ORIGIN"
	demoResourceEnv = "CIC_DEMO_RESOURCE"
	demoExpectEnv   = "CIC_DEMO_EXPECT"
	demoParentEnv   = "CIC_DEMO_PARENT"
	demoNameEnv     = "CIC_DEMO_NAME"
)

// demoKind is what one kind needs that differs from the others: names of the module's schemas and operations, and how the desired state and
// the provider's request are made of the logical name and the parent role.
type demoKind struct {
	route, module, config, state, create, deletion, absence string
	// name is the logical name of the object; parentMember is the member of the desired state that holds the parent role (empty: no parent).
	name, parentMember string
	// scs are the changes of the desired state; data the provider request the module plans.
	scs  func(scope, name, parent string) map[string]any
	data func(scope, name, parent, marker string) map[string]any
}

// demoKinds are the three kinds of the demonstration.
var demoKinds = map[string]demoKind{
	"vcn": {route: "vcn", module: "cic:network:vcn", config: "cic:network:vcn-config", state: "cic:network:vcn-state", create: "create_vcn", deletion: "delete_vcn",
		absence: "list_vcns", name: vcnNameOf(),
		scs: func(scope, name, _ string) map[string]any {
			return map[string]any{"compartment": map[string]any{"to": scope}, "name": map[string]any{"to": name}, "cidr": map[string]any{"to": []any{"10.0.0.0/16"}}}
		},
		data: func(scope, name, _, marker string) map[string]any {
			return map[string]any{"compartmentId": scope, "displayName": name, "cidrBlocks": []any{"10.0.0.0/16"}, "freeformTags": map[string]any{"cic_approval": marker}}
		}},
	"subnet": {route: "subnet", module: "cic:network:subnet", config: "cic:network:subnet-config", state: "cic:network:subnet-state", create: "create_subnet",
		deletion: "delete_subnet", absence: "list_subnets", name: subnetName, parentMember: "vcn",
		scs: func(scope, name, parent string) map[string]any {
			return map[string]any{"compartment": map[string]any{"to": scope}, "vcn": map[string]any{"to": parent}, "name": map[string]any{"to": name}, "cidr": map[string]any{"to": subnetCIDR}}
		},
		data: func(scope, name, parent, marker string) map[string]any {
			return map[string]any{"compartmentId": scope, "vcnId": parent, "displayName": name, "cidrBlock": subnetCIDR, "freeformTags": map[string]any{"cic_approval": marker}}
		}},
	"instance": {route: "instance", module: "cic:compute:instance", config: "cic:compute:instance-config", state: "cic:compute:instance-state", create: "create_instance",
		deletion: "delete_instance", absence: "list_instances", name: instanceName, parentMember: "subnet",
		scs: func(scope, name, parent string) map[string]any {
			ch := map[string]any{"compartment": map[string]any{"to": scope}, "availability_domain": map[string]any{"to": instanceADOf()}, "name": map[string]any{"to": name},
				"shape": map[string]any{"to": instanceShapeOf()}, "subnet": map[string]any{"to": parent}}
			if p := realParams(); p != nil {
				ch["source_details"], ch["vnic"] = map[string]any{"to": p.SourceDetails}, map[string]any{"to": p.Vnic}
				if p.ShapeConfig != nil {
					ch["shape_config"] = map[string]any{"to": p.ShapeConfig}
				}
			}
			return ch
		},
		data: func(scope, name, parent, marker string) map[string]any {
			d := map[string]any{"compartmentId": scope, "availabilityDomain": instanceADOf(), "displayName": name, "shape": instanceShapeOf(), "subnetId": parent,
				"freeformTags": map[string]any{"cic_approval": marker}}
			if p := realParams(); p != nil {
				d["sourceDetails"], d["createVnicDetails"] = p.SourceDetails, p.Vnic
				if p.ShapeConfig != nil {
					d["shapeConfig"] = p.ShapeConfig
				}
			}
			return d
		}},
}

// demoRun is the context of one step: the release, the clock and the way to sign.
type demoRun struct {
	t     *testing.T
	c     *demoClient
	dir   string
	rel   map[string]string
	now   time.Time
	step  string
	emit  func(code int, out map[string]any)
	scope string
}

// target reads a pinned target document of the release's configuration of a kind.
func (r *demoRun) target(kind, file string) map[string]any {
	name := file
	if kind != "vcn" {
		name = kind + "-" + file
	}
	raw, err := os.ReadFile(filepath.Join(r.dir, "config", name))
	require.NoError(r.t, err)
	var out map[string]any
	require.NoError(r.t, json.Unmarshal(raw, &out))
	return out
}

// contractDigest is the digest of the member contract the kind is pinned to.
func (r *demoRun) contractDigest(kind string) string {
	name := "contract.json"
	if kind != "vcn" {
		name = kind + "-contract.json"
	}
	raw, err := os.ReadFile(filepath.Join(r.dir, "config", name))
	require.NoError(r.t, err)
	d, err := realizationrel.DigestOf(raw)
	require.NoError(r.t, err)
	return d
}

// window is the window of a Decision and of an Approval of this run's clock.
func (r *demoRun) window() (string, string, time.Time, time.Time) {
	return r.now.Add(-2 * time.Minute).Format(time.RFC3339), r.now.Add(60 * time.Minute).Format(time.RFC3339), r.now.Add(-1 * time.Minute), r.now.Add(30 * time.Minute)
}

// approve signs an Approval of a Decision digest with the approver's key, and returns it with its digest.
func (r *demoRun) approve(decisionDigest, nonceTag string) ([]byte, string) {
	_, _, anb, ana := r.window()
	p := approval.Payload{ApproverKeyID: r.rel["approver_key_id"], BundleVersion: 1, BundleDigest: r.rel["trust_bundle_pin"], DecisionDigest: decisionDigest, NotBefore: anb, NotAfter: ana,
		Nonce: "demo-nonce-" + nonceTag + "-" + r.now.Format("150405") + "-0123456789"}
	msg, err := p.SignedMessage()
	require.NoError(r.t, err)
	ap, err := approval.Marshal(p, demoSign(r.t, demoKey(r.t, r.dir, "approver"), msg))
	require.NoError(r.t, err)
	pa, err := approval.ParseApproval(ap)
	require.NoError(r.t, err)
	dg, err := pa.Payload.Digest()
	require.NoError(r.t, err)
	return ap, dg
}

// binding is the module-side binding of the provider (host, key, binding digest) the release names.
func (r *demoRun) binding(resource, revision string) map[string]any {
	return map[string]any{"host": r.rel["provider_host"], "base_path": "/20160918", "key_id": r.rel["vcn_key_id"], "binding_digest": r.rel["vcn_binding_digest"], "resource_id": resource,
		"revision": revision}
}

// plan asks the relay for the module's plan of a desired state and returns the module input of the step.
func (r *demoRun) plan(k demoKind, desired, observed map[string]any, binding map[string]any) map[string]any {
	code, planned := r.c.post("/v1/controlled-write/plan", map[string]any{"module_id": "oracle-cloud@0.1.0", "input": map[string]any{"kind": k.module, "desired": desired, "observed": observed,
		"target": map[string]any{"host": binding["host"], "base_path": binding["base_path"], "key_id": binding["key_id"], "binding_digest": binding["binding_digest"]}}})
	require.Equal(r.t, 200, code, "%v", planned)
	var env struct {
		Status string          `json:"status"`
		Result json.RawMessage `json:"result"`
	}
	raw, err := json.Marshal(planned["response"])
	require.NoError(r.t, err)
	require.NoError(r.t, json.Unmarshal(raw, &env))
	require.Equal(r.t, "ok", env.Status, string(raw))
	return map[string]any{"kind": k.module, "plan": env.Result, "desired": desired, "observed": observed, "config": desired, "binding": binding}
}

// payload is a payload of the module's schemas.
func demoPayload(id string, data map[string]any) map[string]any {
	return map[string]any{"schema_id": id, "schema_version": "v0.1.0", "schema_hash": "abc123", "encoding": "canonical-json", "data": data}
}

// create makes the object from an intent that names its parent by role, and binds what the create made from the host's own read.
func (r *demoRun) create(kindName string) {
	k := demoKinds[kindName]
	ct := r.target(kindName, "create-target.json")
	scope := r.scope
	parentRole := ""
	if k.parentMember != "" {
		parentRole = os.Getenv(demoParentEnv)
		require.NotEmpty(r.t, parentRole, "the role of the parent is the intent's: %s", demoParentEnv)
	}
	in := r.intentOf()
	if in.Name != "" {
		k.name = in.Name
	}
	scsRaw, err := json.Marshal(map[string]any{"kind": realizationrel.KindSCS, "preserve": map[string]any{}, "changes": in.applyScs(k.scs(scope, k.name, parentRole))})
	require.NoError(r.t, err)
	scs, err := realizationrel.ParseSCS(scsRaw)
	require.NoError(r.t, err)
	scsDigest, err := scs.Digest()
	require.NoError(r.t, err)
	absence, err := json.Marshal(map[string]any{"kind": "CICAbsenceEvidenceV0", "scope_id": scope, "logical_target": k.name})
	require.NoError(r.t, err)
	sum := sha256.Sum256(absence)
	nb, na, _, _ := r.window()
	decRaw, err := json.Marshal(map[string]any{"kind": approval.KindCreateDecision, "scope_id": scope, "logical_target": k.name, "operation": k.create,
		"binding_digest": ct["binding_digest"], "absence_digest": "sha256:" + hex.EncodeToString(sum[:]), "scs_digest": scsDigest, "member_contract_digest": r.contractDigest(kindName),
		"derivation_id": realizationrel.DeriveCreateID, "not_before": nb, "not_after": na, "bundle_version": 1})
	require.NoError(r.t, err)
	dec, err := approval.ParseCreateDecision(decRaw)
	require.NoError(r.t, err)
	dd, err := dec.Digest()
	require.NoError(r.t, err)
	ap, marker := r.approve(dd, "create-"+kindName)
	// the parent identifier the module's request carries is the one the relay's ledger resolves for the role in the intent
	parent := ""
	if k.parentMember != "" {
		code, out := r.c.post("/v1/controlled-write/references", map[string]any{"kind": kindName, "scs": json.RawMessage(scsRaw)})
		if code != 200 {
			r.emit(code, out)
			return
		}
		for _, ref := range out["references"].([]any) {
			if m := ref.(map[string]any); m["member"] == k.parentMember {
				parent, _ = m["resource_id"].(string)
			}
		}
		require.NotEmpty(r.t, parent, "the relay resolved no parent for the role")
	}
	desired := demoPayload(k.config, in.applyData(kindName, k.data(scope, k.name, parent, marker)))
	observed := demoPayload(k.state, map[string]any{})
	input := r.plan(k, desired, observed, r.binding("", ""))
	code, out := r.c.post("/v1/controlled-write/create", map[string]any{"module_id": "oracle-cloud@0.1.0", "decision": json.RawMessage(decRaw), "approval": json.RawMessage(ap),
		"scs": json.RawMessage(scsRaw), "absence": json.RawMessage(absence), "module_input": input})
	if code != 200 {
		r.emit(code, out)
		return
	}
	// the binding of what the create made: the host's own read under the logical name, and the create's marker, decide it
	code, obs := r.c.post("/v1/controlled-write/observe", map[string]any{"kind": kindName, "module_id": "oracle-cloud@0.1.0", "scope_id": scope, "logical_target": k.name})
	if code != 200 {
		r.emit(code, obs)
		return
	}
	code, bound := r.c.post("/v1/controlled-write/bind-created", map[string]any{"kind": kindName, "create_approval_digest": marker, "evidence_base64": obs["evidence_base64"]})
	r.emit(code, map[string]any{"create": out, "bound": bound, "approval_digest": marker})
}

// adopt takes an existing object into management under its logical name, with the relation the signer expects of it stated by role.
func (r *demoRun) adopt(kindName string) {
	k := demoKinds[kindName]
	ct := r.target(kindName, "create-target.json")
	resource := os.Getenv(demoResourceEnv)
	require.NotEmpty(r.t, resource)
	// the logical name of the object is the scenario's default of the kind, unless the scenario names another object of the kind (a second subnet)
	if name := os.Getenv(demoNameEnv); name != "" {
		k.name = name
	}
	code, obs := r.c.post("/v1/controlled-write/adopt-observe", map[string]any{"kind": kindName, "module_id": "oracle-cloud@0.1.0", "scope_id": r.scope, "logical_target": k.name,
		"resource_id": resource})
	if code != 200 {
		r.emit(code, obs)
		return
	}
	b64 := obs["evidence_base64"].(string)
	ev, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(r.t, err)
	sum := sha256.Sum256(ev)
	nb, na, _, _ := r.window()
	doc := map[string]any{"kind": approval.KindAdoptDecision, "operation": k.create, "binding_digest": ct["binding_digest"], "scope_id": r.scope, "logical_target": k.name,
		"resource_id": resource, "evidence_digest": "sha256:" + hex.EncodeToString(sum[:]), "not_before": nb, "not_after": na, "bundle_version": 1}
	if expect := os.Getenv(demoExpectEnv); expect != "" {
		doc["expected_relations"] = map[string]any{"subnetId": expect}
	}
	decRaw, err := json.Marshal(doc)
	require.NoError(r.t, err)
	dec, err := approval.ParseAdopt(decRaw)
	require.NoError(r.t, err)
	dd, err := dec.Digest()
	require.NoError(r.t, err)
	ap, ad := r.approve(dd, "adopt-"+kindName)
	code, out := r.c.post("/v1/controlled-write/adopt", map[string]any{"kind": kindName, "decision": json.RawMessage(decRaw), "approval": json.RawMessage(ap), "evidence_base64": b64})
	r.emit(code, map[string]any{"adopt": out, "approval_digest": ad})
}

// observed is the host's own read of the object: its projection and revision.
func (r *demoRun) observed(kindName, resource string) (map[string]any, string, int, map[string]any) {
	code, got := r.c.post("/v1/controlled-write/observed", map[string]any{"kind": kindName, "module_id": "oracle-cloud@0.1.0", "resource_id": resource, "scope_id": r.scope})
	if code != 200 {
		return nil, "", code, got
	}
	rec := got["record"].(map[string]any)
	obs := rec["observed"].(map[string]any)
	rev, _ := rec["revision"].(string)
	return obs, rev, 200, nil
}

// deletion asks for the delete of a bound object, on the state the host read.
func (r *demoRun) deletion(kindName string) {
	k := demoKinds[kindName]
	dt := r.target(kindName, "delete-target.json")
	resource, origin, evidence := os.Getenv(demoResourceEnv), os.Getenv(demoOriginEnv), os.Getenv("CIC_DEMO_APPROVAL")
	require.NotEmpty(r.t, resource)
	require.Contains(r.t, []string{approval.OriginCreate, approval.OriginAdopted}, origin)
	obs, rev, code, failed := r.observed(kindName, resource)
	if code != 200 {
		r.emit(code, failed)
		return
	}
	// the driver states no dependents of its own: when the delete target pins the host's dependents read, the host makes it and its digest is
	// what the observed state binds; the relay decides what the read shows
	req := map[string]any{}
	// CIC_DEMO_DEPENDENTS selects a control: "omit" sends the delete with no dependents evidence at all, "forged" with an evidence of the caller's
	// own making (a bare empty list, bound by the digest the caller computed), "list" with the host's evidence and a dependents list of the
	// caller's own in the observed state. The relay decides what each is worth.
	switch os.Getenv("CIC_DEMO_DEPENDENTS") {
	case "omit":
	case "list":
		if r.hostDependents(dt, kindName, resource, obs, req) {
			obs[dt["dependents_path"].(string)] = []any{}
		} else {
			return
		}
	case "forged":
		own := []byte("[]")
		sum := sha256.Sum256(own)
		if path, _ := dt["dependents"].(map[string]any)["digest_path"].(string); path != "" {
			obs[path] = "sha256:" + hex.EncodeToString(sum[:])
		}
		req["dependents_evidence_base64"] = base64.StdEncoding.EncodeToString(own)
	default:
		if !r.hostDependents(dt, kindName, resource, obs, req) {
			return
		}
	}
	obsRaw, err := json.Marshal(obs)
	require.NoError(r.t, err)
	po, err := realizationrel.ParseObserved(obsRaw)
	require.NoError(r.t, err)
	od, err := realizationrel.ObservedDigest(po)
	require.NoError(r.t, err)
	nb, na, _, _ := r.window()
	decRaw, err := json.Marshal(map[string]any{"kind": approval.KindDeleteDecision, "scope_id": r.scope, "logical_target": k.name, "operation": k.deletion, "resource_id": resource,
		"binding_digest": dt["binding_digest"], "observe_digest": od, "etag": rev, "member_contract_digest": r.contractDigest(kindName), "derivation_id": realizationrel.DeriveDeleteID,
		"binding_origin": origin, "binding_evidence": evidence, "declared_effects": []any{}, "absence_operation": k.absence, "min_observations": 1, "not_before": nb, "not_after": na,
		"bundle_version": 1})
	require.NoError(r.t, err)
	dec, err := approval.ParseDeleteDecision(decRaw)
	require.NoError(r.t, err)
	dd, err := dec.Digest()
	require.NoError(r.t, err)
	ap, ad := r.approve(dd, "delete-"+kindName)
	req["module_id"], req["decision"], req["approval"], req["observed"] = "oracle-cloud@0.1.0", json.RawMessage(decRaw), json.RawMessage(ap), json.RawMessage(obsRaw)
	req["module_input"] = map[string]any{"kind": k.module, "binding": r.binding(resource, rev)}
	code, out := r.c.post("/v1/controlled-write/delete", req)
	r.emit(code, map[string]any{"delete": out, "approval_digest": ad, "decision": json.RawMessage(decRaw)})
}

// hostDependents asks the relay for the host's own read of what depends on the object, when the delete target pins one, and binds its digest
// in the observed state. The relay decides what the read shows; a read the relay could not make is the step's answer and the result is false.
func (r *demoRun) hostDependents(dt map[string]any, kindName, resource string, obs, req map[string]any) bool {
	dp, pinned := dt["dependents"].(map[string]any)
	if !pinned {
		return true
	}
	code, read := r.c.post("/v1/controlled-write/dependents", map[string]any{"kind": kindName, "module_id": "oracle-cloud@0.1.0", "scope_id": r.scope, "resource_id": resource})
	if code != 200 {
		r.emit(code, read)
		return false
	}
	path, _ := dp["digest_path"].(string)
	require.NotEmpty(r.t, path)
	obs[path] = read["evidence_digest"]
	req["dependents_evidence_base64"] = read["evidence_base64"]
	return true
}

// closing closes a delete on the host's own read of the object's absence. The delete's Approval digest and Decision are the earlier step's.
func (r *demoRun) closing(kindName string) {
	ad := os.Getenv("CIC_DEMO_APPROVAL")
	require.NotEmpty(r.t, ad)
	code, o := r.c.post("/v1/controlled-write/absence", map[string]any{"kind": kindName, "module_id": "oracle-cloud@0.1.0", "approval_digest": ad, "previous": []string{}})
	if code != 200 {
		r.emit(code, o)
		return
	}
	b64 := o["evidence_base64"].(string)
	ev, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(r.t, err)
	sum := sha256.Sum256(ev)
	dgRaw := []byte(os.Getenv("CIC_DEMO_DECISION"))
	require.NotEmpty(r.t, dgRaw)
	dd, err := approval.ParseDeleteDecision(dgRaw)
	require.NoError(r.t, err)
	ddig, err := dd.Digest()
	require.NoError(r.t, err)
	nb, na, _, _ := r.window()
	clRaw, err := json.Marshal(map[string]any{"kind": approval.KindAbsenceClose, "delete_approval_digest": ad, "delete_decision_digest": ddig, "target": dd.TargetString(),
		"class": approval.AbsenceConfirmed, "evidence_digest": "sha256:" + hex.EncodeToString(sum[:]), "not_before": nb, "not_after": na, "bundle_version": 1})
	require.NoError(r.t, err)
	cd, err := approval.ParseAbsenceClose(clRaw)
	require.NoError(r.t, err)
	cdig, err := cd.Digest()
	require.NoError(r.t, err)
	ap, _ := r.approve(cdig, "close-"+kindName)
	code, out := r.c.post("/v1/controlled-write/close", map[string]any{"kind": kindName, "decision": json.RawMessage(clRaw), "approval": json.RawMessage(ap), "delete_approval_digest": ad,
		"evidence_base64": b64})
	r.emit(code, out)
}

// recover is the update that puts one mutable tag of an object back: the host reads the object, the Decision binds that read, the Approval
// authorises that Decision, the module plans, the relay executes. The tag and its value are the scenario's parameters (CIC_DEMO_TAG,
// CIC_DEMO_TAG_TO); the object is the one CIC_DEMO_RESOURCE names. The driver decides nothing: whether the update is admitted is the relay's.
func (r *demoRun) recover(kindName string) {
	k := demoKinds[kindName]
	tag, to := os.Getenv("CIC_DEMO_TAG"), os.Getenv("CIC_DEMO_TAG_TO")
	require.NotEmpty(r.t, tag)
	require.NotEmpty(r.t, to)
	resource := os.Getenv(demoResourceEnv)
	require.NotEmpty(r.t, resource, demoResourceEnv)
	ut := r.target(kindName, "update-target.json")
	code, got := r.c.post("/v1/controlled-write/observed", map[string]any{"kind": kindName, "module_id": "oracle-cloud@0.1.0", "resource_id": resource, "scope_id": r.scope})
	if code != 200 {
		r.emit(code, got)
		return
	}
	record := got["record"].(map[string]any)
	observed := record["observed"].(map[string]any)
	revision := record["revision"].(string)
	provider := got["provider_state"].(map[string]any)
	path := "tags." + tag
	from, hasFrom := observed[path]
	preserve := map[string]any{}
	for key, v := range observed {
		if key != path {
			preserve[key] = v
		}
	}
	change := map[string]any{"to": to}
	if hasFrom {
		change["from"] = from
	}
	scsRaw, err := json.Marshal(map[string]any{"kind": realizationrel.KindSCS, "changes": map[string]any{path: change}, "preserve": preserve})
	require.NoError(r.t, err)
	scs, err := realizationrel.ParseSCS(scsRaw)
	require.NoError(r.t, err)
	scsDigest, err := scs.Digest()
	require.NoError(r.t, err)
	obsRaw, err := json.Marshal(observed)
	require.NoError(r.t, err)
	po, err := realizationrel.ParseObserved(obsRaw)
	require.NoError(r.t, err)
	obsDigest, err := realizationrel.ObservedDigest(po)
	require.NoError(r.t, err)
	nb, na, _, _ := r.window()
	decRaw, err := json.Marshal(map[string]any{"kind": approval.KindDecision, "scs_digest": scsDigest, "observe_digest": obsDigest, "etag": revision,
		"target":                 map[string]any{"operation": "update_" + kindName, "resource_id": resource, "binding_digest": ut["binding_digest"]},
		"member_contract_digest": r.contractDigest(kindName), "derivation_id": realizationrel.DerivationID, "not_before": nb, "not_after": na, "bundle_version": 1})
	require.NoError(r.t, err)
	dec, err := approval.ParseDecision(decRaw)
	require.NoError(r.t, err)
	dd, err := dec.Digest()
	require.NoError(r.t, err)
	ap, _ := r.approve(dd, "recover-"+kindName)
	// the module's own plan: the state read, and the same state with the one tag as the scenario wants it
	pick := func(state map[string]any) map[string]any {
		return map[string]any{"freeformTags": state["freeformTags"]}
	}
	want := pick(provider)
	tags := map[string]any{}
	for key, v := range want["freeformTags"].(map[string]any) {
		tags[key] = v
	}
	tags[tag] = to
	want["freeformTags"] = tags
	desired, observedDoc := demoPayload(k.config, want), demoPayload(k.state, pick(provider))
	target := r.binding(resource, revision)
	target["binding_digest"] = ut["binding_digest"]
	code, planned := r.c.post("/v1/controlled-write/plan", map[string]any{"module_id": "oracle-cloud@0.1.0", "input": map[string]any{"kind": k.module, "desired": desired, "observed": observedDoc, "target": target}})
	require.Equal(r.t, 200, code, "%v", planned)
	var env struct {
		Status string          `json:"status"`
		Result json.RawMessage `json:"result"`
	}
	planRaw, err := json.Marshal(planned["response"])
	require.NoError(r.t, err)
	require.NoError(r.t, json.Unmarshal(planRaw, &env))
	require.Equal(r.t, "ok", env.Status, string(planRaw))
	input := map[string]any{"kind": k.module, "plan": env.Result, "desired": desired, "observed": observedDoc, "config": desired, "binding": target}
	code, out := r.c.post("/v1/controlled-write/execute", map[string]any{"module_id": "oracle-cloud@0.1.0", "decision": json.RawMessage(decRaw), "approval": json.RawMessage(ap),
		"scs": json.RawMessage(scsRaw), "observed": json.RawMessage(obsRaw), "module_input": input})
	r.emit(code, out)
}

// updateEvidence is the evidence package of a completed update: the state after it is the host's own read after the write.
func (r *demoRun) updateEvidence(kindName string) {
	resource := os.Getenv(demoResourceEnv)
	require.NotEmpty(r.t, resource, demoResourceEnv)
	code, got := r.c.post("/v1/controlled-write/observed", map[string]any{"kind": kindName, "module_id": "oracle-cloud@0.1.0", "resource_id": resource, "scope_id": r.scope})
	if code != 200 {
		r.emit(code, got)
		return
	}
	record := got["record"].(map[string]any)
	after, err := json.Marshal(record["observed"])
	require.NoError(r.t, err)
	code, out := r.c.post("/v1/controlled-write/update-evidence", map[string]any{"kind": kindName, "approval_digest": os.Getenv("CIC_DEMO_APPROVAL"), "observed_after": json.RawMessage(after), "etag_after": record["revision"]})
	r.emit(code, out)
}

// TestDemoKindStep runs one lifecycle step ("<operation>:<kind>") of the scenario against the running relay.
func TestDemoKindStep(t *testing.T) {
	url, step := os.Getenv(demoRelayEnv), os.Getenv(demoStepEnv)
	if url == "" || !strings.Contains(step, ":") {
		t.Skip(demoRelayEnv + " is not set or the step is not a lifecycle step")
	}
	dir := os.Getenv(demoReleaseEnv)
	tok, err := os.ReadFile(os.Getenv(demoTokenEnv))
	require.NoError(t, err)
	var rel map[string]string
	raw, err := os.ReadFile(filepath.Join(dir, "release.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &rel))
	op, kind, _ := strings.Cut(step, ":")
	_, known := demoKinds[kind]
	require.True(t, known, "unknown kind %q", kind)
	run := &demoRun{t: t, c: &demoClient{t: t, url: url, token: strings.TrimSpace(string(tok))}, dir: dir, rel: rel, now: time.Now().UTC(), step: step,
		scope: objectOf(rel, "vcn_scope_id", vcnCompartment)}
	run.emit = func(code int, out map[string]any) {
		b, _ := json.Marshal(map[string]any{"step": step, "http": code, "answer": out})
		fmt.Println("RESULT " + string(b))
	}
	switch op {
	case "create":
		run.create(kind)
	case "adopt":
		run.adopt(kind)
	case "delete":
		run.deletion(kind)
	case "close":
		run.closing(kind)
	case "recover":
		run.recover(kind)
	case "list":
		run.listRead(kind)
	case "observed":
		run.observedStep(kind)
	case "end":
		run.endBinding(kind)
	case "evidence-update":
		run.updateEvidence(kind)
	default:
		t.Fatalf("unknown lifecycle operation %q", op)
	}
}

// listRead is the host's own whole-listing read of the kind's logical name, printed with its evidence: the read that shows an object listed (or,
// later, gone) in the ending of a binding. The driver keeps nothing; the caller hands the evidence back in the request file of the end step.
func (r *demoRun) listRead(kindName string) {
	k := demoKinds[kindName]
	if name := os.Getenv(demoNameEnv); name != "" {
		k.name = name
	}
	code, obs := r.c.post("/v1/controlled-write/observe", map[string]any{"kind": kindName, "module_id": "oracle-cloud@0.1.0", "scope_id": r.scope, "logical_target": k.name})
	r.emit(code, obs)
}

// endBinding asks the relay to end the binding of an object that was removed outside it: it makes a new whole-listing read, bundles it with the
// earlier read that showed the object (the request file), and has the approver sign the ending of the binding the caller names. Nothing is sent to
// the provider; whether the evidence shows the object gone and the binding stands is the relay's decision.
func (r *demoRun) endBinding(kindName string) {
	k := demoKinds[kindName]
	if name := os.Getenv(demoNameEnv); name != "" {
		k.name = name
	}
	var in struct {
		Present         string `json:"present_evidence_base64"`
		BindingApproval string `json:"binding_approval_digest"`
		BindingDecision string `json:"binding_decision_digest"`
		ResourceID      string `json:"resource_id"`
	}
	raw, err := os.ReadFile(os.Getenv("CIC_DEMO_REQUEST"))
	require.NoError(r.t, err)
	require.NoError(r.t, json.Unmarshal(raw, &in))
	present, err := base64.StdEncoding.DecodeString(in.Present)
	require.NoError(r.t, err)
	code, obs := r.c.post("/v1/controlled-write/observe", map[string]any{"kind": kindName, "module_id": "oracle-cloud@0.1.0", "scope_id": r.scope, "logical_target": k.name})
	if code != 200 {
		r.emit(code, obs)
		return
	}
	later, err := base64.StdEncoding.DecodeString(obs["evidence_base64"].(string))
	require.NoError(r.t, err)
	bundle, err := resolutionjudge.AssembleExternalAbsence(present, later)
	require.NoError(r.t, err)
	sum := sha256.Sum256(bundle)
	nb, na, _, _ := r.window()
	doc := map[string]any{"kind": approval.KindExternalAbsence, "binding_approval_digest": in.BindingApproval, "binding_decision_digest": in.BindingDecision, "operation": k.create,
		"scope_id": r.scope, "logical_target": k.name, "resource_id": in.ResourceID, "class": approval.AbsenceConfirmed, "evidence_digest": "sha256:" + hex.EncodeToString(sum[:]),
		"min_observations": 1, "not_before": nb, "not_after": na, "bundle_version": 1}
	decRaw, err := json.Marshal(doc)
	require.NoError(r.t, err)
	dec, err := approval.ParseExternalAbsence(decRaw)
	require.NoError(r.t, err)
	dd, err := dec.Digest()
	require.NoError(r.t, err)
	ap, ad := r.approve(dd, "end-"+kindName)
	code, out := r.c.post("/v1/controlled-write/end-binding", map[string]any{"kind": kindName, "decision": json.RawMessage(decRaw), "approval": json.RawMessage(ap),
		"evidence_base64": base64.StdEncoding.EncodeToString(bundle)})
	r.emit(code, map[string]any{"end": out, "approval_digest": ad, "decision_digest": dd, "evidence_digest": doc["evidence_digest"]})
}

// observedStep is the host's own read of the object by its identifier (the observed projection, its revision and the digests of the host's
// interaction record), printed as the relay answered. The caller (the state export) takes from it only what a snapshot records.
func (r *demoRun) observedStep(kindName string) {
	resource := os.Getenv(demoResourceEnv)
	require.NotEmpty(r.t, resource)
	code, got := r.c.post("/v1/controlled-write/observed", map[string]any{"kind": kindName, "module_id": "oracle-cloud@0.1.0", "resource_id": resource, "scope_id": r.scope})
	r.emit(code, got)
}

// demoIntent is what an intent commit says about one object, over the fields the member contracts of the three kinds cover: the name, the
// address range, the shape and the free-form tags. It is read from the request file the caller hands the step (CIC_DEMO_REQUEST); without
// one, the step keeps the scenario's defaults. Parent identifiers are never part of it: the parent is a role (CIC_DEMO_PARENT).
type demoIntent struct {
	Name  string            `json:"name"`
	CIDR  json.RawMessage   `json:"cidr"`
	Shape string            `json:"shape"`
	Tags  map[string]string `json:"tags"`
}

// intentOf reads the intent of the step; the zero intent when no request file is given.
func (r *demoRun) intentOf() demoIntent {
	var in demoIntent
	name := os.Getenv("CIC_DEMO_REQUEST")
	if name == "" {
		return in
	}
	raw, err := os.ReadFile(name)
	require.NoError(r.t, err)
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	require.NoError(r.t, dec.Decode(&in), "the intent holds only name, cidr, shape and tags")
	return in
}

// applyScs adds the intent's members to the change set of the create.
func (in demoIntent) applyScs(ch map[string]any) map[string]any {
	if len(in.CIDR) > 0 {
		var v any
		_ = json.Unmarshal(in.CIDR, &v)
		ch["cidr"] = map[string]any{"to": v}
	}
	if in.Shape != "" {
		ch["shape"] = map[string]any{"to": in.Shape}
	}
	for k, v := range in.Tags {
		ch["tags."+k] = map[string]any{"to": v}
	}
	return ch
}

// applyData adds the intent's members to the provider request the module plans, the way the host derives it from the change set.
func (in demoIntent) applyData(kind string, d map[string]any) map[string]any {
	if len(in.CIDR) > 0 {
		var v any
		_ = json.Unmarshal(in.CIDR, &v)
		if kind == "vcn" {
			d["cidrBlocks"] = v
		} else {
			d["cidrBlock"] = v
		}
	}
	if in.Shape != "" {
		d["shape"] = in.Shape
	}
	if len(in.Tags) > 0 {
		tags, _ := d["freeformTags"].(map[string]any)
		for k, v := range in.Tags {
			tags[k] = v
		}
	}
	return d
}
