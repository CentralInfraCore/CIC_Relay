package m5evidence_test

// write_resolution_mutation_test.go holds the write-resolution package to each of its refusals one condition at a time: every case
// differs from a package that verifies in exactly the condition named, is re-proven where the change touches a proven file, and is
// refused with the reason of that condition at the check that owns it (Result.Checks names the checks that passed before it).

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/resolutionjudge"
)

// wrmSteps are the checks of a write-resolution package, in the order the verifier runs them.
var wrmSteps = []string{"manifest", "retention", "secrets", "record", "approval-chain", "revocation-monotone", "digests", "write-gates",
	"record-claims", "derivation", "request", "resolution", "closing", "ledger", "proof-chain"}

// wrmRefusedAt requires the package refused with code by the check step: every check before it passed.
func wrmRefusedAt(t *testing.T, r m5evidence.Result, code, step string) {
	t.Helper()
	require.False(t, r.Accepted, "expected %s at %s, accepted", code, step)
	require.Equal(t, code, r.Code, "%s (after %v)", r.Detail, r.Checks)
	require.Less(t, len(r.Checks), len(wrmSteps), r.Detail)
	require.Equal(t, step, wrmSteps[len(r.Checks)], "refused by another check: %s %s (after %v)", r.Code, r.Detail, r.Checks)
}

func wrmVerify(files map[string][]byte, pol m5evidence.Policy) m5evidence.Result {
	return m5evidence.VerifyWriteResolution(fstest.MapFS(toMapFS(files)), pol)
}

// wrmClosedUpdate is the recorded package of a real run's accepted update and its closing, and the policy it was made under.
func wrmClosedUpdate(t *testing.T) (map[string][]byte, m5evidence.Policy) {
	t.Helper()
	files, pol, _ := fixturePackage(t, "e1-run", "package")
	require.True(t, wrmVerify(files, pol).Accepted, "the recorded closed update verifies")
	return files, pol
}

// wrmReproof rebuilds proof.json over the files, as the writer chains a package of the kind.
func wrmReproof(t *testing.T, files map[string][]byte, creates, closed bool) map[string][]byte {
	t.Helper()
	files["proof.json"] = proof(t, files, m5evidence.WriteResolutionProof(creates, closed))
	return files
}

// wrmRecord changes the record of the package (and nothing else) and re-proves it.
func wrmRecord(t *testing.T, files map[string][]byte, creates, closed bool, mut func(m map[string]any)) map[string][]byte {
	t.Helper()
	out := withFile(files, "record.json", func(b []byte) []byte {
		var m map[string]any
		require.NoError(t, json.Unmarshal(b, &m))
		mut(m)
		return js(t, m)
	})
	return wrmReproof(t, out, creates, closed)
}

// wrmFile replaces a file of the package whose digest the record names under member, names the new digest there, and re-proves it.
func wrmFile(t *testing.T, files map[string][]byte, name, member string, creates, closed bool, b []byte) map[string][]byte {
	t.Helper()
	out := withFile(files, name, func([]byte) []byte { return b })
	if member == "" {
		return wrmReproof(t, out, creates, closed)
	}
	return wrmRecord(t, out, creates, closed, func(m map[string]any) { m[member] = hexOf(b) })
}

// wrmJSON changes a JSON document.
func wrmJSON(t *testing.T, b []byte, mut func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	mut(m)
	return js(t, m)
}

// wrmLedger replaces the ledger by the lines, with its hash chain and high-water mark rebuilt.
func wrmLedger(t *testing.T, files map[string][]byte, lines []string) map[string][]byte {
	t.Helper()
	return rechain(t, withFile(files, "ledger.log", func([]byte) []byte { return []byte(strings.Join(lines, "\n") + "\n") }), func([]string) {})
}

func wrmLedgerLines(files map[string][]byte) []string {
	return strings.Split(strings.TrimSuffix(string(files["ledger.log"]), "\n"), "\n")
}

var wrmOther = hexOf([]byte("another"))

// newWrCreateRecord is newWrCreate whose host record of the request is changed by mut before anything is made of it. The controller
// resolves it with a judge that takes any record: what is held to the record here is the verifier.
func newWrCreateRecord(t *testing.T, mut func(*hostsign.Record)) *wrCreate {
	t.Helper()
	x := newWorld(t)
	out := x.uncertain(e2eName)
	ad, dd := out.Record.ApprovalDigest, out.Record.DecisionDigest
	bd, q, hd, status := hexOf(x.body), hexOf([]byte("")), hexOf([]byte("hdr")), 400
	rec := hostsign.Record{InteractionID: "i-write", Seq: 1, Decision: "allowed", Method: "POST", Host: "h", PathSHA256: hexOf([]byte("/synthetic/things")), Status: &status,
		RequestBodySHA256: &bd, PolicyDigest: hexOf([]byte("p")), ProfileDigest: hexOf([]byte("q")), SigningProfileDigest: hexOf([]byte("s")),
		RecordVersion: hostsign.RecordFormHeaders, QuerySHA256: &q, ResponseHeadersSHA256: &hd,
		Intent: hostsign.RecordIntent{Operation: "create-synthetic", ResourceID: "r", BindingDigest: e2eBind, ApprovalDigest: &ad, DecisionDigest: &dd}}
	mut(&rec)
	ev, err := resolutionjudge.AssembleWriteRequest(rec)
	require.NoError(t, err)
	ct := controlledwrite.CreateTarget{Operation: "create-synthetic", Method: "POST", Path: "/synthetic/things", BindingDigest: e2eBind,
		Scopes: []string{e2eScope}, ScopePath: "opts.scope", NamePath: "opts.name", CorrelationPath: "opts.marker"}
	c, err := controlledwrite.New(controlledwrite.Config{Contract: x.a, Ledger: x.led, Target: x.sc.Target, CreateTarget: &ct, Judge: x.judge, CreateRequestJudge: &fakeJudge{},
		Sender: x.snd, View: x.w.View, Now: func() time.Time { return x.w.Now }})
	require.NoError(t, err)
	x.c = c
	_, in := x.resolve(out, "NOT_EFFECTED", ev)
	az := js(t, map[string]any{"ModuleID": "mod-1", "EnvelopeDigest": hexOf([]byte("e")), "ProfileID": "cic:provider@0.1.0", "ProfileDigest": hexOf([]byte("p")),
		"Operation": "create-synthetic", "HostBoundary": "sign+send", "Effect": "external-write"})
	m := x.material()
	m.SignedAt = x.w.Now
	pkg := pkgwriter.WriteResolutionPackage{Creates: true, Decision: x.decRaw, Approval: x.apRaw, SCS: x.scsRaw, Contract: x.raw, Sent: x.body, Absence: x.absence,
		Method: "POST", Path: "/synthetic/things", SerializerID: "cic-canonical-json-v1", ExpectedPRRDigest: out.Record.ExpectedPRRDigest, ActualPRRDigest: out.Record.ActualPRRDigest,
		AuthorizedAt: x.w.Now, SignedAt: x.w.Now, RequestRecord: js(t, rec), RequestAuthz: az, ResolutionDecision: in.DecisionRaw, ResolutionApproval: in.ApprovalRaw,
		ResolutionEvidence: ev, ResolvedAt: x.w.Now}
	pol := x.policy()
	pol.WriteRequest = &m5evidence.WriteRequestPins{CreateAccepted: []int{201}, CreateRefused: []int{400}}
	dir := filepath.Join(t.TempDir(), "wr")
	require.NoError(t, pkgwriter.WriteWriteResolution(dir, pkg, m, nil))
	return &wrCreate{x: x, pkg: pkg, m: m, files: packageFilesOf(t, dir), pol: pol}
}

// resigned is the create's package with its resolution Decision changed by mut, signed again by the approver, and named in the record.
func (w *wrCreate) resigned(t *testing.T, mut func(map[string]any)) map[string][]byte {
	t.Helper()
	raw := synthetic.Bytes(t, func() map[string]any {
		var m map[string]any
		require.NoError(t, json.Unmarshal(w.files["resolution_decision.json"], &m))
		mut(m)
		return m
	}())
	d, err := approval.ParseResolutionDecision(raw)
	require.NoError(t, err)
	dd, err := d.Digest()
	require.NoError(t, err)
	w.x.sc.ApprovalNonce = "nonce-resolve-again-0123456789"
	apRaw := w.x.sc.ApprovalFor(dd, w.x.w.Approver, w.x.w.Approver.ID)
	ap, err := approval.ParseApproval(apRaw)
	require.NoError(t, err)
	apd, err := ap.Payload.Digest()
	require.NoError(t, err)
	files := withFile(w.files, "resolution_decision.json", func([]byte) []byte { return raw })
	files["resolution_approval.json"] = apRaw
	return wrmRecord(t, files, true, false, func(m map[string]any) {
		m["resolution_decision_digest"], m["resolution_approval_digest"], m["resolution_evidence_digest"] = dd, apd, d.EvidenceDigest
	})
}

// The write_request and update_state members of a policy file are read strictly: a member of the wrong kind, a missing or empty pin,
// or a value of the wrong type is an error that names what is wrong.
func TestWriteResolutionPolicyPinsAreReadStrictly(t *testing.T) {
	for name, bad := range map[string]string{
		"a binding digest of the create":   `{"write_request":{"create":{"binding_digest":"x"}}}`,
		"an unknown member of the update":  `{"write_request":{"update":{"surprise":"x"}}}`,
		"no id_field":                      `{"update_state":{"projection":{"name":"displayName"}}}`,
		"an empty id_field":                `{"update_state":{"id_field":"","projection":{"name":"displayName"}}}`,
		"no projection":                    `{"update_state":{"id_field":"id"}}`,
		"an empty projection":              `{"update_state":{"id_field":"id","projection":{}}}`,
		"an empty projected path":          `{"update_state":{"id_field":"id","projection":{"":"displayName"}}}`,
		"an empty projected field":         `{"update_state":{"id_field":"id","projection":{"name":""}}}`,
		"a projected field that is no str": `{"update_state":{"id_field":"id","projection":{"name":1}}}`,
	} {
		_, err := m5evidence.ParsePolicy([]byte(bad))
		assert.Error(t, err, name)
	}
	_, err := m5evidence.ParsePolicy([]byte(`{"update_state":[]}`))
	assert.ErrorContains(t, err, "update_state must be an object")
	_, err = m5evidence.ParsePolicy([]byte(`{"update_state":{"id_field":"id","projection":[]}}`))
	assert.ErrorContains(t, err, "update_state.projection must be an object")
	_, err = m5evidence.ParsePolicy([]byte(`{"update_state":{"id_field":"id","projection":{"name":"displayName","":"x"}}}`))
	assert.ErrorContains(t, err, "an empty projection entry")

	p, err := m5evidence.ParsePolicy([]byte(`{"write_request":{"update":{"binding_digest":"b","operation":"o","method":"PUT","path_template":"/p/{resource_id}"}},` +
		`"update_state":{"id_field":"id","projection":{"name":"displayName"}}}`))
	require.NoError(t, err)
	assert.Equal(t, "b", p.WriteRequest.UpdateBindingDigest)
	assert.Equal(t, &m5evidence.UpdateStatePins{IDField: "id", Projection: map[string]string{"name": "displayName"}}, p.UpdateState)
}

// The proof of a package names the retained state the write rests on: the absence for a create, the observation for an update.
func TestWriteResolutionProofNamesTheStateTheWriteRestsOn(t *testing.T) {
	assert.Contains(t, m5evidence.WriteResolutionProof(true, false), [2]string{"absence", "absence.json"})
	assert.NotContains(t, m5evidence.WriteResolutionProof(true, false), [2]string{"observe1", "observe1.json"})
	assert.Contains(t, m5evidence.WriteResolutionProof(false, false), [2]string{"observe1", "observe1.json"})
	assert.NotContains(t, m5evidence.WriteResolutionProof(false, false), [2]string{"absence", "absence.json"})
	assert.Contains(t, m5evidence.WriteResolutionProof(false, true), [2]string{"close_decision", "close_decision.json"})
}

// The record is read strictly, before anything rests on it: its members are those of its group, its kind and write are the package's,
// each member is present, and the digests are of the one form.
func TestAWriteResolutionRecordIsReadStrictly(t *testing.T) {
	files, pol := wrmClosedUpdate(t)
	rec := func(mut func(m map[string]any)) m5evidence.Result {
		return wrmVerify(wrmRecord(t, files, false, true, mut), pol)
	}
	require.True(t, rec(func(map[string]any) {}).Accepted, "positive control: the record re-proven unchanged")

	wrmRefusedAt(t, rec(func(m map[string]any) { m["surprise"] = "x" }), m5evidence.ReasonEvidenceMalformed, "record")
	wrmRefusedAt(t, rec(func(m map[string]any) { m["kind"] = "CICM5Other" }), m5evidence.ReasonEvidenceMalformed, "record")
	wrmRefusedAt(t, rec(func(m map[string]any) { m["write"] = "create" }), m5evidence.ReasonEvidenceMalformed, "record")
	r := rec(func(m map[string]any) { m["write"] = "delete" })
	wrmRefusedAt(t, r, m5evidence.ReasonEvidenceMalformed, "record")
	assert.Contains(t, r.Detail, "those of a update")
	for _, k := range []string{"signed_at", "if_match", "serializer_id", "authorized_at", "close_approval_digest", "closed_at", "state_authz_digest"} {
		wrmRefusedAt(t, rec(func(m map[string]any) { delete(m, k) }), m5evidence.ReasonEvidenceMalformed, "record")
		wrmRefusedAt(t, rec(func(m map[string]any) { m[k] = "" }), m5evidence.ReasonEvidenceMalformed, "record")
	}
	wrmRefusedAt(t, rec(func(m map[string]any) { m["bundle_version"] = "5" }), m5evidence.ReasonEvidenceMalformed, "record")
	wrmRefusedAt(t, rec(func(m map[string]any) { delete(m, "bundle_version") }), m5evidence.ReasonEvidenceMalformed, "record")
	wrmRefusedAt(t, rec(func(m map[string]any) { m["bundle_version"] = 5.5 }), m5evidence.ReasonNumberNotSupported, "record")
	upper := "sha256:" + strings.ToUpper(strings.TrimPrefix(wrmOther, "sha256:"))
	for _, k := range []string{"interaction_digest", "request_authz_digest", "resolution_approval_digest", "resolution_decision_digest", "resolution_evidence_digest"} {
		wrmRefusedAt(t, rec(func(m map[string]any) { m[k] = upper }), m5evidence.ReasonEvidenceMalformed, "record")
	}

	// the same of a create: its write is a create, and its record is the create's
	w := newWrCreate(t)
	cr := wrmVerify(wrmRecord(t, w.files, true, false, func(m map[string]any) { m["write"] = "update" }), w.pol)
	wrmRefusedAt(t, cr, m5evidence.ReasonEvidenceMalformed, "record")
	assert.Contains(t, cr.Detail, "those of a create")
}

// The request: the record names the host's record of it and its authority, the policy pins it whole, the authority is a write grant of
// the pinned operation, and the host's record is of the pinned path, operation and binding.
func TestAWriteResolutionRequestIsTheOnePinned(t *testing.T) {
	files, pol := wrmClosedUpdate(t)

	wrmRefusedAt(t, wrmVerify(wrmRecord(t, files, false, true, func(m map[string]any) { m["interaction_digest"] = wrmOther }), pol), m5evidence.ReasonRequestMismatch, "request")
	wrmRefusedAt(t, wrmVerify(wrmRecord(t, files, false, true, func(m map[string]any) { m["request_authz_digest"] = wrmOther }), pol), m5evidence.ReasonChainGap, "request")

	// the host's record of the request is read whole
	typeErr := wrmJSON(t, files["request_record.json"], func(m map[string]any) { m["seq"] = "one" })
	wrmRefusedAt(t, wrmVerify(wrmFile(t, files, "request_record.json", "", false, true, typeErr), pol), m5evidence.ReasonEvidenceMalformed, "request")
	noDigest := wrmJSON(t, files["request_record.json"], func(m map[string]any) { m["record_version"] = 9 })
	wrmRefusedAt(t, wrmVerify(wrmFile(t, files, "request_record.json", "", false, true, noDigest), pol), m5evidence.ReasonEvidenceMalformed, "request")

	// the authority of the request
	authz := func(mut func(m map[string]any)) m5evidence.Result {
		return wrmVerify(wrmFile(t, files, "request_authz.json", "request_authz_digest", false, true, wrmJSON(t, files["request_authz.json"], mut)), pol)
	}
	require.True(t, authz(func(map[string]any) {}).Accepted, "positive control: the authority re-named unchanged")
	wrmRefusedAt(t, wrmVerify(wrmFile(t, files, "request_authz.json", "request_authz_digest", false, true,
		[]byte(`{"ModuleID":"m","Size":1.5}`)), pol), m5evidence.ReasonNumberNotSupported, "request")
	wrmRefusedAt(t, authz(func(m map[string]any) { delete(m, "ModuleID") }), m5evidence.ReasonEvidenceMalformed, "request")
	wrmRefusedAt(t, authz(func(m map[string]any) { m["HostBoundary"] = "sign" }), m5evidence.ReasonCreateTargetMismatch, "request")
	wrmRefusedAt(t, authz(func(m map[string]any) { m["Operation"] = "another" }), m5evidence.ReasonCreateTargetMismatch, "request")

	// the pins of the update's request
	for name, mut := range map[string]func(p *m5evidence.WriteRequestPins){
		"no operation":     func(p *m5evidence.WriteRequestPins) { p.UpdateOperation = "" },
		"no method":        func(p *m5evidence.WriteRequestPins) { p.UpdateMethod = "" },
		"no path template": func(p *m5evidence.WriteRequestPins) { p.UpdatePathTemplate = "" },
		"no binding":       func(p *m5evidence.WriteRequestPins) { p.UpdateBindingDigest = "" },
	} {
		p := pol
		wp := *pol.WriteRequest
		mut(&wp)
		p.WriteRequest = &wp
		r := wrmVerify(files, p)
		require.Equal(t, m5evidence.ReasonPolicyIncomplete, r.Code, name)
		wrmRefusedAt(t, r, m5evidence.ReasonPolicyIncomplete, "request")
	}
	for name, mut := range map[string]func(p *m5evidence.WriteRequestPins){
		"another path":    func(p *m5evidence.WriteRequestPins) { p.UpdatePathTemplate = "/20160918/vcns/{resource_id}/other" },
		"another binding": func(p *m5evidence.WriteRequestPins) { p.UpdateBindingDigest = wrmOther },
	} {
		p := pol
		wp := *pol.WriteRequest
		mut(&wp)
		p.WriteRequest = &wp
		r := wrmVerify(files, p)
		require.Equal(t, m5evidence.ReasonRequestMismatch, r.Code, name)
		wrmRefusedAt(t, r, m5evidence.ReasonRequestMismatch, "request")
	}
}

// The host's record of the request carries the write link of this Approval and Decision, and the provider's answer.
func TestAWriteResolutionRequestCarriesItsWriteLinkAndAnAnswer(t *testing.T) {
	other := wrmOther
	for name, mut := range map[string]func(r *hostsign.Record){
		"no write link":        func(r *hostsign.Record) { r.Intent.ApprovalDigest, r.Intent.DecisionDigest = nil, nil },
		"another Approval":     func(r *hostsign.Record) { r.Intent.ApprovalDigest = &other },
		"another Decision":     func(r *hostsign.Record) { r.Intent.DecisionDigest = &other },
		"no provider's answer": func(r *hostsign.Record) { r.Status = nil },
	} {
		w := newWrCreateRecord(t, mut)
		r := wrmVerify(w.files, w.pol)
		require.Equal(t, m5evidence.ReasonRequestMismatch, r.Code, "%s: %s", name, r.Detail)
		wrmRefusedAt(t, r, m5evidence.ReasonRequestMismatch, "request")
	}
	w := newWrCreateRecord(t, func(*hostsign.Record) {})
	require.True(t, wrmVerify(w.files, w.pol).Accepted, "positive control: the record unchanged")
}

// The resolution: dated when its Approval holds, of this write and its target, judged under the operator's pins, and named by the record.
func TestAWriteResolutionIsOfThisWriteAndNamedByTheRecord(t *testing.T) {
	files, pol := wrmClosedUpdate(t)
	rec := func(mut func(m map[string]any)) m5evidence.Result {
		return wrmVerify(wrmRecord(t, files, false, true, mut), pol)
	}

	wrmRefusedAt(t, rec(func(m map[string]any) { m["resolved_at"] = "not a time" }), m5evidence.ReasonEvidenceMalformed, "resolution")
	wrmRefusedAt(t, rec(func(m map[string]any) {
		m["resolved_at"], m["closed_at"] = "2026-12-12T13:00:00Z", "2026-12-12T13:00:00Z"
	}),
		approvalid.CodeExpired, "resolution")
	for _, k := range []string{"resolution_approval_digest", "resolution_decision_digest", "resolution_evidence_digest"} {
		wrmRefusedAt(t, rec(func(m map[string]any) { m[k] = wrmOther }), m5evidence.ReasonChainGap, "resolution")
	}

	// a resolution, honestly signed, of another write or target
	w := newWrCreate(t)
	// control: the same resolution signed again passes the resolution check; the ledger resolved the write on the first signature
	wrmRefusedAt(t, wrmVerify(w.resigned(t, func(map[string]any) {}), w.pol), m5evidence.ReasonChainGap, "ledger")
	for name, mut := range map[string]func(m map[string]any){
		"another Approval": func(m map[string]any) { m["uncertain_approval_digest"] = wrmOther },
		"another Decision": func(m map[string]any) { m["uncertain_decision_digest"] = wrmOther },
		"another target":   func(m map[string]any) { m["target"] = "create-synthetic|create@scope-a/another" },
	} {
		r := wrmVerify(w.resigned(t, mut), w.pol)
		require.Equal(t, m5evidence.ReasonClosingMismatch, r.Code, "%s: %s", name, r.Detail)
		wrmRefusedAt(t, r, m5evidence.ReasonClosingMismatch, "resolution")
	}

	// a refusal the operation does not pin decides nothing
	p := w.pol
	p.WriteRequest = &m5evidence.WriteRequestPins{CreateAccepted: []int{201}, CreateRefused: []int{409}}
	wrmRefusedAt(t, wrmVerify(w.files, p), m5evidence.ReasonRequestMismatch, "resolution")
}

// A closing is only of an accepted update, dated after the resolution while its Approval holds, on the state read the record names under
// an external-read grant of the pinned read, with a state judge pinned, and named by the record.
func TestAWriteResolutionClosingIsOfTheStateAfterAnAcceptedUpdate(t *testing.T) {
	files, pol := wrmClosedUpdate(t)
	rec := func(mut func(m map[string]any)) m5evidence.Result {
		return wrmVerify(wrmRecord(t, files, false, true, mut), pol)
	}

	wrmRefusedAt(t, rec(func(m map[string]any) { m["closed_at"] = "not a time" }), m5evidence.ReasonEvidenceMalformed, "closing")
	wrmRefusedAt(t, rec(func(m map[string]any) { m["closed_at"] = "2026-12-12T10:20:00Z" }), m5evidence.ReasonChainGap, "closing")
	wrmRefusedAt(t, rec(func(m map[string]any) { m["closed_at"] = "2026-12-12T12:30:00Z" }), approvalid.CodeExpired, "closing")
	wrmRefusedAt(t, rec(func(m map[string]any) { m["state_authz_digest"] = wrmOther }), m5evidence.ReasonChainGap, "closing")
	wrmRefusedAt(t, rec(func(m map[string]any) { m["state_interaction_digest"] = wrmOther }), m5evidence.ReasonEvidenceMismatch, "closing")
	for _, k := range []string{"close_approval_digest", "close_decision_digest", "close_evidence_digest"} {
		wrmRefusedAt(t, rec(func(m map[string]any) { m[k] = wrmOther }), m5evidence.ReasonChainGap, "closing")
	}

	// the authority of the state read
	var am map[string]map[string]any
	require.NoError(t, json.Unmarshal(files["state_authz.json"], &am))
	require.Len(t, am, 1)
	var sd string
	for k := range am {
		sd = k
	}
	stateAuthz := func(b []byte) m5evidence.Result {
		return wrmVerify(wrmFile(t, files, "state_authz.json", "state_authz_digest", false, true, b), pol)
	}
	grant := func(mut func(g map[string]any)) []byte {
		g := map[string]any{}
		for k, v := range am[sd] {
			g[k] = v
		}
		mut(g)
		return js(t, map[string]any{sd: g})
	}
	require.True(t, stateAuthz(grant(func(map[string]any) {})).Accepted, "positive control: the authority re-named unchanged")
	wrmRefusedAt(t, stateAuthz([]byte(`{"x":1.5}`)), m5evidence.ReasonNumberNotSupported, "closing")
	wrmRefusedAt(t, stateAuthz(js(t, map[string]any{sd: am[sd], wrmOther: am[sd]})), m5evidence.ReasonCreateTargetMismatch, "closing")
	wrmRefusedAt(t, stateAuthz(grant(func(g map[string]any) { g["Effect"] = "external-write" })), m5evidence.ReasonCreateTargetMismatch, "closing")
	wrmRefusedAt(t, stateAuthz(grant(func(g map[string]any) { g["HostBoundary"] = "sign" })), m5evidence.ReasonCreateTargetMismatch, "closing")
	wrmRefusedAt(t, stateAuthz(grant(func(g map[string]any) { g["Operation"] = "another" })), m5evidence.ReasonCreateTargetMismatch, "closing")

	// the state judge the operator pins
	for name, mut := range map[string]func(p *m5evidence.Policy){
		"no update_state":  func(p *m5evidence.Policy) { p.UpdateState = nil },
		"no read judge":    func(p *m5evidence.Policy) { p.Judge = nil },
		"no create target": func(p *m5evidence.Policy) { p.Create = nil },
	} {
		p := pol
		mut(&p)
		r := wrmVerify(files, p)
		require.Equal(t, m5evidence.ReasonEvidenceNotJudged, r.Code, "%s: %s", name, r.Detail)
		wrmRefusedAt(t, r, m5evidence.ReasonEvidenceNotJudged, "closing")
	}

	// a create has no state to close
	w := newWrCreate(t)
	cf := withFile(w.files, "close_decision.json", func([]byte) []byte { return []byte(`{}`) })
	cf["close_approval.json"], cf["state.bin"], cf["state_authz.json"] = []byte(`{}`), []byte(`{}`), []byte(`{}`)
	cf = wrmRecord(t, cf, true, true, func(m map[string]any) {
		for _, k := range []string{"close_approval_digest", "close_decision_digest", "close_evidence_digest", "state_interaction_digest", "state_authz_digest"} {
			m[k] = wrmOther
		}
		m["closed_at"] = m["resolved_at"]
	})
	wrmRefusedAt(t, wrmVerify(cf, w.pol), m5evidence.ReasonWriteHeldNotClosed, "closing")
}

// The ledger holds, for this Approval, exactly the reservation of this write, its UNCERTAIN entry, the resolution on what was verified,
// and the release on the verified closing.
func TestAWriteResolutionLedgerHoldsExactlyWhatWasVerified(t *testing.T) {
	files, pol := wrmClosedUpdate(t)
	lines := wrmLedgerLines(files)
	require.Len(t, lines, 6)
	require.True(t, wrmVerify(wrmLedger(t, files, lines), pol).Accepted, "positive control: the ledger re-chained unchanged")
	const upd = `"RESERVED","approval_digest":"sha256:70e0712e`

	wrmRefusedAt(t, wrmVerify(withFile(files, "ledger.log", func([]byte) []byte { return []byte("") }), pol), approvalid.CodeLedgerCorrupt, "ledger")
	wrmRefusedAt(t, wrmVerify(wrmLedger(t, files, lines[:3]), pol), m5evidence.ReasonChainGap, "ledger")
	wrmRefusedAt(t, wrmVerify(wrmLedger(t, files, lines[:4]), pol), m5evidence.ReasonChainGap, "ledger")
	completed := strings.Replace(lines[3], `"state":"UNCERTAIN"`, `"state":"COMPLETED"`, 1)
	wrmRefusedAt(t, wrmVerify(wrmLedger(t, files, append(append([]string{}, lines[:3]...), completed)), pol), m5evidence.ReasonChainGap, "ledger")

	for name, edit := range map[string]func(l []string){
		"another Decision reserved": func(l []string) { flipDigest(t, l, upd, "decision_digest") },
		"another target reserved":   func(l []string) { swapIn(t, l, upd, `"target":"update_vcn|`, `"target":"update_vcn|x`) },
		"a delete reserved": func(l []string) {
			swapIn(t, l, upd, `"object":"obj|`, `"deletes":true,"logical":"prod-vcn","object":"obj|`)
		},
		"another object reserved":  func(l []string) { swapIn(t, l, upd, `"object":"obj|`, `"object":"obj|x`) },
		"another evidence":         func(l []string) { flipDigest(t, l, `"RESOLVED"`, "evidence_digest") },
		"another resolution":       func(l []string) { flipDigest(t, l, `"RESOLVED"`, "resolution_digest") },
		"another resolver":         func(l []string) { flipDigest(t, l, `"RESOLVED"`, "resolver_approval_digest") },
		"another closing evidence": func(l []string) { flipDigest(t, l, `"RELEASED"`, "evidence_digest") },
		"another closing":          func(l []string) { flipDigest(t, l, `"RELEASED"`, "resolution_digest") },
		"another closing approval": func(l []string) { flipDigest(t, l, `"RELEASED"`, "resolver_approval_digest") },
	} {
		r := wrmVerify(rechain(t, files, edit), pol)
		require.Equal(t, m5evidence.ReasonChainGap, r.Code, "%s: %s", name, r.Detail)
		wrmRefusedAt(t, r, m5evidence.ReasonChainGap, "ledger")
	}

	// a create: reserved as one, and resolved on the verified outcome
	w := newWrCreate(t)
	require.True(t, wrmVerify(rechain(t, w.files, func([]string) {}), w.pol).Accepted, "positive control: the create's ledger re-chained")
	wrmRefusedAt(t, wrmVerify(rechain(t, w.files, func(l []string) { swapIn(t, l, `"RESERVED"`, `,"creates":true`, ``) }), w.pol), m5evidence.ReasonChainGap, "ledger")
	wrmRefusedAt(t, wrmVerify(rechain(t, w.files, func(l []string) {
		swapIn(t, l, `"RESOLVED"`, `"outcome":"NOT_EFFECTED"`, `"outcome":"EFFECTED"`)
	}), w.pol), m5evidence.ReasonChainGap, "ledger")
}

// An accepted update without a closing verifies as HELD; with the closing it is not held, and no other kind of package is.
func TestAnAcceptedUpdateWithoutItsClosingIsHeld(t *testing.T) {
	files, pol := wrmClosedUpdate(t)
	res, closed := m5evidence.VerifyFacts(m5evidence.KindWriteResolution, fstest.MapFS(toMapFS(files)), pol)
	require.True(t, res.Accepted)
	assert.False(t, closed.WriteResolutionHeld())

	held := map[string][]byte{}
	for k, v := range files {
		held[k] = v
	}
	for _, k := range []string{"close_decision.json", "close_approval.json", "state.bin", "state_authz.json"} {
		delete(held, k)
	}
	held = wrmRecord(t, held, false, false, func(m map[string]any) {
		for _, k := range []string{"close_approval_digest", "close_decision_digest", "close_evidence_digest", "closed_at", "state_interaction_digest", "state_authz_digest"} {
			delete(m, k)
		}
	})
	held = wrmLedger(t, held, wrmLedgerLines(files)[:5])
	res, facts := m5evidence.VerifyFacts(m5evidence.KindWriteResolution, fstest.MapFS(toMapFS(held)), pol)
	require.True(t, res.Accepted, "%s %s", res.Code, res.Detail)
	assert.Equal(t, "EFFECTED", facts.Outcome)
	assert.True(t, facts.Held)
	assert.True(t, facts.WriteResolutionHeld())
	assert.False(t, (&m5evidence.Facts{Kind: m5evidence.KindDelete, Held: true}).WriteResolutionHeld(), "only a write-resolution package is held so")
}
