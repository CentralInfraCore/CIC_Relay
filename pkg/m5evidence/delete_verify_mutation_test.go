package m5evidence_test

// delete_verify_mutation_test.go holds the delete package to each rule of the verifier on its own: every case departs from a package the
// real controller made in exactly the one condition the rule is about, and names the refusal (its code, and where the code alone does
// not say it, the check that refused) that the rule gives. Where the departure needs a signed statement the run did not make (a closing
// over other evidence, a resolution of other content), the world's approver signs it, and the record, the ledger and the proof chain are
// made to name it, so that nothing but the rule under test is broken.

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/resolutionjudge"
)

// refusedAt requires a refusal with the code, given by the check named.
func refusedAt(t *testing.T, r m5evidence.Result, code, check string) {
	t.Helper()
	refused(t, r, code)
	assert.Equal(t, check, lastCheckAfter(r), "%s: %s", r.Code, r.Detail)
}

// setMembers changes members of a JSON file of the package; a nil value removes one.
func setMembers(t *testing.T, files map[string][]byte, name string, kv map[string]any) {
	t.Helper()
	for k, v := range kv {
		files[name] = setMember(t, k, v)(files[name])
	}
}

// reproveResolved makes the proof chain of a resolved delete package consistent again.
func reproveResolved(t *testing.T, files map[string][]byte) {
	files["proof.json"] = proof(t, files, [][2]string{{"observe1", "observe1.json"}, {"decision", "decision.json"}, {"approval", "approval.json"},
		{"request_record", "request_record.json"}, {"record", "record.json"}, {"resolution_decision", "resolution_decision.json"},
		{"resolution_approval", "resolution_approval.json"}, {"resolution_evidence", "resolution_evidence.json"}, {"absence", "absence.bin"},
		{"read_authz", "read_authz.json"}, {"close_decision", "close_decision.json"}, {"close_approval", "close_approval.json"}})
}

// relinkLedger rewrites the ledger as the list of entries edit returns, numbered and chained again: a ledger written so, entry by entry.
func relinkLedger(t *testing.T, files map[string][]byte, edit func([]map[string]any) []map[string]any) {
	t.Helper()
	var lines []map[string]any
	for _, line := range splitLines(files["ledger.log"]) {
		var m map[string]any
		require.NoError(t, json.Unmarshal(line, &m))
		lines = append(lines, m)
	}
	lines = edit(lines)
	prev := "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	var buf []byte
	for i, m := range lines {
		m["seq"], m["prev_digest"] = i+1, prev
		b := js(t, m)
		buf = append(append(buf, b...), '\n')
		prev = hexOf(b)
	}
	files["ledger.log"] = buf
	files["ledger.highwater"] = js(t, map[string]any{"seq": len(lines), "head_digest": prev})
}

// approvalOf is the digest of the delete's Approval the record of the package names.
func approvalOf(t *testing.T, files map[string][]byte) string {
	var m map[string]any
	require.NoError(t, json.Unmarshal(files["record.json"], &m))
	return m["approval_digest"].(string)
}

// signed signs the Decision m with the world's approver and returns its bytes, the Approval and the digests of both.
func (d *deleteWorld) signed(m map[string]any, nonce string, digest func([]byte) (string, error)) (raw, ap []byte, decDigest, apDigest string) {
	t := d.t
	raw = synthetic.Bytes(t, m)
	decDigest, err := digest(raw)
	require.NoError(t, err)
	d.sc.ApprovalNonce = nonce
	ap = d.sc.ApprovalFor(decDigest, d.w.Approver, d.w.Approver.ID)
	pa, err := approval.ParseApproval(ap)
	require.NoError(t, err)
	apDigest, err = pa.Payload.Digest()
	require.NoError(t, err)
	return raw, ap, decDigest, apDigest
}

// reclose replaces the closing of a package by one over the absence evidence ev, signed by the world's approver; the record and the
// ledger's release name it, and the proof chain is made consistent.
func (d *deleteWorld) reclose(files map[string][]byte, ev []byte) {
	t := d.t
	var cm map[string]any
	require.NoError(t, json.Unmarshal(files["close_decision.json"], &cm))
	cm["evidence_digest"] = hexOf(ev)
	raw, ap, cd, apd := d.signed(cm, "nonce-reclose-0123456789", func(b []byte) (string, error) {
		p, err := approval.ParseAbsenceClose(b)
		if err != nil {
			return "", err
		}
		return p.Digest()
	})
	files["close_decision.json"], files["close_approval.json"], files["absence.bin"] = raw, ap, ev
	setMembers(t, files, "record.json", map[string]any{"close_approval_digest": apd, "close_decision_digest": cd, "evidence_digest": hexOf(ev)})
	del := approvalOf(t, files)
	rechainEntries(t, files, func(state string, m map[string]any) {
		if m["approval_digest"] == del && state == "RELEASED" {
			m["evidence_digest"], m["resolution_digest"], m["resolver_approval_digest"] = hexOf(ev), cd, apd
		}
	})
	reprove(t, files)
}

// reresolve replaces the resolution of a resolved package by one signed by the world's approver, over the evidence ev (nil keeps the
// retained one) and changed by mut; the record and the ledger's RESOLVED entry name it, and the proof chain is made consistent.
func (d *deleteWorld) reresolve(files map[string][]byte, ev []byte, mut func(map[string]any)) {
	t := d.t
	if ev != nil {
		files["resolution_evidence.json"] = ev
	}
	var rm map[string]any
	require.NoError(t, json.Unmarshal(files["resolution_decision.json"], &rm))
	rm["evidence_digest"] = hexOf(files["resolution_evidence.json"])
	if mut != nil {
		mut(rm)
	}
	raw, ap, rd, apd := d.signed(rm, "nonce-reresolve-0123456789", func(b []byte) (string, error) {
		p, err := approval.ParseResolutionDecision(b)
		if err != nil {
			return "", err
		}
		return p.Digest()
	})
	files["resolution_decision.json"], files["resolution_approval.json"] = raw, ap
	setMembers(t, files, "record.json", map[string]any{"resolution_approval_digest": apd, "resolution_decision_digest": rd, "resolution_evidence_digest": rm["evidence_digest"]})
	del := approvalOf(t, files)
	rechainEntries(t, files, func(state string, m map[string]any) {
		if m["approval_digest"] == del && state == "RESOLVED" {
			m["evidence_digest"], m["resolution_digest"], m["resolver_approval_digest"] = rm["evidence_digest"], rd, apd
		}
	})
	reproveResolved(t, files)
}

// resolvedGood is the package of an UNCERTAIN delete resolved as accepted and closed, and its world.
func resolvedGood(t *testing.T) (*deleteWorld, map[string][]byte) {
	d := newDeleteWorld(t)
	d.uncertain = true
	files, _ := d.good()
	require.True(t, m5evidence.VerifyDelete(mapFS(files), d.policy()).Accepted)
	return d, files
}

// The delete pins and the absence judge of a policy file are read member by member, and an absence judge is refused unless it names its
// id and state members and the terminal states.
func TestTheDeleteAndAbsencePinsOfAPolicyFile(t *testing.T) {
	p, err := m5evidence.ParsePolicy([]byte(`{"delete_target":{"operation":"d","path_template":"/x/{resource_id}","binding_digest":"b","absence_operation":"list",
		"effects":["boot_volume","vnic"],"dependents_path":"dep"},
		"absence_judge":{"id_field":"id","state_field":"state","terminal_states":["GONE"],"progress_states":["GOING","LEAVING"]}}`))
	require.NoError(t, err)
	require.NotNil(t, p.Delete)
	assert.Equal(t, "d", p.Delete.Operation)
	assert.Equal(t, "/x/{resource_id}", p.Delete.PathTemplate)
	assert.Equal(t, "b", p.Delete.BindingDigest)
	assert.Equal(t, "list", p.Delete.AbsenceOperation)
	assert.Equal(t, []string{"boot_volume", "vnic"}, p.Delete.Effects)
	assert.Equal(t, "dep", p.Delete.DependentsPath)
	require.NotNil(t, p.Absence)
	assert.Equal(t, "id", p.Absence.IDField)
	assert.Equal(t, "state", p.Absence.StateField)
	assert.Equal(t, []string{"GOING", "LEAVING"}, p.Absence.ProgressStates)

	for name, bad := range map[string]string{
		"no id_field":        `{"absence_judge":{"state_field":"s","terminal_states":["T"]}}`,
		"no state_field":     `{"absence_judge":{"id_field":"i","terminal_states":["T"]}}`,
		"no terminal_states": `{"absence_judge":{"id_field":"i","state_field":"s"}}`,
	} {
		_, err := m5evidence.ParsePolicy([]byte(bad))
		assert.ErrorContains(t, err, "absence_judge needs id_field, state_field and terminal_states", name)
	}
	_, err = m5evidence.ParsePolicy([]byte(`{"absence_judge":["id"]}`))
	assert.ErrorContains(t, err, "absence_judge must be an object")
}

// A delete target is complete only with the answers that accept the delete pinned.
func TestADeleteTargetWithoutAcceptedAnswersIsIncomplete(t *testing.T) {
	d := newDeleteWorld(t)
	files, _ := d.good()
	p := d.policy()
	dp := *p.Delete
	dp.AcceptedStatuses = nil
	p.Delete = &dp
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), p), m5evidence.ReasonPolicyIncomplete, "delete-gates")
}

// The delete record is parsed strictly: its shape is refused at the record check, before any claim it makes is compared.
func TestTheDeleteRecordIsParsedStrictly(t *testing.T) {
	d := newDeleteWorld(t)
	good, _ := d.good()
	for name, tc := range map[string]struct {
		kv   map[string]any
		code string
	}{
		"a member of a resolved delete":         {map[string]any{"resolved_at": "2026-12-12T10:30:00Z"}, m5evidence.ReasonEvidenceMalformed},
		"an unknown member":                     {map[string]any{"surprise": "x"}, m5evidence.ReasonEvidenceMalformed},
		"another kind":                          {map[string]any{"kind": "CICM5RecordV0"}, m5evidence.ReasonEvidenceMalformed},
		"no signed_at":                          {map[string]any{"signed_at": nil}, m5evidence.ReasonEvidenceMalformed},
		"an empty signed_at":                    {map[string]any{"signed_at": ""}, m5evidence.ReasonEvidenceMalformed},
		"a bundle_version that is no number":    {map[string]any{"bundle_version": "5"}, m5evidence.ReasonEvidenceMalformed},
		"an interaction digest of another form": {map[string]any{"interaction_digest": "sha256:ABC"}, m5evidence.ReasonEvidenceMalformed},
	} {
		files := copyFiles(good)
		setMembers(t, files, "record.json", tc.kv)
		reprove(t, files)
		t.Run(name, func(t *testing.T) { refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), tc.code, "record") })
	}
	// a number outside the numeric profile is named as such
	files := copyFiles(good)
	setMembers(t, files, "record.json", map[string]any{"bundle_version": 5.5})
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), m5evidence.ReasonNumberNotSupported, "record")

	// the record of a resolved delete must carry the members of its resolution
	dr, rgood := resolvedGood(t)
	files = copyFiles(rgood)
	setMembers(t, files, "record.json", map[string]any{"resolution_evidence_digest": nil})
	reproveResolved(t, files)
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), dr.policy()), m5evidence.ReasonEvidenceMalformed, "record")
}

// The observation the Decision binds is the retained one, read strictly, and the policy's paths are read in it as pinned.
func TestTheDeleteGatesReadTheRetainedObservation(t *testing.T) {
	d := newDeleteWorld(t)
	good, _ := d.good()
	// an observation that is no evidence document
	files := copyFiles(good)
	files["observe1.json"] = []byte(`[]`)
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), m5evidence.ReasonEvidenceMalformed, "delete-gates")
	// the same observed state under another etag is not the observation the Decision binds
	files = copyFiles(good)
	setMembers(t, files, "observe1.json", map[string]any{"etag": "etag-other"})
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), "OBSERVE_DIGEST_UNBOUND", "delete-gates")

	pol := func(mut func(*m5evidence.Policy)) m5evidence.Policy {
		p := d.policy()
		cp, dp := *p.Create, *p.Delete
		p.Create, p.Delete = &cp, &dp
		mut(&p)
		return p
	}
	// the scope read at a path that holds another value
	refusedAt(t, m5evidence.VerifyDelete(mapFS(good), pol(func(p *m5evidence.Policy) { p.Create.ScopePath = "opts.name" })), m5evidence.ReasonScopeMismatch, "delete-gates")
	// the marker read at a path that holds another value
	refusedAt(t, m5evidence.VerifyDelete(mapFS(good), pol(func(p *m5evidence.Policy) { p.Create.CorrelationPath = "opts.name" })), m5evidence.ReasonBindingNotProven, "delete-gates")
	// a dependents path the observation does not hold shows no dependents
	r := m5evidence.VerifyDelete(mapFS(good), pol(func(p *m5evidence.Policy) { p.Delete.DependentsPath = "opts.children" }))
	assert.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)

	// a null list of dependents is no dependent
	dn := newDeleteWorld(t)
	dn.dependentsPin = ""
	rn := dn.run([]string{`[]`}, []int{delSeqReq + 1}, true, func(_ map[string]any, obs map[string]any) { obs["dependents"] = nil })
	r = m5evidence.VerifyDelete(mapFS(dn.files(rn)), dn.policy())
	assert.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
}

// signed_at is required exactly when the policy says so, and then in its closed form.
func TestTheRecordsSignedAtIsHeldToThePolicy(t *testing.T) {
	d := newDeleteWorld(t)
	good, _ := d.good()
	strict := d.policy()
	strict.RecordSignedAt = true
	r := m5evidence.VerifyDelete(mapFS(good), strict)
	assert.True(t, r.Accepted, "a well-formed signed_at: %s %s", r.Code, r.Detail)

	files := copyFiles(good)
	setMembers(t, files, "record.json", map[string]any{"signed_at": "12 Dec 2026"})
	reprove(t, files)
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), strict), m5evidence.ReasonSignedAtMissing, "record-claims")
	r = m5evidence.VerifyDelete(mapFS(files), d.policy())
	assert.True(t, r.Accepted, "the policy does not require it: %s %s", r.Code, r.Detail)
}

// A request record that departs from the delete the host derives is refused by the request check itself.
func TestTheRequestRecordIsRefusedByTheRequestCheck(t *testing.T) {
	other := hexOf([]byte("other"))
	for name, mut := range map[string]func(map[string]any){
		"another method":   func(m map[string]any) { m["method"] = "PUT" },
		"not allowed":      func(m map[string]any) { m["decision"] = "denied" },
		"another path":     func(m map[string]any) { m["path_sha256"] = other },
		"a body":           func(m map[string]any) { m["request_body_sha256"] = other },
		"another object":   func(m map[string]any) { m["intent"].(map[string]any)["resource_id"] = "thing-9" },
		"another Approval": func(m map[string]any) { m["intent"].(map[string]any)["approval_digest"] = other },
	} {
		d := newDeleteWorld(t)
		good, _ := d.good()
		files := copyFiles(good)
		var m map[string]any
		require.NoError(t, json.Unmarshal(files["request_record.json"], &m))
		mut(m)
		files["request_record.json"] = js(t, m)
		// the record names the changed request record: only the departure itself is left to refuse
		files["record.json"] = setMember(t, "interaction_digest", interactionOf(t, files["request_record.json"]))(files["record.json"])
		reprove(t, files)
		t.Run(name, func(t *testing.T) {
			refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), m5evidence.ReasonRequestMismatch, "request")
		})
	}

	d := newDeleteWorld(t)
	good, _ := d.good()
	// the record names another interaction than the retained one
	files := copyFiles(good)
	setMembers(t, files, "record.json", map[string]any{"interaction_digest": hexOf([]byte("another interaction"))})
	reprove(t, files)
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), m5evidence.ReasonRequestMismatch, "request")
	// a request record that is not of the host's record shape
	files = copyFiles(good)
	setMembers(t, files, "request_record.json", map[string]any{"seq": "5"})
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), m5evidence.ReasonEvidenceMalformed, "request")
	// a request record with half a write link has no digest
	files = copyFiles(good)
	var m map[string]any
	require.NoError(t, json.Unmarshal(files["request_record.json"], &m))
	delete(m["intent"].(map[string]any), "decision_digest")
	files["request_record.json"] = js(t, m)
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), m5evidence.ReasonEvidenceMalformed, "request")
}

// interactionOf is the digest of the host's record in raw.
func interactionOf(t *testing.T, raw []byte) string {
	var rec hostsign.Record
	require.NoError(t, json.Unmarshal(raw, &rec))
	dg, err := hostsign.RecordDigest(rec)
	require.NoError(t, err)
	return dg
}

// The provider's retained answer is read strictly.
func TestTheRetainedAnswerOfADeleteIsReadStrictly(t *testing.T) {
	d := newDeleteWorld(t)
	good, _ := d.good()
	for name, tc := range map[string]struct {
		kv   map[string]any
		code string
	}{
		"another kind":                 {map[string]any{"kind": "CICM5Other"}, m5evidence.ReasonEvidenceMalformed},
		"a member more":                {map[string]any{"surprise": "x"}, m5evidence.ReasonEvidenceMalformed},
		"a status that is no number":   {map[string]any{"status": "202"}, m5evidence.ReasonEvidenceMalformed},
		"a status outside the profile": {map[string]any{"status": 202.5}, m5evidence.ReasonNumberNotSupported},
		"an empty date":                {map[string]any{"date": ""}, m5evidence.ReasonEvidenceNotRetained},
	} {
		files := copyFiles(good)
		setMembers(t, files, "execute_result.json", tc.kv)
		t.Run(name, func(t *testing.T) {
			refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), tc.code, "execution")
		})
	}
	// a resolved delete's answer is the host's record of the request: its facts carry that status
	dr, rgood := resolvedGood(t)
	res, f := m5evidence.VerifyFacts(m5evidence.KindDelete, mapFS(rgood), dr.policy())
	require.True(t, res.Accepted)
	assert.Equal(t, 202, f.Status)
}

// A package of a delete that was not resolved carries no file of a resolution.
func TestAnUnresolvedDeleteCarriesNoResolution(t *testing.T) {
	d := newDeleteWorld(t)
	good, _ := d.good()
	for _, name := range []string{"resolution_approval.json", "resolution_evidence.json"} {
		files := copyFiles(good)
		files[name] = good["approval.json"]
		refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), m5evidence.ReasonEvidenceMalformed, "resolution")
	}
}

// The resolution of an UNCERTAIN delete is verified as a statement of its own, about this delete, on the host's record of this request.
func TestTheResolutionOfADeleteIsHeldToThisDelete(t *testing.T) {
	d, good := resolvedGood(t)
	pol := d.policy()
	// the time of the resolution is in the closed form
	files := copyFiles(good)
	setMembers(t, files, "record.json", map[string]any{"resolved_at": "2026-12-12 10:30"})
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), pol), m5evidence.ReasonEvidenceMalformed, "resolution")
	// an Approval of another Decision is refused with the code the approval chain gives
	files = copyFiles(good)
	files["resolution_approval.json"] = good["close_approval.json"]
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), pol), "DECISION_MISMATCH", "resolution")

	for name, mut := range map[string]func(map[string]any){
		"another uncertain Approval": func(m map[string]any) { m["uncertain_approval_digest"] = hexOf([]byte("x")) },
		"another uncertain Decision": func(m map[string]any) { m["uncertain_decision_digest"] = hexOf([]byte("x")) },
		"another target":             func(m map[string]any) { m["target"] = delOp + "|delete@" + e2eScope + "/" + e2eName + "/thing-9" },
		"the other outcome":          func(m map[string]any) { m["outcome"] = "NOT_EFFECTED" },
	} {
		files := copyFiles(good)
		d.reresolve(files, nil, mut)
		t.Run(name, func(t *testing.T) {
			refusedAt(t, m5evidence.VerifyDelete(mapFS(files), pol), m5evidence.ReasonClosingMismatch, "resolution")
		})
	}
	// positive control: a resolution re-signed with the same content verifies
	files = copyFiles(good)
	d.reresolve(files, nil, nil)
	r := m5evidence.VerifyDelete(mapFS(files), pol)
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)

	// evidence of another request, named by the resolution, is not the retained host record of this one
	var rec map[string]any
	require.NoError(t, json.Unmarshal(good["request_record.json"], &rec))
	rec["interaction_id"] = "i-another"
	ev := js(t, map[string]any{"kind": resolutionjudge.DeleteRequestKind, "interaction": rec})
	files = copyFiles(good)
	d.reresolve(files, ev, nil)
	r = m5evidence.VerifyDelete(mapFS(files), pol)
	refusedAt(t, r, m5evidence.ReasonRequestMismatch, "resolution")
	assert.Contains(t, r.Detail, "is not the retained host record of the request")

	// the closing is not dated before the resolution it rests on
	files = copyFiles(good)
	setMembers(t, files, "record.json", map[string]any{"resolved_at": "2026-12-12T10:45:00Z"})
	reproveResolved(t, files)
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), pol), m5evidence.ReasonChainGap, "resolution")
	// the record names the verified resolution
	files = copyFiles(good)
	setMembers(t, files, "record.json", map[string]any{"resolution_approval_digest": hexOf([]byte("x"))})
	reproveResolved(t, files)
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), pol), m5evidence.ReasonChainGap, "resolution")
}

// The closing is verified as a signed statement of its own and named by the record.
func TestTheClosingOfADeleteIsVerifiedAndNamed(t *testing.T) {
	d := newDeleteWorld(t)
	good, _ := d.good()
	files := copyFiles(good)
	setMembers(t, files, "record.json", map[string]any{"closed_at": "2026-12-12 10:30"})
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), m5evidence.ReasonEvidenceMalformed, "closing")
	files = copyFiles(good)
	files["close_approval.json"] = good["approval.json"]
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), "DECISION_MISMATCH", "closing")
	files = copyFiles(good)
	setMembers(t, files, "record.json", map[string]any{"close_approval_digest": hexOf([]byte("x"))})
	reprove(t, files)
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), m5evidence.ReasonChainGap, "closing")
}

// The absence evidence and the authority of its reads are read strictly, also when a signed closing names them.
func TestTheAbsenceEvidenceAndItsAuthorityAreReadStrictly(t *testing.T) {
	d := newDeleteWorld(t)
	good, _ := d.good()
	// positive control: a closing re-signed over the same evidence verifies
	files := copyFiles(good)
	d.reclose(files, good["absence.bin"])
	r := m5evidence.VerifyDelete(mapFS(files), d.policy())
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
	// a closing over evidence that is no absence document
	files = copyFiles(good)
	d.reclose(files, []byte(`{"kind":"CICOther"}`))
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), m5evidence.ReasonAbsenceNotShown, "absence")

	var grants map[string]any
	require.NoError(t, json.Unmarshal(good["read_authz.json"], &grants))
	require.Len(t, grants, 1)
	var only any
	for _, g := range grants {
		only = g
	}
	for name, tc := range map[string]struct {
		authz  []byte
		code   string
		detail string
	}{
		"a number outside the profile": {[]byte(`{"n":1.5}`), m5evidence.ReasonNumberNotSupported, ""},
		"no grant for the read":        {[]byte(`{}`), m5evidence.ReasonEvidenceMalformed, "not a module grant"},
		"a grant for no read": {func() []byte {
			m := map[string]any{hexOf([]byte("no read")): only}
			for k, v := range grants {
				m[k] = v
			}
			return js(t, m)
		}(), m5evidence.ReasonEvidenceMalformed, "holds 2 grants for 1 distinct observations"},
	} {
		files := copyFiles(good)
		files["read_authz.json"] = tc.authz
		reprove(t, files)
		t.Run(name, func(t *testing.T) {
			r := m5evidence.VerifyDelete(mapFS(files), d.policy())
			refusedAt(t, r, tc.code, "absence")
			assert.Contains(t, r.Detail, tc.detail)
		})
	}
}

// The ledger holds the delete as the verifier reads it: a corrupt ledger is named so, and a ledger that holds the delete in other states
// or under another create is refused even when its chain is consistent.
func TestTheLedgerHoldsTheDeleteInItsStates(t *testing.T) {
	d := newDeleteWorld(t)
	good, _ := d.good()
	ap := approvalOf(t, good)
	files := copyFiles(good)
	files["ledger.log"] = append([]byte("x"), files["ledger.log"]...)
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), "LEDGER_CORRUPT", "ledger")

	// accepted, never released: the ledger ends with the reservation
	files = copyFiles(good)
	relinkLedger(t, files, func(l []map[string]any) []map[string]any {
		var out []map[string]any
		for _, m := range l {
			if m["approval_digest"] == ap && m["state"] != "RESERVED" {
				continue
			}
			out = append(out, m)
		}
		return out
	})
	r := m5evidence.VerifyDelete(mapFS(files), d.policy())
	refusedAt(t, r, m5evidence.ReasonChainGap, "ledger")
	assert.Contains(t, r.Detail, "does not hold the reserved and the accepted entries")

	// the reservation names another Decision
	files = copyFiles(good)
	rechainEntries(t, files, func(state string, m map[string]any) {
		if m["approval_digest"] == ap && state == "RESERVED" {
			m["decision_digest"] = hexOf([]byte("another Decision"))
		}
	})
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), m5evidence.ReasonChainGap, "ledger")

	// the create the Decision names reserved another logical target than the one it occupied
	creator := d.marker
	files = copyFiles(good)
	rechainEntries(t, files, func(state string, m map[string]any) {
		if m["approval_digest"] == creator && state == "RESERVED" {
			m["target"] = "create-synthetic|create@" + e2eScope + "/elsewhere"
		}
	})
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), m5evidence.ReasonBindingNotProven, "ledger")

	// another create, bound to another object, is no concern of this delete
	files = copyFiles(good)
	relinkLedger(t, files, func(l []map[string]any) []map[string]any {
		x, y, tg := hexOf([]byte("another create")), hexOf([]byte("its Decision")), "create-synthetic|create@"+e2eScope+"/second"
		other := []map[string]any{
			{"state": "RESERVED", "approval_digest": x, "decision_digest": y, "target": tg, "creates": true},
			{"state": "COMPLETED", "approval_digest": x, "decision_digest": y, "target": tg, "status": 201, "etag": "e", "opc_request_id": "o"},
			{"state": "BOUND", "approval_digest": x, "decision_digest": y, "target": tg, "object": "obj|thing-2", "evidence_digest": hexOf([]byte("bind"))},
		}
		return append(append(append([]map[string]any{}, l[:2]...), other...), l[2:]...)
	})
	r = m5evidence.VerifyDelete(mapFS(files), d.policy())
	assert.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)

	// the create the Decision names, bound to the object deleted, is the binding the delete rests on
	files = copyFiles(good)
	relinkLedger(t, files, func(l []map[string]any) []map[string]any {
		bound := map[string]any{"state": "BOUND", "approval_digest": l[1]["approval_digest"], "decision_digest": l[1]["decision_digest"], "target": l[1]["target"],
			"object": "obj|" + delRes, "evidence_digest": hexOf([]byte("bind"))}
		return append(append(append([]map[string]any{}, l[:2]...), bound), l[2:]...)
	})
	r = m5evidence.VerifyDelete(mapFS(files), d.policy())
	assert.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)

	// another create that reserved the logical target and was refused is not the create the Decision names, which reserved elsewhere
	files = copyFiles(good)
	relinkLedger(t, files, func(l []map[string]any) []map[string]any {
		x, y := hexOf([]byte("a refused create")), hexOf([]byte("its Decision"))
		refusedCreate := []map[string]any{
			{"state": "RESERVED", "approval_digest": x, "decision_digest": y, "target": l[1]["target"], "creates": true},
			{"state": "REFUSED", "approval_digest": x, "decision_digest": y, "target": l[1]["target"], "reason": "REFUSED_BY_PROVIDER", "evidence_digest": hexOf([]byte("refusal"))},
		}
		l[0]["target"] = "create-synthetic|create@" + e2eScope + "/elsewhere"
		return append(refusedCreate, l...)
	})
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), m5evidence.ReasonBindingNotProven, "ledger")
}

// The ledger of a resolved delete holds its reservation, its uncertainty and its resolution; and a package of a delete that was answered
// directly is refused on a ledger that holds the delete as UNCERTAIN.
func TestTheLedgerHoldsAResolvedDeleteInItsStates(t *testing.T) {
	d, good := resolvedGood(t)
	ap := approvalOf(t, good)
	// uncertain, never resolved
	files := copyFiles(good)
	relinkLedger(t, files, func(l []map[string]any) []map[string]any {
		var out []map[string]any
		for _, m := range l {
			if m["approval_digest"] == ap && (m["state"] == "RESOLVED" || m["state"] == "RELEASED") {
				continue
			}
			out = append(out, m)
		}
		return out
	})
	r := m5evidence.VerifyDelete(mapFS(files), d.policy())
	refusedAt(t, r, m5evidence.ReasonChainGap, "ledger")
	assert.Contains(t, r.Detail, "does not hold the reserved, uncertain and resolved entries")

	// the same delete presented as answered directly: the retained answer is the host's record's, the resolution is gone
	files = copyFiles(good)
	for _, n := range []string{"resolution_decision.json", "resolution_approval.json", "resolution_evidence.json"} {
		delete(files, n)
	}
	setMembers(t, files, "record.json", map[string]any{"resolution_approval_digest": nil, "resolution_decision_digest": nil, "resolution_evidence_digest": nil, "resolved_at": nil})
	files["execute_result.json"] = js(t, map[string]any{"kind": "CICM5ExecuteResultV0", "status": 202, "etag": "", "opc_request_id": "opc-d", "date": "Sat, 12 Dec 2026 10:31:00 GMT"})
	reprove(t, files)
	r = m5evidence.VerifyDelete(mapFS(files), d.policy())
	refusedAt(t, r, m5evidence.ReasonChainGap, "ledger")
	assert.Contains(t, r.Detail, "records the delete as UNCERTAIN")
}

// An observation whose host record has no digest (half a write link) shows nothing, also under a signed closing.
func TestAnObservationWithoutARecordDigestShowsNoAbsence(t *testing.T) {
	d := newDeleteWorld(t)
	good, _ := d.good()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(good["absence.bin"], &doc))
	obs := doc["observations"].([]any)
	require.Len(t, obs, 1)
	o := obs[0].(map[string]any)
	o["interaction"].(map[string]any)["intent"].(map[string]any)["approval_digest"] = hexOf([]byte("half a link"))
	files := copyFiles(good)
	d.reclose(files, js(t, doc))
	r := m5evidence.VerifyDelete(mapFS(files), d.policy())
	refusedAt(t, r, m5evidence.ReasonAbsenceNotShown, "absence")
	assert.Contains(t, r.Detail, "has no digest")
}
