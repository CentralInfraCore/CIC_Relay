package o1verify

import (
	"fmt"
	"slices"

	"centralrelay/pkg/evalrecord"
	"centralrelay/pkg/ledgerpos"
	"centralrelay/pkg/principal"
)

// This file checks that what a step SENT is what it was AUTHORIZED to do. The decision and the interaction list can each be
// intact and still contradict each other; such an artifact is not evidence of an authorized execution. A record that is not
// plainly a refusal counts as sent.

// readMethods are the methods an external-read decision covers.
var readMethods = []string{"GET", "HEAD"}

// writeMethods are the methods an external-write decision covers.
var writeMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}

// sentRecords returns the send records of a list that may have left the host, with their positions.
func sentRecords(records []map[string]any, fail func(string, ...any), pos int) map[int]map[string]any {
	out := map[int]map[string]any{}
	for i, r := range records {
		if _, sealed := r[evalrecord.Header]; sealed {
			continue // an evaluation, checked on its own
		}
		if _, marker := r[ledgerpos.Header]; marker {
			continue // the host's own record of the ledger position before a read: it sent nothing, and its form is checked with the list's digest
		}
		if str(r, "decision") != "denied" {
			out[i] = r
			continue
		}
		for _, f := range []string{"status", "response_body_sha256"} {
			if r[f] != nil {
				fail("HOST_INTERACTION_DENIED_BUT_ANSWERED: step %d: interaction %d is denied and carries a %s", pos, i, f)
			}
		}
	}
	return out
}

// checkEffects judges every sent interaction against the authorization decision of its step.
func checkEffects(steps []any, opt Options, fail func(string, ...any)) {
	for pos, raw := range steps {
		st, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		sent := sentRecords(opt.HostInteractions[str(st, "references.host_interactions.digest")], fail, pos)
		if len(sent) == 0 {
			continue
		}
		ref := str(st, "references.authorization_decision.digest")
		digest, v, complete := recordDigest(authzHeader, authzFields, opt.AuthorizationDecisions[ref])
		if ref == "" || !complete || digest != ref || v["decision"] != "ALLOWED" || v["host_boundary"] != "sign+send" ||
			!principal.AuthenticatedRecord(v["principal"]) {
			fail("HOST_INTERACTION_UNAUTHORIZED: step %d: a request was sent without an allowed sign+send decision of an authenticated principal", pos)
			continue
		}
		var allowed []string
		switch v["effect"] {
		case "external-read":
			allowed = readMethods
		case "external-write":
			allowed = writeMethods
		}
		for i := range len(opt.HostInteractions[str(st, "references.host_interactions.digest")]) {
			r, ok := sent[i]
			if !ok {
				continue
			}
			if op := str(r, "intent.operation"); op != v["operation"] && !companionRead(opt, r, op, v) {
				fail("HOST_INTERACTION_OPERATION_MISMATCH: step %d: interaction %d is for %q, the decision allows %q", pos, i, op, v["operation"])
			}
			if m := str(r, "method"); !slices.Contains(allowed, m) {
				fail("HOST_INTERACTION_EFFECT_MISMATCH: step %d: interaction %d sent %q under the effect %q", pos, i, m, v["effect"])
			}
			if v["effect"] == "external-read" && r["request_body_sha256"] != nil {
				fail("HOST_INTERACTION_EFFECT_MISMATCH: step %d: interaction %d sent a body under the effect %q", pos, i, v["effect"])
			}
		}
	}
}

// companionRead says whether an interaction under another operation than its step's is a companion read the step may make: the
// record's own send policy (retained under the digest the record names) declares that operation a companion of the step's operation
// (reads_for), and the step is an external read. A policy that is not retained, or does not say so, leaves it a mismatch.
func companionRead(opt Options, r map[string]any, op string, decision map[string]string) bool {
	if decision["effect"] != "external-read" {
		return false
	}
	raw, reason := retained(opt, str(r, "policy_digest"))
	if reason != "" {
		return false
	}
	p, ok := parsePolicy(raw)
	return ok && p.Operations[op].ReadsFor != "" && p.Operations[op].ReadsFor == decision["operation"]
}

// effectfulNative are the native components of the relay known to have an effect outside the process. None of them
// records a host interaction. The list is of identifiers: a component it does not name is not thereby shown to be free of
// effects, so this is no general proof that an artifact covers every effect.
var effectfulNative = map[string]bool{
	"http@1.0": true, "cic.artifact.sign@1.0": true, "cic.pipeline.start@1.0": true, "cic.pipeline.test@1.0": true,
	"cic.pipeline.validate@1.0": true, "cic.pipeline.release@1.0": true, "cic.repo.build@1.0": true, "ci.build@1.0": true,
}

// unrecordedEffects names every step that may have had an external effect of which the artifact can hold no record. The
// verification of such an artifact is incomplete: neither its effects nor its evidence are covered.
func unrecordedEffects(steps []any) []string {
	var out []string
	for pos, raw := range steps {
		st, ok := raw.(map[string]any)
		if !ok || str(st, "outcome.execution") == "REJECTED" {
			continue
		}
		for _, id := range []string{str(st, "requested.module_id"), str(st, "executed.module_id")} {
			if effectfulNative[id] {
				out = append(out, fmt.Sprintf("native_effects: step %d: %s records no host interaction (NATIVE_EFFECT_NOT_COVERED)", pos, id))
				break
			}
		}
	}
	return out
}
