// Package o1verify is an independent verifier of ProofTrace V2 artifacts (O-1 WP-05, AC-V2-08/10/12/13/15).
//
// Independence is structural, not a claim: this package imports nothing from core/cabinet (the producer), reads
// the artifact as generic JSON, and derives the CICCHAINv2 hash input and the CICHOSTINTv1 list digest from its own
// code. Its agreement with the producer is therefore evidence of two implementations reading the same contract,
// checked against the shared vectors, not of shared code.
//
// It makes two separate assertions (V2-02): EvidenceVerdict (the evidence is authentic and a complete
// representation of what happened, whatever happened) and Acceptance (the operation met the mandatory policy and
// evidence conditions). The Relay cannot make either about its own artifact.
//
// What a schema cannot prove is proved here: the chain hash is recomputed, the host-interaction list is recomputed
// from the records and compared, and a persistence claim counts only if its attestation is verified by a verifier
// the caller supplies (the trust input), against this very artifact's chain hash. The verifier's own identity
// (VerifierInfo.ImplementationDigest) is a DECLARATION; that the declared implementation is the one that ran is
// not proved by this package and must be established separately (AC-V2-13).
package o1verify

import (
	"bytes"
	"centralrelay/pkg/grammarrelease"
	"centralrelay/pkg/materialization"
	"centralrelay/pkg/registryrelease"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"centralrelay/pkg/evalrecord"
	"centralrelay/pkg/ledgerpos"
)

// Dimension values of a VerificationResult.
const (
	// VerificationComplete is a value of a VerificationResult field (V2-02).
	VerificationComplete = "COMPLETE"
	// VerificationIncomplete is a value of a VerificationResult field (V2-02).
	VerificationIncomplete = "INCOMPLETE"
	// VerificationFailed is a value of a VerificationResult field (V2-02).
	VerificationFailed = "FAILED"

	// EvidencePersisted is a value of a VerificationResult field (V2-02).
	EvidencePersisted = "PERSISTED"
	// EvidenceNotPersisted is a value of a VerificationResult field (V2-02).
	EvidenceNotPersisted = "NOT_PERSISTED"
	// EvidenceNotRequired is a value of a VerificationResult field (V2-02).
	EvidenceNotRequired = "NOT_REQUIRED"
	// EvidenceUnknown is a value of a VerificationResult field (V2-02).
	EvidenceUnknown = "UNKNOWN"

	// VerdictVerified is a value of a VerificationResult field (V2-02).
	VerdictVerified = "VERIFIED"
	// VerdictNotVerified is a value of a VerificationResult field (V2-02).
	VerdictNotVerified = "NOT_VERIFIED"

	// AcceptanceAccepted is a value of a VerificationResult field (V2-02).
	AcceptanceAccepted = "ACCEPTED"
	// AcceptanceNotAccepted is a value of a VerificationResult field (V2-02).
	AcceptanceNotAccepted = "NOT_ACCEPTED"
	// AcceptanceNotEvaluated is a value of a VerificationResult field (V2-02).
	AcceptanceNotEvaluated = "NOT_EVALUATED"
)

// Dimensions are the four independent result dimensions.
type Dimensions struct {
	Execution     string `json:"execution"`
	Authorization string `json:"authorization"`
	Evidence      string `json:"evidence"`
	Verification  string `json:"verification"`
}

// VerifierInfo identifies the verifier. ImplementationDigest is a declaration, not a proof (see the package doc).
type VerifierInfo struct {
	ID                   string `json:"id"`
	Version              string `json:"version"`
	ImplementationDigest string `json:"implementation_digest"`
}

// Subject names what was verified.
type Subject struct {
	ArtifactChainHash string `json:"artifact_chain_hash"`
}

// Result is the VerificationResult (verification-result.schema.json).
type Result struct {
	Kind                   string       `json:"kind"`
	ArtifactVersion        string       `json:"artifact_version"`
	Verifier               VerifierInfo `json:"verifier"`
	Subject                Subject      `json:"subject"`
	Dimensions             Dimensions   `json:"dimensions"`
	UnresolvedReferences   []string     `json:"unresolved_references,omitempty"`
	Problems               []string     `json:"problems,omitempty"` // named reasons for a FAILED verification
	EvidenceVerdict        string       `json:"evidence_verdict"`
	Acceptance             string       `json:"acceptance"`
	AcceptancePolicyDigest string       `json:"acceptance_policy_digest,omitempty"`
	// Claims names what was established and what was not (ORIGIN-4).
	Claims []Claim `json:"claims"`
	// FullAcceptance is Acceptance with every mandatory claim required. Acceptance alone says nothing about the origin of
	// the inputs.
	FullAcceptance string `json:"full_acceptance"`
	// writeLinks are the interactions of the run that carry a write link, from the lists the artifact's steps reference and that verified.
	writeLinks []writeInteraction
	// artifactReads are the digests of every interaction record of the verified lists the artifact's steps reference: what an adoption's read
	// must be among to belong to this run.
	artifactReads map[string]bool
	// evaluated are the positions of the successful evaluated steps the evidence was checked for.
	evaluated []int
	// origin is the outcome of the observation binding over the evaluated steps
	origin observationOrigin
	// composition is the outcome of the check of the composed step inputs
	composition inputComposition
	// admission is the outcome of the admission of the evaluated schemas
	admission schemaAdmission
	// material is the outcome of the materialisation claims
	material materialOutcome
	// relations are the judgements of the pinned relations the evaluated observations showed
	relations []relationResult
}

// Attestation is the persistence attestation as carried by the persistence object.
type Attestation struct {
	Kind            string `json:"kind"`
	SignerKeyID     string `json:"signer_key_id"`
	SignatureDigest string `json:"signature_digest"`
}

// AttestationVerifier is the verifier's trust input: it checks, cryptographically and against the caller's pinned
// recorder keys, that the attestation really binds chainHash. A nil verifier means the attestation cannot be checked.
type AttestationVerifier interface {
	VerifyAttestation(att Attestation, artifactChainHash string) error
}

// Persistence is the persistence object kept outside the artifact (prooftrace-v2-persistence.schema.json).
type Persistence struct {
	ArtifactChainHash string       `json:"artifact_chain_hash"`
	Persisted         bool         `json:"persisted"`
	Recorder          string       `json:"recorder"`
	Commit            string       `json:"commit,omitempty"`
	ErrorCode         string       `json:"error_code,omitempty"`
	Attestation       *Attestation `json:"attestation,omitempty"`
}

// Options are the inputs of one verification besides the artifact itself.
type Options struct {
	Verifier     VerifierInfo
	Persistence  *Persistence        // nil: no persistence evidence was supplied
	Attestations AttestationVerifier // trust input; nil: attestations are unverifiable
	// HostInteractions holds the records of the host-interaction lists, keyed by the list digest the artifact
	// references. A reference whose list is absent here is reported as unresolved, never as passed.
	HostInteractions map[string][]map[string]any
	// AuthorizationDecisions holds the authorization records behind the decision digests the artifact references, and
	// ExecutionContexts the execution-context records behind its context digests. A decision whose record is absent is
	// unresolved (the verification is incomplete), never passed on its digest alone (O-1 G-2).
	AuthorizationDecisions map[string]map[string]any
	// LegacyDigestOnlyAuthorization turns the content check off: a decision is then believed on its digest alone. It exists for
	// fixtures that exercise other dimensions with abstract digests; no production caller sets it (the relay and cmd/o1verify
	// never do), and a result produced with it must not be read as an authorization verification.
	LegacyDigestOnlyAuthorization bool
	ExecutionContexts             map[string]map[string]any
	// PolicyDigest identifies the acceptance policy; empty means no policy was applied (acceptance NOT_EVALUATED).
	PolicyDigest string
	// PersistenceRequired is the policy's evidence condition.
	PersistenceRequired bool
	// Evidence resolves the objects an evaluated step references (WP4-VER); nil: an evaluated step cannot verify.
	Evidence Evidence
	// AcceptedEvaluatorPolicies are the evaluator policy digests the caller's pinned trust bundle lists (WP4-POL-2).
	AcceptedEvaluatorPolicies []string
	// AcceptedSendPolicies are the send policy digests the operator pinned (ORIGIN-1); none: no observation is bound.
	AcceptedSendPolicies []string
	// AcceptedRealizationContexts are the realization context digests the operator pinned (ORIGIN-1); none: no observation
	// is bound.
	AcceptedRealizationContexts []string
	// AcceptedEffectiveConfigProfiles are the digests of the effective-configuration profiles the operator pinned; none: the
	// effective configuration is not checked (and its claim says so).
	AcceptedEffectiveConfigProfiles []string
	// RequireEffectiveConfig makes the effective-configuration claim mandatory: with no pinned profile (NO_CHECK), or with a value
	// the profile does not give, the full acceptance fails. The full v0 acceptance sets it; without it the claim stays advisory.
	RequireEffectiveConfig bool
	// ReferencePolicy is the operator's pin of how a reference resolution is recomputed from the ledger of the verified write evidence; nil:
	// a resolution cannot be verified, and an evaluation that closes one is refused (never passed on its digest).
	ReferencePolicy *ReferencePolicy
	// WriteEvidence are the write evidence packages of the run (update, create, resolution) and the policies they are verified under.
	WriteEvidence []WritePackage
	// RequireWriteEvidence makes the write evidence claim mandatory: with no package, a refused one or ledgers that fork, the full
	// acceptance fails. A package is not bound to a step of the artifact by this claim.
	RequireWriteEvidence bool
	// AcceptedStepTexts are the sha256:<hex> digests of the step texts the operator accepts as a data flow (IC-9); none: no
	// input composition is established.
	AcceptedStepTexts []string
	// ReleasePolicy is the operator's pinned registry trust policy (ORIGIN-3); nil: no schema is admitted.
	ReleasePolicy *registryrelease.Policy
	// MaterializationTrust is the operator's pinned bundle of who approves materialisation inputs (ORIGIN-2), and
	// Materialization the signed inputs supplied beside the run; without either, origin and materialisation stay open.
	MaterializationTrust *materialization.Trust
	Materialization      *Materialization
	// PrimitiveRelease is the primitive release record and grammar files supplied beside the run, PrimitivePolicy the
	// operator's pinned trust policy for such records; without either the grammar identity stays open. GrammarPins are the
	// file sets of the grammar names; nil: the built-in ones.
	PrimitiveRelease *PrimitiveRelease
	PrimitivePolicy  *registryrelease.Policy
	GrammarPins      map[string]grammarrelease.Pin
	// Forms is the Forms implementation linked into the running verifier, from its own build information.
	Forms materialization.Implementation
	// Now is the time of the check, from the verifier's own environment, never from the artifact; zero: no schema is
	// admitted.
	Now time.Time
	// PriorClaims are the execution identities of artifacts the caller verified before (WP4-EXEC-3).
	PriorClaims []ExecutionClaim
}

var (
	// digestRE is a package-level lookup table or pattern of the ProofTrace V2 contract (04-prooftrace-v2-wire.md).
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// rejCodeRE is a package-level lookup table or pattern of the ProofTrace V2 contract (04-prooftrace-v2-wire.md).
	rejCodeRE = regexp.MustCompile(`^[A-Z_]+$`)
	// stepCommon is a package-level lookup table or pattern of the ProofTrace V2 contract (04-prooftrace-v2-wire.md).
	stepCommon = []string{"index", "requested.module_id", "requested.operation", "requested.presented_artifact_digest", "outcome.execution", "outcome.authorization", "input_digest", "output_digest", "references.execution_context.digest", "references.authorization_decision.digest", "references.host_interactions.digest", "references.host_interactions.count"}
	// executedFld is a package-level lookup table or pattern of the ProofTrace V2 contract (04-prooftrace-v2-wire.md).
	executedFld = []string{"artifact_digest", "executed_digest", "manifest_digest", "envelope_digest", "profile.id", "profile.digest", "dispatched", "trust_state"}
	// recordFld is a package-level lookup table or pattern of the ProofTrace V2 contract (04-prooftrace-v2-wire.md).
	recordFld = []string{"interaction_id", "seq", "decision", "code", "method", "host", "path_sha256", "request_body_sha256", "status", "response_body_sha256", "policy_digest", "profile_digest", "signing_profile_digest"}
)

// sha is a small helper of the ProofTrace V2 implementation.
func sha(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }

// walk reads a dotted path from a decoded JSON object; absent and null are both (nil, false).
func walk(m map[string]any, path string) (any, bool) {
	var cur any = m
	for _, p := range strings.Split(path, ".") {
		o, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = o[p]
		if !ok || cur == nil {
			return nil, false
		}
	}
	return cur, true
}

// scalar renders one hash-input value: null for absent/null, the string, or the decimal integer; anything else
// (a bool, a float, a container, a line break, a non-ASCII byte) cannot be represented and is refused.
func scalar(v any, present bool) (string, error) {
	if !present {
		return "null", nil
	}
	var s string
	switch x := v.(type) {
	case string:
		s = x
	case json.Number:
		if _, err := strconv.ParseInt(x.String(), 10, 64); err != nil {
			return "", fmt.Errorf("a non-integer number %q", x.String())
		}
		s = x.String()
	default:
		return "", fmt.Errorf("a value of type %T cannot be represented", v)
	}
	if strings.ContainsAny(s, "\r\n") {
		return "", fmt.Errorf("a value with a line break")
	}
	for _, r := range s {
		if r > 127 {
			return "", fmt.Errorf("a value with a non-ASCII character")
		}
	}
	return s, nil
}

// decode is a small helper of the ProofTrace V2 implementation.
func decode(doc []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("not a JSON object: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("data after the artifact")
	}
	return m, nil
}

// ChainInput derives the CICCHAINv2 hash input of an artifact document from its own reading of the JSON.
func ChainInput(doc []byte) ([]byte, error) {
	a, err := decode(doc)
	if err != nil {
		return nil, err
	}
	return chainInput(a)
}

// chainInput is a small helper of the ProofTrace V2 implementation.
func chainInput(a map[string]any) ([]byte, error) {
	lines := []string{"CICCHAINv2"}
	add := func(key string, v any, present bool) error {
		s, err := scalar(v, present)
		if err != nil {
			return fmt.Errorf("%s: %v", key, err)
		}
		lines = append(lines, key+"="+s)
		return nil
	}
	for _, p := range []string{"version", "workflow.id", "workflow.source_digest", "outcome.execution", "outcome.authorization"} {
		v, ok := walk(a, p)
		if err := add(p, v, ok); err != nil {
			return nil, err
		}
	}
	steps, _ := a["steps"].([]any)
	lines = append(lines, "steps="+strconv.Itoa(len(steps)))
	for pos, raw := range steps {
		st, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("steps[%d] is not an object", pos)
		}
		idx, _ := walk(st, "index")
		i, err := scalar(idx, idx != nil)
		if err != nil {
			return nil, fmt.Errorf("steps[%d].index: %v", pos, err)
		}
		name, _ := st["name"].(string)
		lines = append(lines, fmt.Sprintf("step.%s.name_sha256=%s", i, sha([]byte(name))))
		for _, f := range stepCommon {
			v, ok := walk(st, f)
			if err := add(fmt.Sprintf("step.%s.%s", i, f), v, ok); err != nil {
				return nil, err
			}
		}
		rej, hasRej := st["rejection"].(map[string]any)
		lines = append(lines, fmt.Sprintf("step.%s.rejection=%s", i, map[bool]string{true: "present", false: "absent"}[hasRej]))
		if hasRej {
			for _, f := range []string{"phase", "code"} {
				v, ok := walk(rej, f)
				if err := add(fmt.Sprintf("step.%s.rejection.%s", i, f), v, ok); err != nil {
					return nil, err
				}
			}
		}
		exe, hasExe := st["executed"].(map[string]any)
		lines = append(lines, fmt.Sprintf("step.%s.executed=%s", i, map[bool]string{true: "present", false: "absent"}[hasExe]))
		if hasExe {
			for _, f := range executedFld {
				v, ok := walk(exe, f)
				if err := add(fmt.Sprintf("step.%s.executed.%s", i, f), v, ok); err != nil {
					return nil, err
				}
			}
		}
	}
	return []byte(strings.Join(lines, "\n") + "\n"), nil
}

// ChainHash is sha256 of the hash input, in the sha256:<hex> form.
func ChainHash(doc []byte) (string, error) {
	in, err := ChainInput(doc)
	if err != nil {
		return "", err
	}
	return sha(in), nil
}

// evaluationDigest reads one archived evaluation record, {"CICEVALINTv1": "<exact bytes>"}, at position want and returns
// the digest of its bytes. Anything else under that member, or a record that names another position, is refused.
func evaluationDigest(want int, raw any, members int) (string, error) {
	text, ok := raw.(string)
	if !ok || members != 1 {
		return "", fmt.Errorf("record %d: an archived %s record is that one member holding its bytes", want, evalrecord.Header)
	}
	rec, err := evalrecord.Parse([]byte(text))
	if err != nil {
		return "", fmt.Errorf("record %d: %w", want, err)
	}
	if rec.Seq != want {
		return "", fmt.Errorf("record %d: the sequence is not contiguous from 0", want)
	}
	return sha([]byte(text)), nil
}

// positionDigest reads one archived ledger position record, {"CICLEDGERPOSv1": "<exact bytes>"}, at position want and returns the digest
// of its bytes.
func positionDigest(want int, raw any, members int) (string, error) {
	text, ok := raw.(string)
	if !ok || members != 1 {
		return "", fmt.Errorf("record %d: an archived %s record is that one member holding its bytes", want, ledgerpos.Header)
	}
	rec, err := ledgerpos.Parse([]byte(text))
	if err != nil {
		return "", fmt.Errorf("record %d: %w", want, err)
	}
	if rec.Seq != want {
		return "", fmt.Errorf("record %d: the sequence is not contiguous from 0", want)
	}
	return sha([]byte(text)), nil
}

// InteractionsDigest recomputes the CICHOSTINTv1 list digest from the records (sequence contiguous from 0).
func InteractionsDigest(records []map[string]any) (string, error) {
	d, _, err := interactionDigests(records)
	return d, err
}

// interactionDigests is InteractionsDigest that also returns the digest of every record: "" for an evaluation, the sha256 of the
// record's fixed-order lines otherwise (the digest the host's interaction record carries elsewhere, REFUSED ledger entries included).
func interactionDigests(records []map[string]any) (string, []string, error) {
	per := make([]string, len(records))
	lines := []string{"CICHOSTINTv1", "count=" + strconv.Itoa(len(records))}
	for want, r := range records {
		if raw, sealed := r[ledgerpos.Header]; sealed {
			d, err := positionDigest(want, raw, len(r))
			if err != nil {
				return "", nil, err
			}
			lines = append(lines, fmt.Sprintf("%d:%s", want, d))
			continue
		}
		if raw, sealed := r[evalrecord.Header]; sealed {
			d, err := evaluationDigest(want, raw, len(r))
			if err != nil {
				return "", nil, err
			}
			lines = append(lines, fmt.Sprintf("%d:%s", want, d))
			continue
		}
		seq, _ := walk(r, "seq")
		s, err := scalar(seq, seq != nil)
		if err != nil || s != strconv.Itoa(want) {
			return "", nil, fmt.Errorf("record %d: the sequence is not contiguous from 0", want)
		}
		var b strings.Builder
		for _, f := range recordFld {
			v, ok := walk(r, f)
			sv, err := scalar(v, ok)
			if err != nil {
				return "", nil, fmt.Errorf("record %d: %s: %v", want, f, err)
			}
			b.WriteString(f + "=" + sv + "\n")
		}
		for _, f := range []string{"operation", "resource_id", "binding_digest"} {
			v, ok := walk(r, "intent."+f)
			sv, err := scalar(v, ok)
			if err != nil {
				return "", nil, fmt.Errorf("record %d: intent.%s: %v", want, f, err)
			}
			b.WriteString("intent." + f + "=" + sv + "\n")
		}
		// the write link: both digests or neither, written only for a write under a policy that records it
		av, hasApproval := walk(r, "intent.approval_digest")
		dv, hasDecision := walk(r, "intent.decision_digest")
		if hasApproval != hasDecision {
			return "", nil, fmt.Errorf("record %d: intent.approval_digest and intent.decision_digest go together", want)
		}
		if hasApproval {
			for _, f := range [][2]any{{"approval_digest", av}, {"decision_digest", dv}} {
				sv, err := scalar(f[1], true)
				if err != nil || !digestRE.MatchString(sv) {
					return "", nil, fmt.Errorf("record %d: intent.%s is not sha256:<64 lowercase hex>", want, f[0])
				}
				b.WriteString("intent." + f[0].(string) + "=" + sv + "\n")
			}
		}
		// written only by a policy that records it; a record without the member digests as before
		if v, ok := walk(r, "signed_at"); ok {
			sv, err := scalar(v, ok)
			if err != nil {
				return "", nil, fmt.Errorf("record %d: signed_at: %v", want, err)
			}
			if !validSignedAt(sv) {
				return "", nil, fmt.Errorf("record %d: signed_at is not RFC 3339 in UTC", want)
			}
			b.WriteString("signed_at=" + sv + "\n")
		}
		// record forms 2 and 3: record_version with the members of its form, written only under a policy that says so; a record with
		// none of them digests as before
		rv, hasVersion := walk(r, "record_version")
		qv, hasQuery := walk(r, "query_sha256")
		hv, hasHeaders := walk(r, "response_headers_sha256")
		if hasVersion != hasQuery {
			return "", nil, fmt.Errorf("record %d: record_version and query_sha256 are one form: both or neither", want)
		}
		if hasVersion {
			vs, err := scalar(rv, true)
			if err != nil || (vs != "2" && vs != "3") {
				return "", nil, fmt.Errorf("record %d: record_version is not a record form this verifier reads", want)
			}
			if hasHeaders != (vs == "3") {
				return "", nil, fmt.Errorf("record %d: response_headers_sha256 belongs to record_version 3 and only to it", want)
			}
			qs, err := scalar(qv, true)
			if err != nil {
				return "", nil, fmt.Errorf("record %d: query_sha256: %v", want, err)
			}
			if !digestRE.MatchString(qs) {
				return "", nil, fmt.Errorf("record %d: query_sha256 is not sha256:<64 lowercase hex>", want)
			}
			b.WriteString("record_version=" + vs + "\nquery_sha256=" + qs + "\n")
			if hasHeaders {
				hs, err := scalar(hv, true)
				if err != nil || !digestRE.MatchString(hs) {
					return "", nil, fmt.Errorf("record %d: response_headers_sha256 is not sha256:<64 lowercase hex>", want)
				}
				b.WriteString("response_headers_sha256=" + hs + "\n")
			}
		} else if hasHeaders {
			return "", nil, fmt.Errorf("record %d: response_headers_sha256 without a record_version", want)
		}
		per[want] = sha([]byte(b.String()))
		lines = append(lines, fmt.Sprintf("%d:%s", want, per[want]))
	}
	return sha([]byte(strings.Join(lines, "\n") + "\n")), per, nil
}

// Verify checks one artifact document and returns the VerificationResult. It never panics on hostile input: every
// refusal is a named problem on a FAILED verification.
func Verify(doc []byte, opt Options) Result {
	res := Result{Kind: "VerificationResult", ArtifactVersion: "2.0", Verifier: opt.Verifier,
		Dimensions: Dimensions{Execution: "UNKNOWN", Authorization: "UNKNOWN", Evidence: EvidenceUnknown, Verification: VerificationComplete}}
	fail := func(format string, a ...any) { res.Problems = append(res.Problems, fmt.Sprintf(format, a...)) }
	art, err := decode(doc)
	if err != nil {
		fail("ARTIFACT_UNREADABLE: %v", err)
		return finish(&res, opt)
	}
	str := func(p string) string { v, _ := walk(art, p); s, _ := v.(string); return s }
	if str("kind") != "ProofArtifact" || str("version") != "2.0" || str("chain_version") != "CICCHAINv2" {
		fail("WRONG_DOMAIN: not a ProofArtifact 2.0 / CICCHAINv2 (a V1 record cannot satisfy a V2 claim)")
	}
	res.Dimensions.Execution, res.Dimensions.Authorization = orUnknown(str("outcome.execution")), orUnknown(str("outcome.authorization"))
	claimed := str("chain_hash")
	res.Subject.ArtifactChainHash = claimed
	if got, err := ChainHash(doc); err != nil {
		fail("HASH_INPUT_UNREPRESENTABLE: %v", err)
	} else if got != claimed {
		fail("CHAIN_HASH_MISMATCH: recomputed %s, artifact says %s", got, claimed)
	}
	steps, _ := art["steps"].([]any)
	if len(steps) == 0 {
		fail("STEPS_REQUIRED")
	}
	var refs []struct {
		digest string
		count  int
	}
	for pos, raw := range steps {
		st, ok := raw.(map[string]any)
		if !ok {
			fail("STEP_NOT_AN_OBJECT: %d", pos)
			continue
		}
		checkStep(pos, st, fail)
		d, _ := walk(st, "references.host_interactions.digest")
		c, _ := walk(st, "references.host_interactions.count")
		ds, _ := d.(string)
		cn, _ := c.(json.Number)
		n, _ := cn.Int64()
		refs = append(refs, struct {
			digest string
			count  int
		}{ds, int(n)})
	}
	for _, r := range refs {
		recs, have := opt.HostInteractions[r.digest]
		if !have {
			res.UnresolvedReferences = append(res.UnresolvedReferences, "host_interactions:"+r.digest)
			continue
		}
		got, per, err := interactionDigests(recs)
		if err == nil && got == r.digest && len(recs) == r.count {
			res.writeLinks = appendWriteLinks(res.writeLinks, r.digest, recs, per)
			if res.artifactReads == nil {
				res.artifactReads = map[string]bool{}
			}
			for _, d := range per {
				if d != "" {
					res.artifactReads[d] = true
				}
			}
		}
		if err != nil {
			fail("HOST_INTERACTIONS_INVALID: %v", err)
		} else if got != r.digest {
			fail("HOST_INTERACTIONS_DIGEST_MISMATCH: recomputed %s, referenced %s", got, r.digest)
		} else if len(recs) != r.count {
			fail("HOST_INTERACTIONS_COUNT_MISMATCH: %d records, count says %d", len(recs), r.count)
		}
	}
	checkDecisions(art, steps, opt, &res, fail)
	if !opt.LegacyDigestOnlyAuthorization {
		checkEffects(steps, opt, fail)
	}
	res.UnresolvedReferences = append(res.UnresolvedReferences, unrecordedEffects(steps)...)
	checkExecutionIdentity(steps, opt, &res, fail)
	checkEvaluations(art, steps, opt, &res, fail)
	res.composition = checkComposition(steps, opt, fail)
	if claim, ok := ClaimOf(doc, opt.ExecutionContexts); ok {
		if err := CheckExecutionClaims(append(slices.Clone(opt.PriorClaims), claim)); err != nil {
			fail("%v", err)
		}
	}
	checkPersistence(&res, opt, claimed)
	return finish(&res, opt)
}

// orUnknown is a small helper of the ProofTrace V2 implementation.
func orUnknown(s string) string {
	if s == "" {
		return "UNKNOWN"
	}
	return s
}

// checkStep applies the V2-01 identity rules and the authenticated / authorization-decision rules.
func checkStep(pos int, st map[string]any, fail func(string, ...any)) {
	exec, _ := walk(st, "outcome.execution")
	authz, _ := walk(st, "outcome.authorization")
	_, hasExe := st["executed"].(map[string]any)
	_, hasRej := st["rejection"].(map[string]any)
	if _, ok := walk(st, "requested.module_id"); !ok {
		fail("REQUESTED_IDENTITY_REQUIRED: step %d", pos)
	}
	switch exec {
	case "REJECTED":
		if hasExe {
			fail("REJECTED_WITH_EXECUTED: step %d claims an executed identity it never had", pos)
		}
		if !hasRej {
			fail("REJECTED_WITHOUT_REJECTION: step %d", pos)
		}
		if v, ok := walk(st, "output_digest"); ok && v != nil {
			fail("REJECTED_WITH_OUTPUT: step %d", pos)
		}
		if c, _ := walk(st, "references.host_interactions.count"); c != json.Number("0") {
			fail("REJECTED_WITH_HOST_INTERACTIONS: step %d", pos)
		}
	case "SUCCEEDED", "FAILED", "ABORTED":
		if !hasExe {
			fail("EXECUTED_REQUIRED: step %d", pos)
		}
		if hasRej {
			fail("EXECUTED_WITH_REJECTION: step %d", pos)
		}
	default:
		fail("EXECUTION_OUTCOME_INVALID: step %d", pos)
	}
	if ts, _ := walk(st, "executed.trust_state"); ts == "authenticated" {
		if v, ok := walk(st, "executed.envelope_digest"); !ok || !digestRE.MatchString(fmt.Sprint(v)) {
			fail("AUTHENTICATED_WITHOUT_ENVELOPE_DIGEST: step %d", pos)
		}
	}
	if authz == "ALLOWED" || authz == "DENIED" {
		if _, ok := walk(st, "references.authorization_decision.digest"); !ok {
			fail("AUTHORIZATION_DECISION_REFERENCE_REQUIRED: step %d", pos)
		}
	}
	if hasRej {
		if c, _ := walk(st, "rejection.code"); !rejCodeRE.MatchString(fmt.Sprint(c)) {
			fail("REJECTION_CODE_INVALID: step %d", pos)
		}
	}
}

// checkPersistence decides the evidence dimension. A persistence claim counts only if it names this artifact's
// chain hash and, when it says "persisted", its attestation is verified by the caller's trust input.
func checkPersistence(res *Result, opt Options, chain string) {
	p := opt.Persistence
	if p == nil {
		if !opt.PersistenceRequired {
			res.Dimensions.Evidence = EvidenceNotRequired
		}
		return
	}
	if p.ArtifactChainHash != chain {
		res.Problems = append(res.Problems, "PERSISTENCE_NOT_BOUND_TO_THIS_ARTIFACT")
		return
	}
	if !p.Persisted {
		if p.Commit != "" || p.Attestation != nil || p.ErrorCode == "" {
			res.Problems = append(res.Problems, "PERSISTENCE_INCONSISTENT: a not-persisted record carries a commit or an attestation, or has no error code")
			return
		}
		res.Dimensions.Evidence = EvidenceNotPersisted // the operation is not claimed not to have happened
		return
	}
	if p.Commit == "" || p.Attestation == nil {
		res.Problems = append(res.Problems, "PERSISTED_WITHOUT_ATTESTATION")
		return
	}
	if opt.Attestations == nil {
		res.UnresolvedReferences = append(res.UnresolvedReferences, "persistence:attestation-unverifiable")
		return
	}
	if err := opt.Attestations.VerifyAttestation(*p.Attestation, chain); err != nil {
		res.Problems = append(res.Problems, "PERSISTENCE_ATTESTATION_INVALID: "+err.Error())
		return
	}
	res.Dimensions.Evidence = EvidencePersisted
}

// finish derives verification, the evidence verdict and the acceptance from the collected findings.
func finish(res *Result, opt Options) Result {
	res.Dimensions.Verification = VerificationComplete
	if len(res.UnresolvedReferences) > 0 {
		res.Dimensions.Verification = VerificationIncomplete
	}
	if len(res.Problems) > 0 {
		res.Dimensions.Verification = VerificationFailed
	}
	res.EvidenceVerdict = VerdictNotVerified
	if res.Dimensions.Verification == VerificationComplete {
		res.EvidenceVerdict = VerdictVerified
	}
	res.Acceptance = AcceptanceNotEvaluated
	if res.EvidenceVerdict == VerdictVerified && opt.PolicyDigest != "" {
		res.AcceptancePolicyDigest = opt.PolicyDigest
		evidenceOK := res.Dimensions.Evidence == EvidencePersisted || (!opt.PersistenceRequired && res.Dimensions.Evidence == EvidenceNotRequired)
		if res.Dimensions.Execution == "SUCCEEDED" && res.Dimensions.Authorization == "ALLOWED" && evidenceOK {
			res.Acceptance = AcceptanceAccepted
		} else {
			res.Acceptance = AcceptanceNotAccepted
		}
	}
	res.Claims = claims(res.EvidenceVerdict, res.evaluated, res.origin, res.composition, res.admission, res.material, opt.RequireEffectiveConfig, judgeWrite(opt.WriteEvidence), judgeLinkFull(opt.WriteEvidence, res.writeLinks, res.artifactReads, opt.RequireWriteEvidence), opt.RequireWriteEvidence)
	if opt.ReferencePolicy != nil && len(opt.ReferencePolicy.Relations) > 0 {
		// the claim exists only where the operator pinned a relation: a result without one is what it was
		effective := false
		for _, c := range res.Claims {
			if c.ID == ClaimEffectiveConfig && c.Status == ClaimEstablished {
				effective = true
			}
		}
		res.Claims = append(res.Claims, relationClaim(opt.ReferencePolicy, res.relations, res.EvidenceVerdict == VerdictVerified, effective))
	}
	res.FullAcceptance = fullAcceptance(res.Acceptance, res.Claims)
	return *res
}

// validSignedAt accepts only the form the host writes: RFC 3339, UTC, second precision.
func validSignedAt(s string) bool {
	t, err := time.Parse(time.RFC3339, s)
	return err == nil && t.UTC().Format(time.RFC3339) == s && strings.HasSuffix(s, "Z")
}
