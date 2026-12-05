// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"errors"

	"centralrelay/pkg/materialization"
	"centralrelay/pkg/registryrelease"
)

// ORIGIN-2: what every successful evaluated step was bound with is what an author's signed materialisation manifest gives.
// Four claims, each on its own check: the step's receipt names the authenticated authored document (intent_origin), the
// step's schema is the release the manifest names (expected_schema_release), and the receipt, the object and the element
// evidence are byte for byte what Forms recomputes from the authenticated inputs (forms_materialization). A refusal of the
// manifest itself, its signature, its signer or its Forms identity leaves all three open with the refusal's code.

// The reasons the three claims are not established before a step is looked at; after that the reason is the code of the
// first step's refusal (package materialization).
const (
	// ReasonNoMaterializationTrust: the operator pinned no bundle that says who approves materialisation inputs.
	ReasonNoMaterializationTrust = "NO_MATERIALIZATION_TRUST"
	// ReasonNoMaterializationInputs: no manifest, signature and authored document were supplied.
	ReasonNoMaterializationInputs = "NO_MATERIALIZATION_INPUTS"
	// ReasonCorrespondenceRefused: the named provider correspondence is not an admitted release.
	ReasonCorrespondenceRefused = "CORRESPONDENCE_RELEASE_REFUSED"
)

// Materialization is what the caller supplies beside the run: the signed manifest and the authored document. They are
// inputs, not trust: the trust is the pinned bundle.
type Materialization struct {
	Manifest, Signature, Document []byte
}

// materialStep is the material of one successful evaluated step.
type materialStep struct {
	pos  int
	step materialization.Step
}

// materialClaim is the outcome of one of the three claims: reason is empty exactly when it holds for every step.
type materialClaim struct {
	reason string
	basis  []string
}

// materialOutcome are the claims the signed inputs carry, and the authenticated manifest where there is one.
type materialOutcome struct {
	origin, expected, derived, mapped materialClaim
	grammar                           materialClaim
	approved                          *materialization.Authenticated
}

// every is one claim over all steps: the code of the first refusal, or the basis when there is none.
func every(steps []materialStep, basis []string, check func(materialization.Step) error) materialClaim {
	for _, s := range steps {
		if err := check(s.step); err != nil {
			return materialClaim{reason: refusalCode(err)}
		}
	}
	return materialClaim{basis: basis}
}

// refusalCode is the stable code of a refusal of package materialization.
func refusalCode(err error) string {
	var e *materialization.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return materialization.CodeRecompute
}

// judgeMaterialization authenticates the supplied inputs under the pinned bundle and checks every evaluated step.
func judgeMaterialization(opt Options, steps []materialStep) materialOutcome {
	none := func(reason string) materialOutcome {
		c := materialClaim{reason: reason}
		return materialOutcome{origin: c, expected: c, derived: c, mapped: c, grammar: c}
	}
	if opt.MaterializationTrust == nil {
		return none(ReasonNoMaterializationTrust)
	}
	if opt.Materialization == nil {
		return none(ReasonNoMaterializationInputs)
	}
	if len(steps) == 0 {
		return none(ReasonNoEvaluatedStep)
	}
	m := opt.Materialization
	a, err := materialization.Authenticate(m.Manifest, m.Signature, m.Document, opt.MaterializationTrust, opt.Forms)
	if err != nil {
		return none(refusalCode(err))
	}
	basis := []string{a.TrustDigest, a.ManifestDigest, a.Signer}
	out := materialOutcome{approved: a, origin: every(steps, basis, a.CheckOrigin), expected: every(steps, basis, a.CheckExpectedSchema),
		derived: every(steps, basis, a.CheckMaterialization), mapped: judgeCorrespondence(opt, a, steps, basis)}
	out.grammar = judgeGrammarRelease(opt, out)
	return out
}

// judgeCorrespondence is the mapping claim: every step is mapped through exactly the correspondence the manifest names,
// and a named one is a signed release the pinned registry policy admits at the verifier's time. A manifest that names
// none holds for steps that use none.
func judgeCorrespondence(opt Options, a *materialization.Authenticated, steps []materialStep, basis []string) materialClaim {
	c := every(steps, basis, a.CheckCorrespondence)
	if c.reason != "" || a.Manifest.CorrespondenceDigest == nil {
		return c
	}
	if opt.ReleasePolicy == nil {
		return materialClaim{reason: ReasonNoReleasePolicy}
	}
	if opt.Now.IsZero() {
		return materialClaim{reason: ReasonNoVerificationTime}
	}
	// every step carries the same bytes: the ones the manifest names
	if !registryrelease.Verify(steps[0].step.Correspondence, opt.ReleasePolicy, registryrelease.Current, opt.Now).Admitted {
		return materialClaim{reason: ReasonCorrespondenceRefused}
	}
	c.basis = append(append([]string(nil), basis...), *a.Manifest.CorrespondenceDigest, opt.ReleasePolicy.Digest)
	return c
}

// judgeWorkflowInput is the claim on the whole workflow input: the authenticated manifest approves the canonical bytes
// an execution read whole, those bytes are retained, and the composition of the evaluated input is established, so that
// every member it takes from the caller comes from them.
func judgeWorkflowInput(material materialOutcome, composed inputComposition, evaluated []int) materialClaim {
	// the manifest, its signer and the trust have to hold before anything of the run is compared with it
	if material.approved == nil {
		return materialClaim{reason: material.origin.reason}
	}
	if reason := composed.covers(evaluated); reason != "" {
		return materialClaim{reason: reason}
	}
	if composed.caller.reason != "" {
		return materialClaim{reason: composed.caller.reason}
	}
	if err := material.approved.CheckWorkflowInput(composed.caller.digest); err != nil {
		return materialClaim{reason: refusalCode(err)}
	}
	a := material.approved
	basis := []string{a.TrustDigest, a.ManifestDigest, a.Signer, "workflow_input=" + composed.caller.digest}
	return materialClaim{basis: append(basis, composed.basis...)}
}
