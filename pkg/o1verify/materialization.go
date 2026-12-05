// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"errors"

	"centralrelay/pkg/materialization"
)

// ORIGIN-2: what every successful evaluated step was bound with is what an author's signed materialisation manifest gives.
// Three claims, each on its own check: the step's receipt names the authenticated authored document (intent_origin), the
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

// materialOutcome are the three claims.
type materialOutcome struct {
	origin, expected, derived materialClaim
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
		return materialOutcome{c, c, c}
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
	return materialOutcome{origin: every(steps, basis, a.CheckOrigin), expected: every(steps, basis, a.CheckExpectedSchema),
		derived: every(steps, basis, a.CheckMaterialization)}
}
