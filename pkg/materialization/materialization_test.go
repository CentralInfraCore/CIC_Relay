// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package materialization

import (
	"encoding/json"
	"os"
	"runtime/debug"
	"strings"
	"testing"

	"centralrelay/pkg/stepinput"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type vectorCase struct{ Schema, Document, Manifest, Signature, Projection, Receipt, Evidence string }

type vectorSet struct {
	Forms        Implementation
	Bundle       string
	BundleDigest string `json:"bundle_digest"`
	Binding      vectorCase
	Defaulted    vectorCase
	Keyed        vectorCase
	Empty        vectorCase
	Absent       vectorCase
	Signatures   map[string]string
}

func vectors(t *testing.T) vectorSet {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	require.NoError(t, err)
	var v vectorSet
	require.NoError(t, json.Unmarshal(raw, &v))
	return v
}

func trust(t *testing.T, v vectorSet) *Trust {
	t.Helper()
	tr, err := AdmitTrust([]byte(v.Bundle), v.BundleDigest)
	require.NoError(t, err)
	return tr
}

func step(c vectorCase) Step {
	return Step{Schema: []byte(c.Schema), Projection: []byte(c.Projection), Receipt: []byte(c.Receipt), Evidence: []byte(c.Evidence)}
}

func authenticated(t *testing.T, c vectorCase) *Authenticated {
	t.Helper()
	v := vectors(t)
	a, err := Authenticate([]byte(c.Manifest), []byte(c.Signature), []byte(c.Document), trust(t, v), v.Forms)
	require.NoError(t, err)
	return a
}

func code(t *testing.T, err error) string {
	t.Helper()
	var e *Error
	require.ErrorAs(t, err, &e)
	return e.Code
}

// The vectors are written without Forms: agreement is a comparison of two implementations.
func TestFormsRecomputesWhatTheIndependentReferenceWrote(t *testing.T) {
	v := vectors(t)
	for name, c := range map[string]vectorCase{"binding": v.Binding, "defaulted": v.Defaulted, "keyed": v.Keyed, "empty": v.Empty,
		"absent": v.Absent} {
		a := authenticated(t, c)
		assert.NoError(t, a.CheckOrigin(step(c)), name)
		assert.NoError(t, a.CheckExpectedSchema(step(c)), name)
		assert.NoError(t, a.CheckMaterialization(step(c)), name)
		assert.Equal(t, a.TrustDigest, v.BundleDigest, name)
	}
	assert.Contains(t, v.Defaulted.Receipt, `"rule":"schema-default"`)
	// the elements are in identity order whatever order they were written in, and their defaults are in the evidence
	assert.Contains(t, v.Keyed.Projection, `"value":[{"metric":7,"to":"10.0.0.0/8","via":"g"},{"metric":100,"to":"172.16.0.0/12"},{"metric":100,"to":"192.168.0.0/16"}]`)
	assert.Contains(t, v.Keyed.Evidence, `"path":"$.routes[{to=\"172.16.0.0/12\"}].metric"`)
	assert.Contains(t, v.Empty.Projection, `{"capability":"implemented","key":"routes","provenance":"authored","value":[]}`)
	assert.Contains(t, v.Absent.Projection, `{"capability":"implemented","key":"note","provenance":"authored"},{"capability":"implemented","key":"routes","provenance":"authored"}`)
}

// An authored absence, an explicitly empty list and an omitted list are three different statements.
func TestAbsenceEmptinessAndOmissionAreNotInterchangeable(t *testing.T) {
	v := vectors(t)
	for name, pair := range map[string][2]vectorCase{"absent as empty": {v.Absent, v.Empty}, "empty as absent": {v.Empty, v.Absent},
		"keyed as empty": {v.Keyed, v.Empty}} {
		a := authenticated(t, pair[0])
		assert.Equal(t, CodeIntentNotNamed, code(t, a.CheckOrigin(step(pair[1]))), name)
		assert.Equal(t, CodeReceiptMismatch, code(t, a.CheckMaterialization(step(pair[1]))), name)
	}
}

func TestAStepThatIsNotTheRecomputedOneIsRefusedByName(t *testing.T) {
	v := vectors(t)
	a := authenticated(t, v.Binding)
	good := step(v.Binding)
	other := good
	other.Receipt = []byte(strings.Replace(v.Binding.Receipt, `"input_digest":"sha256:`, `"input_digest":"sha256:0`, 1))
	assert.Equal(t, CodeIntentNotNamed, code(t, a.CheckOrigin(other)))
	other.Receipt = []byte("{")
	assert.Equal(t, CodeIntentNotNamed, code(t, a.CheckOrigin(other)))
	other = good
	other.Schema = []byte(v.Defaulted.Schema)
	assert.Equal(t, CodeSchemaNotExpected, code(t, a.CheckExpectedSchema(other)))
	assert.Equal(t, CodeSchemaNotExpected, code(t, a.CheckMaterialization(other)))
	for want, mutate := range map[string]func(*Step){
		CodeReceiptMismatch:  func(s *Step) { s.Receipt = append([]byte(nil), v.Defaulted.Receipt...) },
		CodeObjectMismatch:   func(s *Step) { s.Projection = []byte(strings.Replace(v.Binding.Projection, "prod-vcn", "prod-vcm", 1)) },
		CodeEvidenceMismatch: func(s *Step) { s.Evidence = []byte(v.Defaulted.Evidence) },
	} {
		s := good
		mutate(&s)
		assert.Equal(t, want, code(t, a.CheckMaterialization(s)), want)
	}
}

func TestAnAuthoredDocumentOrSchemaFormsCannotReadMakesNothing(t *testing.T) {
	v := vectors(t)
	a := authenticated(t, v.Binding)
	broken := *a
	broken.Document = []byte("a: [")
	assert.Equal(t, CodeRecompute, code(t, broken.CheckOrigin(step(v.Binding))))
	assert.Equal(t, CodeRecompute, code(t, broken.CheckMaterialization(step(v.Binding))))
	unknown := *a.Manifest
	unknown.Grammar = "another-grammar"
	broken = *a
	broken.Manifest = &unknown
	assert.Equal(t, CodeRecompute, code(t, broken.CheckExpectedSchema(step(v.Binding))))
	renamed := *a.Manifest
	renamed.Schema.Version = "v9.9.9"
	broken.Manifest = &renamed
	assert.Equal(t, CodeSchemaNotExpected, code(t, broken.CheckExpectedSchema(step(v.Binding))))
	renamed = *a.Manifest
	renamed.Capabilities = map[string]string{}
	broken.Manifest = &renamed
	assert.Equal(t, CodeRecompute, code(t, broken.CheckMaterialization(step(v.Binding))))
}

func TestOnlyAnAuthorisedSignatureOverTheNamedInputsAuthenticates(t *testing.T) {
	v := vectors(t)
	tr := trust(t, v)
	m, s, d := []byte(v.Binding.Manifest), []byte(v.Binding.Signature), []byte(v.Binding.Document)
	refused := func(manifest, signature, document []byte, linked Implementation) string {
		a, err := Authenticate(manifest, signature, document, tr, linked)
		require.Nil(t, a)
		return code(t, err)
	}
	assert.Equal(t, CodeSignerScope, refused(m, []byte(v.Signatures["plain"]), d, v.Forms))
	assert.Equal(t, CodeSignerUnauthorized, refused(m, []byte(v.Signatures["outsider"]), d, v.Forms))
	assert.Equal(t, CodeSignatureRole, refused(m, []byte(v.Signatures["countersign"]), d, v.Forms))
	assert.Equal(t, CodeDocument, refused(m, s, []byte("displayName: other\n"), v.Forms))
	assert.Equal(t, CodeImplementation, refused(m, s, d, Implementation{}))
	assert.Equal(t, CodeSignatureInvalid, refused([]byte(v.Defaulted.Manifest), s, d, v.Forms))
	assert.Equal(t, CodeSignatureInvalid, refused(m, []byte("{}"), d, v.Forms))
	assert.Equal(t, CodeSignatureInvalid, refused(m, append(append([]byte(nil), s...), '\n'), d, v.Forms))
	var env Signature
	require.NoError(t, json.Unmarshal(s, &env))
	envelope := func(change func(*Signature)) []byte {
		e := env
		change(&e)
		raw, err := json.Marshal(map[string]string{"version": e.Version, "manifest_digest": e.ManifestDigest, "role": e.Role,
			"signer_key_id": e.SignerKeyID, "signer_alg": e.SignerAlg, "spki_b64": e.SPKI, "signature_b64": e.Value})
		require.NoError(t, err)
		return raw
	}
	for name, change := range map[string]func(*Signature){
		"version": func(e *Signature) { e.Version = "other" },
		"key":     func(e *Signature) { e.SPKI = "!" },
		"value":   func(e *Signature) { e.Value = "!" },
		"claimed": func(e *Signature) { e.SignerKeyID = "sha256:" + strings.Repeat("0", 64) },
		"other":   func(e *Signature) { e.Value = "AAAA" },
	} {
		assert.Equal(t, CodeSignatureInvalid, refused(m, envelope(change), d, v.Forms), name)
	}
	_, err := Authenticate(m, s, d, nil, v.Forms)
	assert.Equal(t, CodeTrust, code(t, err))
}

func TestTheManifestIsClosedCanonicalAndComplete(t *testing.T) {
	v := vectors(t)
	m := v.Binding.Manifest
	for name, changed := range map[string]string{
		"newline":     m + "\n",
		"unknown":     strings.Replace(m, `{"access_keys"`, `{"a":1,"access_keys"`, 1),
		"repeated":    strings.Replace(m, `"grammar":`, `"grammar":"x","grammar":`, 1),
		"version":     strings.Replace(m, ManifestVersion, "cic-materialization-manifest/3", 1),
		"digest":      strings.Replace(m, `"authored_document_digest":"sha256:`, `"authored_document_digest":"sha257:`, 1),
		"short":       strings.Replace(m, `"grammar_sha256":"sha256:`, `"grammar_sha256":"sha256:0`, 1),
		"empty":       strings.Replace(m, `"primitive_release":"v0.2.0"`, `"primitive_release":""`, 1),
		"no keys":     strings.Replace(m, `"access_keys":["value","access","modify","inherit","default_injection","conformance"]`, `"access_keys":null`, 1),
		"key twice":   strings.Replace(m, `["value","access"`, `["value","value"`, 1),
		"empty key":   strings.Replace(m, `["value","access"`, `["","access"`, 1),
		"not json":    "{",
		"no capacity": strings.Replace(m, `"capabilities":{"displayName":"implemented","dnsLabel":"implemented"}`, `"capabilities":null`, 1),
	} {
		require.NotEqual(t, m, changed, name)
		_, err := ParseManifest([]byte(changed))
		assert.Equal(t, CodeManifestInvalid, code(t, err), name)
	}
	named := strings.Replace(m, `"correspondence_digest":null`, `"correspondence_digest":"sha256:ab"`, 1)
	_, err := ParseManifest([]byte(named))
	assert.Equal(t, CodeCorrespondence, code(t, err))
	_, err = Authenticate([]byte(named), []byte(v.Binding.Signature), []byte(v.Binding.Document), trust(t, v), v.Forms)
	assert.Equal(t, CodeCorrespondence, code(t, err))
}

func TestOnlyThePinnedWellFormedBundleIsAdmitted(t *testing.T) {
	v := vectors(t)
	_, err := AdmitTrust([]byte(v.Bundle), "sha256:"+strings.Repeat("0", 64))
	assert.Equal(t, CodeTrust, code(t, err))
	for name, raw := range map[string]string{
		"not json": "{",
		"no shape": `{"version":1}`,
		"repeated": strings.Replace(v.Bundle, `"authorities":[`, `"authorities":[{"key_id":"k","roles":[]},{"key_id":"k","roles":[]},`, 1),
	} {
		_, err := AdmitTrust([]byte(raw), digestOf([]byte(raw)))
		assert.Equal(t, CodeTrust, code(t, err), name)
	}
}

func TestTheLinkedImplementationIsReadFromTheBuildAndNeverFromAReplacement(t *testing.T) {
	dep := &debug.Module{Path: FormsModule, Version: "v1.2.3", Sum: "h1:x"}
	info := &debug.BuildInfo{Deps: []*debug.Module{{Path: "other", Version: "v1", Sum: "h1:y"}, dep}}
	assert.Equal(t, Implementation{FormsModule, "v1.2.3", "h1:x"}, Linked(info, true))
	assert.Equal(t, Implementation{}, Linked(info, false))
	assert.Equal(t, Implementation{}, Linked(nil, true))
	dep.Replace = &debug.Module{Path: "../forms"}
	assert.Equal(t, Implementation{}, Linked(info, true))
	dep.Replace, dep.Sum = nil, ""
	assert.Equal(t, Implementation{}, Linked(info, true))
	assert.Equal(t, "ABC: d", (&Error{Code: "ABC", Detail: "d"}).Error())
}

func TestAVersionTwoManifestNamesItsCorrespondence(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors.json")
	require.NoError(t, err)
	var v struct {
		Forms        Implementation
		Bundle       string
		BundleDigest string `json:"bundle_digest"`
		Network      struct{ Manifest, Signature, Document, Correspondence string }
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	trust, err := AdmitTrust([]byte(v.Bundle), v.BundleDigest)
	require.NoError(t, err)
	c := v.Network
	a, err := Authenticate([]byte(c.Manifest), []byte(c.Signature), []byte(c.Document), trust, v.Forms)
	require.NoError(t, err)
	assert.Equal(t, ManifestVersion2, a.Manifest.Version)
	assert.Equal(t, digestOf([]byte(c.Correspondence)), *a.Manifest.CorrespondenceDigest)
	require.NoError(t, a.CheckCorrespondence(Step{Correspondence: []byte(c.Correspondence)}))
	// under a manifest that names none, a step that used none holds and a step that used one does not
	unmapped := authenticated(t, vectors(t).Binding)
	require.NoError(t, unmapped.CheckCorrespondence(Step{}))
	assert.Equal(t, CodeCorrespondenceNotExpected, code(t, unmapped.CheckCorrespondence(Step{Correspondence: []byte(c.Correspondence)})))
	for name, step := range map[string]Step{"none": {}, "another": {Correspondence: []byte("x")}} {
		assert.Equal(t, CodeCorrespondenceNotExpected, code(t, a.CheckCorrespondence(step)), name)
	}
	input := `,"workflow_input_digest":"` + a.Manifest.WorkflowInputDigest + `"`
	for name, change := range map[string]struct{ old, new, want string }{
		"version 1 naming a correspondence": {ManifestVersion2, ManifestVersion, CodeCorrespondence},
		"correspondence not a digest":       {*a.Manifest.CorrespondenceDigest, "sha256:x", CodeManifestInvalid},
		// the experimental version 2, which approved no workflow input, is not accepted
		"version 2 without a workflow input": {input, "", CodeManifestInvalid},
		"workflow input empty":               {input, `,"workflow_input_digest":""`, CodeManifestInvalid},
		"workflow input not a digest":        {a.Manifest.WorkflowInputDigest, "sha256:x", CodeManifestInvalid},
	} {
		changed := strings.Replace(c.Manifest, change.old, change.new, 1)
		require.NotEqual(t, c.Manifest, changed, name)
		_, err := ParseManifest([]byte(changed))
		assert.Equal(t, change.want, code(t, err), name)
	}
	// a correspondence and a workflow input are independent requirements
	none, err := ParseManifest([]byte(strings.Replace(c.Manifest, `"correspondence_digest":"`+*a.Manifest.CorrespondenceDigest+`"`, `"correspondence_digest":null`, 1)))
	require.NoError(t, err)
	assert.Nil(t, none.CorrespondenceDigest)
}

// Version 2 approves the whole workflow input; version 1 approves none.
func TestOnlyTheApprovedWorkflowInputIsAccepted(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors.json")
	require.NoError(t, err)
	var v struct {
		Forms        Implementation
		Bundle       string
		BundleDigest string `json:"bundle_digest"`
		Approved     struct {
			Manifest, Signature, Document string
			WorkflowInput                 string `json:"workflow_input"`
		}
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	trust, err := AdmitTrust([]byte(v.Bundle), v.BundleDigest)
	require.NoError(t, err)
	c := v.Approved
	a, err := Authenticate([]byte(c.Manifest), []byte(c.Signature), []byte(c.Document), trust, v.Forms)
	require.NoError(t, err)
	assert.Nil(t, a.Manifest.CorrespondenceDigest)

	// the independent writing of the canonical bytes is the host's
	given, err := stepinput.Admit([]byte(c.WorkflowInput))
	require.NoError(t, err)
	canonical, err := stepinput.AdmitDecoded(given)
	require.NoError(t, err)
	assert.Equal(t, c.WorkflowInput, string(canonical))
	require.NoError(t, a.CheckWorkflowInput(digestOf(canonical)))
	assert.Equal(t, CodeWorkflowInput, code(t, a.CheckWorkflowInput(digestOf(append(canonical, ' ')))))

	v1 := authenticated(t, vectors(t).Binding)
	assert.Empty(t, v1.Manifest.WorkflowInputDigest)
	assert.Equal(t, CodeNoWorkflowInput, code(t, v1.CheckWorkflowInput(digestOf(canonical))))
	// version 1 has no such member, which sorts last
	changed := strings.TrimSuffix(vectors(t).Binding.Manifest, "}") + `,"workflow_input_digest":"` + digestOf(canonical) + `"}`
	_, err = ParseManifest([]byte(changed))
	assert.Equal(t, CodeManifestInvalid, code(t, err))
}
