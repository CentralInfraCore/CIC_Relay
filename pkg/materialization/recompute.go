// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package materialization

import (
	"bytes"
	"encoding/json"
	"strings"

	forms "github.com/CentralInfraCore/cic-primitive-forms/go"
)

// The codes of the per-step checks.
const (
	// CodeIntentNotNamed: the step's receipt does not name the authored document as its input.
	CodeIntentNotNamed = "INTENT_NOT_NAMED"
	// CodeSchemaNotExpected: the schema the step was bound with is not the release the manifest names.
	CodeSchemaNotExpected = "SCHEMA_NOT_EXPECTED"
	// CodeRecompute: Forms makes no receipt from the authenticated inputs.
	CodeRecompute = "RECOMPUTE_REFUSED"
	// CodeReceiptMismatch: the step's receipt is not the recomputed one.
	CodeReceiptMismatch = "RECEIPT_MISMATCH"
	// CodeObjectMismatch: the step's object projection is not the recomputed one.
	CodeObjectMismatch = "OBJECT_MISMATCH"
	// CodeEvidenceMismatch: the step's element evidence is not the recomputed one.
	CodeEvidenceMismatch = "EVIDENCE_MISMATCH"
	// CodeCorrespondenceNotExpected: the step was not mapped through exactly the correspondence the manifest names.
	CodeCorrespondenceNotExpected = "CORRESPONDENCE_NOT_EXPECTED"
	// CodeNoWorkflowInput: the manifest is of a version that approves no workflow input.
	CodeNoWorkflowInput = "MANIFEST_WITHOUT_WORKFLOW_INPUT"
	// CodeWorkflowInput: the workflow input the execution read is not the one the manifest approves.
	CodeWorkflowInput = "WORKFLOW_INPUT_NOT_APPROVED"
)

// surface is the one surface Forms materialises: the authored intent.
const surface = "config_surface"

// Step is the material of one evaluated step: the bytes its bound record was recomputed from.
type Step struct {
	Schema, Projection, Receipt, Evidence []byte
	// Correspondence is the provider correspondence the step was mapped through; nil: none.
	Correspondence []byte
}

// CheckOrigin establishes that the step's receipt names the authenticated authored document as its input. It says nothing
// about the object being derived from it; that is CheckMaterialization.
func (a *Authenticated) CheckOrigin(s Step) error {
	node, err := forms.ParsePoC(string(a.Document))
	if err != nil {
		return refuse(CodeRecompute, "the authored document: %v", err)
	}
	canonical, err := forms.CanonicalBytes(node)
	if err != nil {
		return refuse(CodeRecompute, "the authored document: %v", err)
	}
	var r struct {
		M struct {
			Input string `json:"input_digest"`
		} `json:"materialization"`
	}
	want := forms.CanonicalDigest(canonical)
	if err := json.Unmarshal(s.Receipt, &r); err != nil || r.M.Input != want {
		return refuse(CodeIntentNotNamed, "the receipt names the input %q, the authored document is %s", r.M.Input, want)
	}
	return nil
}

// schemaInput is the step's schema bytes under the manifest's pin.
func (a *Authenticated) schemaInput(s Step) forms.SchemaInput {
	return forms.SchemaInput{Bytes: s.Schema, SHA256: strings.TrimPrefix(a.Manifest.Schema.Digest, "sha256:"), Grammar: a.Manifest.Grammar, Surface: surface}
}

// CheckExpectedSchema establishes that the schema the step was bound with is, byte for byte, the release the manifest
// names, and that its identity is the named one.
func (a *Authenticated) CheckExpectedSchema(s Step) error {
	if got := digestOf(s.Schema); got != a.Manifest.Schema.Digest {
		return refuse(CodeSchemaNotExpected, "the step's schema digests to %s, the manifest expects %s", got, a.Manifest.Schema.Digest)
	}
	c, err := forms.CompileSchema(a.schemaInput(s))
	if err != nil {
		return refuse(CodeRecompute, "the schema: %v", err)
	}
	if name := c.Namespace + ":" + c.Kind; name != a.Manifest.Schema.Name || c.Version != a.Manifest.Schema.Version {
		return refuse(CodeSchemaNotExpected, "the schema is %s %s, the manifest expects %s %s", name, c.Version, a.Manifest.Schema.Name, a.Manifest.Schema.Version)
	}
	return nil
}

// CheckMaterialization recomputes the receipt, the object projection and the element evidence from the authenticated
// inputs and the schema, and requires each to be byte for byte what the step carries.
func (a *Authenticated) CheckMaterialization(s Step) error {
	if err := a.CheckExpectedSchema(s); err != nil {
		return err
	}
	doc, err := forms.ParsePoCDocument(string(a.Document))
	if err != nil {
		return refuse(CodeRecompute, "the authored document: %v", err)
	}
	m := a.Manifest
	// the implementation members of the receipt are the linked module, which Authenticate compared with the manifest
	r, err := forms.ReceiptKeyedFixture(a.schemaInput(s), doc, m.AccessKeys, m.Capabilities, forms.ReleaseFixture(m.Release),
		forms.EngineIdentity{Identity: m.Forms.Module, Version: m.Forms.Version})
	if err != nil {
		return refuse(CodeRecompute, "%v", err)
	}
	if !bytes.Equal(s.Receipt, []byte(r.Receipt.Document)) {
		return refuse(CodeReceiptMismatch, "the recomputed receipt is %s", r.Receipt.Digest)
	}
	if !bytes.Equal(s.Projection, []byte(r.Receipt.Materialized.ProjectionJSON)) {
		return refuse(CodeObjectMismatch, "the recomputed object is %s", r.Receipt.Materialized.OutputDigest)
	}
	if !bytes.Equal(s.Evidence, []byte(r.Evidence.Document)) {
		return refuse(CodeEvidenceMismatch, "the recomputed element evidence is %s", r.Evidence.Digest)
	}
	return nil
}

// CheckCorrespondence establishes that the step was mapped through exactly the correspondence the manifest names: none
// when it names none, those bytes when it names a digest. That a named correspondence is an admitted release is judged by
// the verifier under the registry policy.
func (a *Authenticated) CheckCorrespondence(s Step) error {
	want := a.Manifest.CorrespondenceDigest
	if want == nil && s.Correspondence == nil {
		return nil
	}
	if want == nil || s.Correspondence == nil || digestOf(s.Correspondence) != *want {
		return refuse(CodeCorrespondenceNotExpected, "the manifest and the step do not name the same correspondence")
	}
	return nil
}

// CheckWorkflowInput establishes that digest, of the canonical bytes of the workflow input an execution read whole, is
// the one the manifest approves. It approves those bytes, not the bytes the client sent, and no single execution.
func (a *Authenticated) CheckWorkflowInput(digest string) error {
	if a.Manifest.Version != ManifestVersion2 {
		return refuse(CodeNoWorkflowInput, "a %s manifest", a.Manifest.Version)
	}
	if digest != a.Manifest.WorkflowInputDigest {
		return refuse(CodeWorkflowInput, "the execution read %s, the manifest approves %s", digest, a.Manifest.WorkflowInputDigest)
	}
	return nil
}
