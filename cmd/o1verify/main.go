// Command o1verify is the standalone independent verifier of ProofTrace V2 artifacts (O-1 INT-10).
//
//	o1verify --artifact A.json [--interactions I.json] [--decisions D.json] [--contexts C.json] [--persistence P.json --attestation-material M.json]
//	         [--bundle B.json --bundle-pin sha256:… ] [--policy-digest sha256:… --require-persistence]
//	         [--accept-step-text sha256:…,…] [--sign-key K.pem] [--pinned-implementation sha256:…,…]
//
// It reads the artifact as generic JSON and shares no code with the cabinet that produced it. The trust inputs are the
// operator's: the trust bundle (admitted by its pinned digest) says which keys may attest persistence and sign verifier
// results. Output is the VerificationResult (and, with --sign-key, its signature). Exit 0: the evidence is VERIFIED; 1:
// NOT_VERIFIED; 2: a usage or input error. VERIFIED is not ACCEPTED: acceptance needs --policy-digest and is reported
// separately. ACCEPTED is not the full acceptance: result.claims lists what was and what was not established, and
// result.full_acceptance requires every mandatory claim. There is no option that changes the list.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/grammarrelease"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/materialization"
	"centralrelay/pkg/o1verify"
	"centralrelay/pkg/o1verify/attest"
	"centralrelay/pkg/registryrelease"
	"centralrelay/pkg/trustbundle"
)

// readJSON reads one JSON file with numbers as json.Number (the verifier reads integers exactly).
func readJSON(path string, into any) error {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied input path
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: unexpected data after the JSON value", path)
	}
	return nil
}

// primitiveRelease reads the record and, from the directory, exactly the files of the grammar pin the manifest names:
// the directory is not walked, and no path comes from the record.
func primitiveRelease(record, dir string, m *o1verify.Materialization) (*o1verify.PrimitiveRelease, error) {
	if record == "" || dir == "" || m == nil {
		return nil, errors.New("--primitive-release and --grammar-dir go together and with the materialisation inputs")
	}
	raw, err := os.ReadFile(record) // #nosec G304 -- operator-supplied input path
	if err != nil {
		return nil, err
	}
	manifest, err := materialization.ParseManifest(m.Manifest)
	if err != nil {
		return nil, fmt.Errorf("the grammar of the manifest: %w", err)
	}
	pin, known := grammarrelease.Pins()[manifest.Grammar]
	if !known {
		return nil, fmt.Errorf("no grammar pin %q is known", manifest.Grammar)
	}
	files := map[string][]byte{}
	for path := range pin.Files {
		content, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(path))) // #nosec G304 -- a built-in pin path under the operator's directory
		if err != nil {
			return nil, err
		}
		files[path] = content
	}
	return &o1verify.PrimitiveRelease{Record: raw, Files: files}, nil
}

// writePackage reads one --write-package value, "kind:directory:policyfile": the package, and the operator's policy it is
// verified under. A resolution package needs a judge of its evidence, which is code: the command has none, so one is refused.
func writePackage(spec string) (o1verify.WritePackage, error) {
	parts := strings.SplitN(spec, ":", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return o1verify.WritePackage{}, fmt.Errorf("--write-package %q is not kind:directory:policyfile", spec)
	}
	raw, err := os.ReadFile(parts[2]) // #nosec G304 -- operator-supplied policy path
	if err != nil {
		return o1verify.WritePackage{}, err
	}
	pol, err := m5evidence.ParsePolicy(raw)
	if err != nil {
		return o1verify.WritePackage{}, err
	}
	return o1verify.WritePackage{Kind: parts[0], FS: os.DirFS(parts[1]), Policy: pol}, nil
}

// run executes the command; it returns the exit code.
func run(args []string, stdout, stderr io.Writer, now time.Time) int {
	fs := flag.NewFlagSet("o1verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	artifact := fs.String("artifact", "", "the ProofTrace V2 artifact (JSON)")
	interactions := fs.String("interactions", "", "the host-interaction lists, a JSON map of list digest to records")
	decisions := fs.String("decisions", "", "the authorization records behind the artifact's decision digests (JSON map of digest to record)")
	contexts := fs.String("contexts", "", "the execution-context records behind the artifact's context digests (JSON map of digest to record)")
	persistence := fs.String("persistence", "", "the persistence object (JSON)")
	material := fs.String("attestation-material", "", "the recorder attestation material ({signature_b64, spki_b64})")
	bundlePath := fs.String("bundle", "", "the operator's trust bundle")
	bundlePin := fs.String("bundle-pin", "", "the sha256:<hex> of the exact bundle bytes the operator pinned")
	policy := fs.String("policy-digest", "", "the acceptance policy digest (empty: acceptance is not evaluated)")
	requirePersist := fs.Bool("require-persistence", false, "the policy requires an attested persistence")
	evidence := fs.String("evidence", "", "the content-addressed evidence directory of evaluated steps (the trace directory's objects/)")
	claims := fs.String("claims", "", "execution identities verified before (JSON list of {execution_id, chain_hash}); a reuse fails")
	signKey := fs.String("sign-key", "", "a PKCS#8 PEM ed25519 key to sign the result with (it must hold verifier:attest in the bundle)")
	requireEffective := fs.Bool("require-effective-config", false, "make the effective-configuration claim mandatory (NO_CHECK is then a failure of the full acceptance)")
	var writePkgs []o1verify.WritePackage
	fs.Func("write-package", "a write evidence package as kind:directory:policyfile (kind update, create, resolution, delete, write-resolution, adoption or binding); repeatable", func(v string) error {
		p, err := writePackage(v)
		if err != nil {
			return err
		}
		writePkgs = append(writePkgs, p)
		return nil
	})
	requireWrite := fs.Bool("require-write-evidence", false, "make the write evidence claim mandatory (no package, a refused one or forking ledgers fail the full acceptance)")
	effectiveProfiles := fs.String("accept-effective-config-profile", "", "comma-separated effective-configuration profile digests the operator pinned")
	sendPolicies := fs.String("accept-send-policy", "", "comma-separated send policy digests the operator pinned (observation binding)")
	realizations := fs.String("accept-realization-context", "", "comma-separated realization context digests the operator pinned (observation binding)")
	stepTexts := fs.String("accept-step-text", "", "comma-separated sha256 digests of the step texts the operator pinned (input composition)")
	releasePolicy := fs.String("release-policy", "", "the operator's registry trust policy (schema release admission)")
	releasePin := fs.String("release-policy-digest", "", "the sha256:<hex> of the exact policy bytes the operator pinned")
	manifest := fs.String("materialization-manifest", "", "the author's signed materialisation input manifest")
	manifestSig := fs.String("materialization-signature", "", "the artifact:sign signature of the manifest")
	authored := fs.String("authored-document", "", "the authored document the manifest names")
	materialTrust := fs.String("materialization-trust", "", "the operator's bundle of who approves materialisation inputs")
	materialPin := fs.String("materialization-trust-digest", "", "the sha256:<hex> of the exact bundle bytes the operator pinned")
	primitive := fs.String("primitive-release", "", "the signed PrimitiveRelease record of the grammar")
	grammarDir := fs.String("grammar-dir", "", "the directory holding the grammar files under their paths in that record")
	primitivePolicy := fs.String("primitive-release-policy", "", "the operator's trust policy of primitive releases")
	primitivePin := fs.String("primitive-release-policy-digest", "", "the sha256:<hex> of the exact policy bytes the operator pinned")
	referencePolicy := fs.String("reference-policy", "", "the operator's pin of how a reference resolution is recomputed from the ledger of the write evidence ({realization_digest, scope_id, parent_schemas})")
	referencePin := fs.String("reference-policy-digest", "", "the sha256:<hex> of the exact reference policy bytes the operator pinned")
	pinned := fs.String("pinned-implementation", "", "comma-separated implementation digests the operator pinned")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(format string, a ...any) int { fmt.Fprintf(stderr, "o1verify: "+format+"\n", a...); return 2 }
	if *artifact == "" {
		return fail("--artifact is required")
	}
	doc, err := os.ReadFile(*artifact) // #nosec G304 -- operator-supplied input path
	if err != nil {
		return fail("%v", err)
	}

	impl, err := attest.RuntimeImplementationDigest()
	if err != nil {
		return fail("cannot compute the implementation digest: %v", err)
	}
	opt := o1verify.Options{Verifier: o1verify.VerifierInfo{ID: "o1verify", Version: "19", ImplementationDigest: impl}, PolicyDigest: *policy, PersistenceRequired: *requirePersist}

	opt.AcceptedSendPolicies, opt.AcceptedRealizationContexts = list(*sendPolicies), list(*realizations)
	opt.AcceptedStepTexts = list(*stepTexts)
	opt.AcceptedEffectiveConfigProfiles = list(*effectiveProfiles)
	opt.RequireEffectiveConfig = *requireEffective
	opt.WriteEvidence, opt.RequireWriteEvidence = writePkgs, *requireWrite
	opt.Now = now // the time of this process, never one the artifact states
	if *releasePolicy != "" || *releasePin != "" {
		raw, err := os.ReadFile(*releasePolicy) // #nosec G304 -- operator-supplied trust-domain path
		if err != nil {
			return fail("%v", err)
		}
		if opt.ReleasePolicy, err = registryrelease.AdmitPolicy(raw, *releasePin); err != nil {
			return fail("the release policy is not admitted: %v", err)
		}
	}

	if *referencePolicy != "" || *referencePin != "" {
		rp, err := loadReferencePolicy(*referencePolicy, *referencePin)
		if err != nil {
			return fail("the reference policy is not admitted: %v", err)
		}
		opt.ReferencePolicy = rp
	}

	// the Forms implementation is the one linked into this process, as its own build information names it
	opt.Forms = materialization.Linked(debug.ReadBuildInfo())
	if *materialTrust != "" || *materialPin != "" {
		raw, err := os.ReadFile(*materialTrust) // #nosec G304 -- operator-supplied trust-domain path
		if err != nil {
			return fail("%v", err)
		}
		if opt.MaterializationTrust, err = materialization.AdmitTrust(raw, *materialPin); err != nil {
			return fail("the materialisation trust is not admitted: %v", err)
		}
	}
	if *manifest != "" || *manifestSig != "" || *authored != "" {
		var supplied o1verify.Materialization
		for path, into := range map[string]*[]byte{*manifest: &supplied.Manifest, *manifestSig: &supplied.Signature, *authored: &supplied.Document} {
			raw, err := os.ReadFile(path) // #nosec G304 -- operator-supplied input path
			if err != nil {
				return fail("the materialisation inputs are the manifest, its signature and the authored document together: %v", err)
			}
			*into = raw
		}
		opt.Materialization = &supplied
	}

	if *primitivePolicy != "" || *primitivePin != "" {
		raw, err := os.ReadFile(*primitivePolicy) // #nosec G304 -- operator-supplied trust-domain path
		if err != nil {
			return fail("%v", err)
		}
		if opt.PrimitivePolicy, err = registryrelease.AdmitPolicy(raw, *primitivePin); err != nil {
			return fail("the primitive release policy is not admitted: %v", err)
		}
	}
	if *primitive != "" || *grammarDir != "" {
		supplied, err := primitiveRelease(*primitive, *grammarDir, opt.Materialization)
		if err != nil {
			return fail("%v", err)
		}
		opt.PrimitiveRelease = supplied
	}

	if *interactions != "" {
		if err := readJSON(*interactions, &opt.HostInteractions); err != nil {
			return fail("%v", err)
		}
	}
	for path, into := range map[string]*map[string]map[string]any{*decisions: &opt.AuthorizationDecisions, *contexts: &opt.ExecutionContexts} {
		if path == "" {
			continue
		}
		if err := readJSON(path, into); err != nil {
			return fail("%v", err)
		}
	}
	// The empty interaction list is a constant the verifier derives itself: a step without host calls needs no records file.
	if opt.HostInteractions == nil {
		opt.HostInteractions = map[string][]map[string]any{}
	}
	if emptyDigest, err := o1verify.InteractionsDigest(nil); err == nil {
		if _, given := opt.HostInteractions[emptyDigest]; !given {
			opt.HostInteractions[emptyDigest] = []map[string]any{}
		}
	}
	if *evidence != "" {
		// the verifier reads evidence; it does not make a store where there is none
		if info, err := os.Stat(*evidence); err != nil || !info.IsDir() {
			return fail("--evidence %s is not a directory", *evidence)
		}
		store, err := evidencestore.Open(*evidence)
		if err != nil {
			return fail("%v", err)
		}
		opt.Evidence = store
	}
	if *claims != "" {
		if err := readJSON(*claims, &opt.PriorClaims); err != nil {
			return fail("%v", err)
		}
	}
	var adm *trustbundle.Admitted
	if *bundlePath != "" {
		raw, err := os.ReadFile(*bundlePath) // #nosec G304 -- operator-supplied trust-domain path
		if err != nil {
			return fail("%v", err)
		}
		if adm, err = trustbundle.Admit(raw, trustbundle.Policy{PinnedDigest: *bundlePin}, trustbundle.State{}, now); err != nil {
			return fail("the trust bundle is not admitted: %v", err)
		}
		opt.AcceptedEvaluatorPolicies = adm.EvaluatorPolicies
	}
	if *persistence != "" {
		var p o1verify.Persistence
		if err := readJSON(*persistence, &p); err != nil {
			return fail("%v", err)
		}
		opt.Persistence = &p
		if p.Attestation != nil {
			if adm == nil || *material == "" {
				return fail("a persistence attestation needs --bundle (with --bundle-pin) and --attestation-material to be checked")
			}
			var m struct {
				Sig  string `json:"signature_b64"`
				SPKI string `json:"spki_b64"`
			}
			if err := readJSON(*material, &m); err != nil {
				return fail("%v", err)
			}
			sig, e1 := base64.StdEncoding.DecodeString(m.Sig)
			spki, e2 := base64.StdEncoding.DecodeString(m.SPKI)
			if e1 != nil || e2 != nil {
				return fail("the attestation material is not base64")
			}
			opt.Attestations = attest.RecorderVerifier{Authorities: adm.RecorderAttest, Lookup: func(d string) (attest.Material, bool) {
				return attest.Material{Signature: sig, SPKI: spki}, true // the verifier re-hashes it against signature_digest
			}}
		}
	}

	res := o1verify.Verify(doc, opt)
	out := map[string]any{"result": res}
	// what the caller adds to its claims list once it accepted this artifact
	if claim, ok := o1verify.ClaimOf(doc, opt.ExecutionContexts); ok {
		out["execution_claim"] = claim
	}
	if *signKey != "" {
		if adm == nil {
			return fail("--sign-key needs --bundle: the signer's authority comes from the bundle")
		}
		pemData, err := os.ReadFile(*signKey) // #nosec G304 -- operator-supplied key path
		if err != nil {
			return fail("%v", err)
		}
		block, _ := pem.Decode(pemData)
		if block == nil {
			return fail("--sign-key is not PEM")
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		priv, ok := k.(ed25519.PrivateKey)
		if err != nil || !ok {
			return fail("--sign-key must be a PKCS#8 ed25519 key")
		}
		spki, _ := x509.MarshalPKIXPublicKey(priv.Public())
		sr, err := attest.SignResult(res, spki, func(m []byte) ([]byte, error) { return ed25519.Sign(priv, m), nil })
		if err != nil {
			return fail("%v", err)
		}
		pins := map[string]bool{}
		for _, d := range strings.Split(*pinned, ",") {
			if d = strings.TrimSpace(d); d != "" {
				pins[d] = true
			}
		}
		attr, err := attest.VerifyResult(*sr, adm.VerifierAttest, pins) // refuse to emit a result its own key cannot stand behind
		if err != nil {
			return fail("the signing key is not authorised to attest this result: %v", err)
		}
		out["signature"] = map[string]any{"signer_key_id": sr.SignerKey, "alg": sr.Alg, "signature_b64": base64.StdEncoding.EncodeToString(sr.Signature),
			"spki_b64": base64.StdEncoding.EncodeToString(sr.SPKI), "implementation_pinned": attr.ImplementationPinned}
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return fail("%v", err)
	}
	if res.EvidenceVerdict != o1verify.VerdictVerified {
		return 1
	}
	return 0
}

// main runs the command against the process streams.
func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now())) }

// list splits a comma-separated flag; unset is no entry.
func list(v string) []string {
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

// loadReferencePolicy reads the operator's reference policy and admits it only if its exact bytes are the ones pinned.
func loadReferencePolicy(path, pin string) (*o1verify.ReferencePolicy, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-supplied trust-domain path
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	if got := "sha256:" + hex.EncodeToString(sum[:]); pin == "" || got != pin {
		return nil, fmt.Errorf("the policy is %s, the pin is %q", got, pin)
	}
	var in struct {
		Realization   string            `json:"realization_digest"`
		ScopeID       string            `json:"scope_id"`
		ParentSchemas map[string]string `json:"parent_schemas"`
		Relations     []struct {
			ObservedKind    string `json:"observed_kind"`
			Member          string `json:"member"`
			ParentOperation string `json:"parent_operation"`
		} `json:"relations"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, err
	}
	if in.Realization == "" || in.ScopeID == "" || len(in.ParentSchemas) == 0 {
		return nil, errors.New("a realization digest, a scope and at least one create operation with its schema are required")
	}
	policy := &o1verify.ReferencePolicy{Realization: in.Realization, ScopeID: in.ScopeID, ParentSchemas: in.ParentSchemas}
	kinds := map[string]bool{}
	for _, r := range in.Relations {
		if r.ObservedKind == "" || r.Member == "" || r.ParentOperation == "" {
			return nil, errors.New("a relation names the observed kind, the member of the answer and the create operation of the parent")
		}
		// the verifier judges one relation per observed kind; a second one would be admitted and never judged
		if kinds[r.ObservedKind] {
			return nil, fmt.Errorf("two relations are pinned for the observed kind %q: the verifier judges one relation per kind", r.ObservedKind)
		}
		kinds[r.ObservedKind] = true
		policy.Relations = append(policy.Relations, o1verify.RelationPin{ObservedKind: r.ObservedKind, Member: r.Member, ParentOperation: r.ParentOperation})
	}
	return policy, nil
}
