// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

// Package registryrelease verifies a signed schema file of cic-schema-registry in the format that registry signs today,
// against a trust policy the operator pins (D2, D3). No new signature format is introduced.
//
// Seven requirements are judged one by one: the content is what was signed and nothing outside it is uncovered; the
// release signature and the countersignature verify over it; both certificates chain, through intermediates the policy
// supplies, to an anchor the policy pins; both identities are authorised for their role and are not one another; and
// certificates, authorisations and revocations allow it at the time of the check. The certificates a file carries are
// never trusted for being there.
//
// Only the current check can succeed. Admitting a release as of a past time needs independent time evidence, which this
// package does not verify, so a historical check refuses. The unsigned members of the signature blocks are not evidence
// of anything. Nothing here shows that a policy is the right one: that is the pin's.
package registryrelease

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"regexp"
	"slices"
	"time"
)

// Refusal codes.
const (
	// CodeMalformed: the file is too large or not one readable YAML mapping without repeated keys.
	CodeMalformed = "MALFORMED_FILE"
	// CodeNotSigned: there is no signature block.
	CodeNotSigned = "NOT_SIGNED"
	// CodeUnsupportedEnvelope: the file is signed under another envelope, which is not verified here.
	CodeUnsupportedEnvelope = "UNSUPPORTED_ENVELOPE"
	// CodeUncovered: something in the file is covered by no signature.
	CodeUncovered = "UNCOVERED_CONTENT"
	// CodeBuildHash: the content is not what build_hash names.
	CodeBuildHash = "BUILD_HASH_MISMATCH"
	// CodeSignature: a signature is not readable or does not verify.
	CodeSignature = "SIGNATURE_INVALID"
	// CodePayload: the countersignature does not say it signs the build hash.
	CodePayload = "PAYLOAD_BINDING_UNSUPPORTED"
	// CodeCertificate: a certificate is not readable or its key is not an EC key.
	CodeCertificate = "CERTIFICATE_INVALID"
	// CodeChain: no chain through the policy's intermediates to one of its anchors, valid at the time of the check.
	CodeChain = "CHAIN_NOT_ANCHORED"
	// CodeAnchorState: the chain ends only in anchors that a current check may not use.
	CodeAnchorState = "ANCHOR_NOT_CURRENT"
	// CodeRootDisagrees: the root the file carries is not the anchor the chain ends in.
	CodeRootDisagrees = "CARRIED_ROOT_DISAGREES"
	// CodeUnauthorized: the policy does not authorise this identity for the role at the time of the check.
	CodeUnauthorized = "SIGNER_NOT_AUTHORIZED"
	// CodeSameSigner: release and countersignature come from one identity or one key.
	CodeSameSigner = "ROLES_NOT_SEPARATED"
	// CodeRevoked: a revocation applies to a signing key.
	CodeRevoked = "SIGNER_REVOKED"
	// CodeTimeEvidence: a historical check needs time evidence, and none is verified here.
	CodeTimeEvidence = "TIME_EVIDENCE_REQUIRED"
	// CodeNotEvaluated: the requirement could not be judged, because an earlier one failed.
	CodeNotEvaluated = "NOT_EVALUATED"
)

// The requirements, each judged on its own.
const (
	// CheckContent: the content is what was signed and nothing is uncovered.
	CheckContent = "content_integrity"
	// CheckReleaseSignature: the release signature verifies.
	CheckReleaseSignature = "release_signature"
	// CheckCountersignature: the countersignature verifies.
	CheckCountersignature = "countersignature"
	// CheckChain: both certificates chain to a pinned anchor.
	CheckChain = "certificate_chain"
	// CheckAuthorization: both identities are authorised, and separate.
	CheckAuthorization = "signer_authorization"
	// CheckRevocation: no revocation applies.
	CheckRevocation = "revocation"
	// CheckTime: the check's time semantics is satisfied.
	CheckTime = "time_semantics"
)

// checks is the fixed order of the requirements.
var checks = []string{CheckContent, CheckReleaseSignature, CheckCountersignature, CheckChain, CheckAuthorization, CheckRevocation, CheckTime}

// Check is the outcome of one requirement; Code is empty exactly when it holds.
type Check struct {
	ID   string `json:"id"`
	Code string `json:"code,omitempty"`
}

// Identity is a signer as the verified certificate names it.
type Identity struct {
	Subject string `json:"subject"`
	SPKI    string `json:"spki_sha256"`
}

// Result is the outcome of a check. Admitted is true only if every requirement holds.
type Result struct {
	Admitted bool    `json:"admitted"`
	Checks   []Check `json:"checks"`
	// PolicyDigest is the pinned policy the result rests on.
	PolicyDigest string `json:"policy_digest"`
	// ContentDigest is the sha256 of the signed bytes; set when the content check holds.
	ContentDigest string `json:"content_digest,omitempty"`
	// Content is the signed bytes themselves, the only part of the file the signatures say anything about; set only on an
	// admitted release.
	Content []byte `json:"-"`
	// Release and Countersign are the authorised identities; set only on an admitted release.
	Release     *Identity `json:"release,omitempty"`
	Countersign *Identity `json:"countersign,omitempty"`
}

// Code returns the code of a requirement.
func (r Result) Code(id string) string {
	for _, c := range r.Checks {
		if c.ID == id {
			return c.Code
		}
	}
	return CodeNotEvaluated
}

// Mode is the time semantics of a check.
type Mode int

const (
	// Current asks whether the release is acceptable now.
	Current Mode = iota
	// Historical asks whether it was acceptable then; it needs time evidence.
	Historical
)

// signer is one of the two signatures with its certificate.
type signer struct {
	role     string
	cert     *x509.Certificate
	identity Identity
	roots    []anchor // the anchors a chain of the certificate ends in
}

// signatureRE is the writing of a signature: the signing service's key version, then standard base64.
var signatureRE = regexp.MustCompile(`^vault:v[0-9]+:([A-Za-z0-9+/]+=*)$`)

// verifySignature checks an ECDSA signature over the content digest with the certificate's key.
func verifySignature(cert *x509.Certificate, digest []byte, text string) string {
	key, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return CodeCertificate
	}
	m := signatureRE.FindStringSubmatch(text)
	if m == nil {
		return CodeSignature
	}
	der, err := base64.StdEncoding.Strict().DecodeString(m[1])
	if err != nil || !ecdsa.VerifyASN1(key, digest, der) {
		return CodeSignature
	}
	return ""
}

// read parses a signing certificate and checks its signature.
func read(role, certText, signature string, digest []byte) (*signer, string) {
	cert, err := certificate(certText)
	if err != nil {
		return nil, CodeCertificate
	}
	s := &signer{role: role, cert: cert, identity: Identity{Subject: cert.Subject.String(), SPKI: digestOf(cert.RawSubjectPublicKeyInfo)}}
	return s, verifySignature(cert, digest, signature)
}

// chain finds the policy anchors the certificate chains to at the time given.
func (p *Policy) chain(s *signer, now time.Time) string {
	roots := x509.NewCertPool()
	for _, a := range p.anchors {
		roots.AddCert(a.cert)
	}
	chains, err := s.cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: p.intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return CodeChain
	}
	current := false
	for _, c := range chains {
		for _, a := range p.anchors {
			if a.cert.Equal(c[len(c)-1]) {
				if a.state == AnchorWithdrawn {
					return CodeAnchorState // a withdrawn anchor refuses, whatever other path there is
				}
				if a.state == AnchorCurrent {
					current = true
					s.roots = append(s.roots, a)
				}
			}
		}
	}
	if !current {
		return CodeAnchorState
	}
	return ""
}

// authorized reports whether the policy authorises the identity for the role at the time.
func (p *Policy) authorized(s *signer, now time.Time) bool {
	return slices.ContainsFunc(p.signers, func(w window) bool {
		return w.Role == s.role && w.Subject == s.identity.Subject && w.SPKI == s.identity.SPKI && !now.Before(w.from) && now.Before(w.until)
	})
}

// revoked reports whether a revocation applies to the key at the time. A compromised key is refused whatever the
// effective time: without time evidence no signature can be shown to be older than the compromise.
func (p *Policy) revoked(s *signer, now time.Time) bool {
	return slices.ContainsFunc(p.revocations, func(r revocation) bool {
		return r.SPKI == s.identity.SPKI && (r.Kind == RevokedCompromise || !now.Before(r.effective))
	})
}

// carriedRoot checks that the root certificate the file carries is one of the anchors the countersigner chains to. It is
// never a source of trust; a file that names another root than the one it is accepted under is refused.
func carriedRoot(text string, s *signer) bool {
	at := bytes.Index([]byte(text), []byte("-----BEGIN CERTIFICATE-----"))
	if at < 0 {
		return false
	}
	c, err := certificate(text[at:])
	return err == nil && slices.ContainsFunc(s.roots, func(a anchor) bool { return a.cert.Equal(c) })
}

// Verify judges a signed file against the policy, at the time given.
func Verify(raw []byte, p *Policy, mode Mode, now time.Time) Result {
	codes := map[string]string{}
	for _, id := range checks {
		codes[id] = CodeNotEvaluated
	}
	res := Result{PolicyDigest: p.Digest}
	file, code := split(raw)
	var signers []*signer
	carriedText := ""
	if code != "" {
		codes[CheckContent] = code
	} else {
		codes[CheckContent] = ""
		if file.blocks.Release.BuildHash != base64.StdEncoding.EncodeToString(file.digest[:]) {
			codes[CheckContent] = CodeBuildHash
		} else {
			res.ContentDigest = digestOf(file.content)
		}
		release, rc := read(RoleRelease, file.blocks.Release.CreatedBy.Certificate, file.blocks.Release.Sign, file.digest[:])
		counter, cc := read(RoleCountersign, file.blocks.Countersign.Authority.Certificate, file.blocks.Countersign.Sign, file.digest[:])
		if file.blocks.Countersign.SignedPayload != "build_hash" {
			cc = CodePayload
		}
		codes[CheckReleaseSignature], codes[CheckCountersignature] = rc, cc
		if release != nil && counter != nil {
			signers = []*signer{release, counter}
			carriedText = file.blocks.Countersign.Authority.RootCertificate
		}
	}
	res.conclude(p, signers, carriedText, mode, now, codes)
	if res.Admitted {
		res.Content = file.content
	}
	return res
}

// conclude judges what rests on the certificates and the time, and sums the requirements up in their fixed order.
func (res *Result) conclude(p *Policy, signers []*signer, carried string, mode Mode, now time.Time, codes map[string]string) {
	if signers != nil {
		p.judge(signers, carried, now, codes)
	}
	if mode == Current {
		codes[CheckTime] = ""
	} else {
		codes[CheckTime] = CodeTimeEvidence
	}
	res.Admitted = true
	for _, id := range checks {
		res.Checks = append(res.Checks, Check{ID: id, Code: codes[id]})
		res.Admitted = res.Admitted && codes[id] == ""
	}
	if res.Admitted {
		res.Release, res.Countersign = &signers[0].identity, &signers[1].identity
	}
}

// judge evaluates the requirements that rest on the two certificates.
func (p *Policy) judge(signers []*signer, carried string, now time.Time, codes map[string]string) {
	codes[CheckChain], codes[CheckAuthorization], codes[CheckRevocation] = "", "", ""
	for _, s := range signers {
		if c := p.chain(s, now); c != "" && codes[CheckChain] == "" {
			codes[CheckChain] = c
		}
		if !p.authorized(s, now) {
			codes[CheckAuthorization] = CodeUnauthorized
		}
		if p.revoked(s, now) {
			codes[CheckRevocation] = CodeRevoked
		}
	}
	if codes[CheckChain] == "" && !carriedRoot(carried, signers[1]) {
		codes[CheckChain] = CodeRootDisagrees
	}
	if a, b := signers[0].identity, signers[1].identity; a.SPKI == b.SPKI || a.Subject == b.Subject {
		codes[CheckAuthorization] = CodeSameSigner
	}
}
