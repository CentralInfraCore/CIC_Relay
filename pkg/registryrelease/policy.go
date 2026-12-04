// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package registryrelease

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"regexp"
	"time"

	"centralrelay/pkg/strictjson"
)

// PolicyKind names the trust policy document.
const PolicyKind = "CICRegistryTrustPolicy"

// The states of an anchor (D3).
const (
	// AnchorCurrent: usable by a current admission.
	AnchorCurrent = "current"
	// AnchorHistorical: only for a historical check.
	AnchorHistorical = "historical"
	// AnchorWithdrawn: refused.
	AnchorWithdrawn = "withdrawn"
)

// The roles a signer may be authorised for.
const (
	// RoleRelease signs a release.
	RoleRelease = "release"
	// RoleCountersign countersigns it.
	RoleCountersign = "countersign"
)

// The kinds of a revocation (T5).
const (
	// RevokedAuthorization: the authorisation ended at the effective time.
	RevokedAuthorization = "authorization_ended"
	// RevokedCompromise: the key is compromised; without time evidence no signature of it can be told apart.
	RevokedCompromise = "key_compromised"
)

// Anchor is an externally pinned root certificate.
type Anchor struct {
	Certificate string `json:"certificate"`
	State       string `json:"state"`
}

// Signer authorises one identity, certificate subject and key, for one role in a window.
type Signer struct {
	Role      string `json:"role"`
	Subject   string `json:"subject"`
	SPKI      string `json:"spki_sha256"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
}

// Revocation ends the standing of a key.
type Revocation struct {
	SPKI      string `json:"spki_sha256"`
	Kind      string `json:"kind"`
	Effective string `json:"effective"`
}

// document is the policy as written.
type document struct {
	Kind          string       `json:"kind"`
	Version       int          `json:"version"`
	Anchors       []Anchor     `json:"anchors"`
	Intermediates []string     `json:"intermediates"`
	Signers       []Signer     `json:"signers"`
	Revocations   []Revocation `json:"revocations"`
}

// window is a signer's authorisation.
type window struct {
	Signer
	from, until time.Time
}

// Policy is an admitted trust policy. Nothing a release carries adds to it.
type Policy struct {
	// Digest is the sha256 of the exact policy bytes, the one the operator pinned.
	Digest        string
	anchors       []anchor
	intermediates *x509.CertPool
	signers       []window
	revocations   []revocation
}

// anchor is an admitted anchor.
type anchor struct {
	cert  *x509.Certificate
	state string
}

// revocation is an admitted revocation.
type revocation struct {
	Revocation
	effective time.Time
}

var (
	// spkiRE is the one writing of a key digest.
	spkiRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// timeRE is the one writing of a time.
	timeRE = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
)

// digestOf is the sha256:<hex> of bytes.
func digestOf(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }

// stamp reads the one timestamp form, UTC seconds.
func stamp(s string) (time.Time, error) {
	if !timeRE.MatchString(s) {
		return time.Time{}, fmt.Errorf("%q is not a UTC timestamp", s)
	}
	return time.Parse(time.RFC3339, s)
}

// certificate reads exactly one PEM certificate.
func certificate(text string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(text))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("not one PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// AdmitPolicy reads a trust policy whose exact bytes the operator pinned. Anything the policy format does not name is
// refused.
func AdmitPolicy(raw []byte, pinned string) (*Policy, error) {
	if got := digestOf(raw); got != pinned {
		return nil, fmt.Errorf("the policy is %s, the operator pinned %q", got, pinned)
	}
	if err := strictjson.Unique(raw); err != nil {
		return nil, err
	}
	var d document
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("data after the policy")
	}
	if d.Kind != PolicyKind || d.Version != 1 {
		return nil, fmt.Errorf("not a %s of version 1", PolicyKind)
	}
	p := &Policy{Digest: pinned, intermediates: x509.NewCertPool()}
	for i, a := range d.Anchors {
		c, err := certificate(a.Certificate)
		if err != nil {
			return nil, fmt.Errorf("anchor %d: %w", i, err)
		}
		if a.State != AnchorCurrent && a.State != AnchorHistorical && a.State != AnchorWithdrawn {
			return nil, fmt.Errorf("anchor %d: state %q", i, a.State)
		}
		p.anchors = append(p.anchors, anchor{cert: c, state: a.State})
	}
	for i, text := range d.Intermediates {
		c, err := certificate(text)
		if err != nil {
			return nil, fmt.Errorf("intermediate %d: %w", i, err)
		}
		p.intermediates.AddCert(c)
	}
	for i, s := range d.Signers {
		from, err1 := stamp(s.NotBefore)
		until, err2 := stamp(s.NotAfter)
		if (s.Role != RoleRelease && s.Role != RoleCountersign) || s.Subject == "" || !spkiRE.MatchString(s.SPKI) || err1 != nil || err2 != nil || !from.Before(until) {
			return nil, fmt.Errorf("signer %d is not complete", i)
		}
		p.signers = append(p.signers, window{Signer: s, from: from, until: until})
	}
	for i, r := range d.Revocations {
		at, err := stamp(r.Effective)
		if (r.Kind != RevokedAuthorization && r.Kind != RevokedCompromise) || !spkiRE.MatchString(r.SPKI) || err != nil {
			return nil, fmt.Errorf("revocation %d is not complete", i)
		}
		p.revocations = append(p.revocations, revocation{Revocation: r, effective: at})
	}
	if len(p.anchors) == 0 || len(p.signers) == 0 {
		return nil, fmt.Errorf("a policy without an anchor or a signer admits nothing")
	}
	return p, nil
}
