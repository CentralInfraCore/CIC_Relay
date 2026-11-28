package releaseadmission

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
)

// Algorithm names, as in the module envelope and the profile signature.
const (
	// AlgECDSAP256 is ecdsa over P-256 with sha256, ASN.1 DER signature.
	AlgECDSAP256 = "ecdsa-p256-sha256"
	// AlgEd25519 is ed25519.
	AlgEd25519 = "ed25519"
)

// SignedBytes is the byte-exact input of a release signature. It names the artifact, the role AND the signer's key and
// algorithm, so a signature made for one role (artifact:sign) cannot be presented as another (artifact:countersign), and a
// signature cannot be lifted to another artifact.
//
//	CICRELSIGv1
//	artifact_sha256=sha256:<hex>
//	role=<role>
//	signer_key_id=<sha256:<hex> of the DER SPKI>
//	signer_alg=<algorithm>
func SignedBytes(artifactDigest, role, keyID, alg string) []byte {
	return []byte("CICRELSIGv1\nartifact_sha256=" + artifactDigest + "\nrole=" + role + "\nsigner_key_id=" + keyID + "\nsigner_alg=" + alg + "\n")
}

// KeyID is the key identity: sha256:<hex> of the DER SubjectPublicKeyInfo.
func KeyID(spki []byte) string {
	s := sha256.Sum256(spki)
	return "sha256:" + hex.EncodeToString(s[:])
}

// CryptoVerifier is the production SignatureVerifier. A signature is valid only if the signer id IS the identity of the
// presented key, the algorithm matches the key type, and the signature verifies over SignedBytes for exactly this artifact and
// role. The key's AUTHORITY is not decided here: that comes from the pinned bundle (Bundle.holds), never from the key.
type CryptoVerifier struct{}

// Verify implements SignatureVerifier.
func (CryptoVerifier) Verify(sig Signature, artifactDigest string) bool {
	if sig.Signer != KeyID(sig.SPKI) {
		return false
	}
	pub, err := x509.ParsePKIXPublicKey(sig.SPKI)
	if err != nil {
		return false
	}
	msg := SignedBytes(artifactDigest, sig.Role, sig.Signer, sig.Algorithm)
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if sig.Algorithm != AlgECDSAP256 || k.Curve != elliptic.P256() {
			return false
		}
		d := sha256.Sum256(msg)
		return ecdsa.VerifyASN1(k, d[:], sig.Value)
	case ed25519.PublicKey:
		return sig.Algorithm == AlgEd25519 && ed25519.Verify(k, msg, sig.Value)
	}
	return false
}
