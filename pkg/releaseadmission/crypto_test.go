package releaseadmission

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Real signatures with test keys, end to end through Admit: the verdict is computed by CryptoVerifier over the exact artifact,
// role and key, and the AUTHORITY of the key comes from the pinned bundle.

type testKey struct {
	spki []byte
	id   string
	alg  string
	sign func(msg []byte) []byte
}

func edKey(t *testing.T) testKey {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return testKey{spki, KeyID(spki), AlgEd25519, func(m []byte) []byte { return ed25519.Sign(priv, m) }}
}

func ecKey(t *testing.T) testKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	require.NoError(t, err)
	return testKey{spki, KeyID(spki), AlgECDSAP256, func(m []byte) []byte {
		d := sha256.Sum256(m)
		sig, err := ecdsa.SignASN1(rand.Reader, k, d[:])
		require.NoError(t, err)
		return sig
	}}
}

const payload = "metadata:\n  version: v0.1.1\nspec:\n  policy:\n    modify:\n    - OU=adapters,O=cic\n"

func (k testKey) signature(role, artifact string) Signature {
	return Signature{Role: role, Signer: k.id, Chain: []string{"leaf", "root-CIC"}, Signs: artifact, Algorithm: k.alg, SPKI: k.spki,
		Value: k.sign(SignedBytes(artifact, role, k.id, k.alg)), CertNotAfter: "2026-12-31T12:00:00Z"}
}

// scenario builds a bundle in which the two keys hold artifact:sign and artifact:countersign, a signed artifact and a fresh head
func scenario(t *testing.T, author, countersigner testKey) (Input, *Bundle) {
	art := sha(payload)
	bundleRaw := `{"kind":"TrustBundle","version":5,"anchors":["root-CIC"],"authorities":[{"key_id":"` + author.id + `","roles":["artifact:sign"]},{"key_id":"` + countersigner.id + `","roles":["artifact:countersign"]},{"key_id":"k-status","roles":["release-status:issue"]}],` +
		`"required_roles":["artifact:sign","artifact:countersign"],"initial_checkpoint":{"min_head_sequence":5}}`
	b, err := ParseBundle(mustDecode(t, bundleRaw))
	require.NoError(t, err)
	pin, err := b.Digest()
	require.NoError(t, err)
	root, err := RootDigest(nil)
	require.NoError(t, err)
	head := mustDecode(t, `{"kind":"ReleaseStatusHead","sequence":9,"root_digest":"`+root+`","record_count":0,"issued_at":"2026-12-05T06:00:00Z","valid_until":"2026-12-07T12:00:00Z"}`)
	in := Input{
		Artifact: Artifact{Payload: payload, Signatures: []Signature{author.signature("artifact:sign", art), countersigner.signature("artifact:countersign", art)}},
		Verifier: CryptoVerifier{}, Schema: "network-space", Head: head, Bundle: b, Operator: Operator{PinnedBundleDigest: pin, MinimumBundleVersion: 4},
		Policy: Policy{MaxAge: 168 * time.Hour}, Now: ts(t, "2026-12-05T12:00:00Z"),
	}
	return in, b
}

func TestRealSignaturesAreAdmittedAndEveryTamperingIsNamed(t *testing.T) {
	for name, keys := range map[string][2]func(*testing.T) testKey{"ed25519": {edKey, edKey}, "ecdsa": {ecKey, ecKey}, "mixed": {edKey, ecKey}} {
		t.Run(name, func(t *testing.T) {
			author, counter := keys[0](t), keys[1](t)
			in, _ := scenario(t, author, counter)
			res := Admit(in)
			require.True(t, res.Admitted, "%v", res.Claims)
			assert.Equal(t, "ADMIT", res.Code)
			assert.Equal(t, sha(payload), res.ArtifactDigest)
		})
	}
}

func TestNoSignatureCanBeClaimedValidWithoutTheCryptography(t *testing.T) {
	author, counter, stranger := edKey(t), edKey(t), edKey(t)
	art := sha(payload)
	run := func(mut func(in *Input)) Result {
		in, _ := scenario(t, author, counter)
		mut(&in)
		return Admit(in)
	}
	cases := map[string]struct {
		mut  func(in *Input)
		want string
	}{
		"no verifier configured":        {func(in *Input) { in.Verifier = nil }, "SIGNATURE_INVALID"},
		"signature value flipped":       {func(in *Input) { in.Artifact.Signatures[0].Value[0] ^= 1 }, "SIGNATURE_INVALID"},
		"signature of another artifact": {func(in *Input) { in.Artifact.Signatures[0] = author.signature("artifact:sign", sha(payload+"x")) }, "SIGNATURE_INVALID"},
		"payload changed after signing": {func(in *Input) { in.Artifact.Payload = payload + "# edited\n" }, "SIGNATURE_INVALID"},
		"role swapped (domain separation)": {func(in *Input) {
			s := author.signature("artifact:countersign", art) // signed as countersign, presented as artifact:sign
			s.Role = "artifact:sign"
			in.Artifact.Signatures[0] = s
		}, "SIGNATURE_INVALID"},
		"algorithm relabelled":     {func(in *Input) { in.Artifact.Signatures[0].Algorithm = AlgECDSAP256 }, "SIGNATURE_INVALID"},
		"signer id is not the key": {func(in *Input) { in.Artifact.Signatures[0].Signer = counter.id }, "SIGNER_NOT_AUTHORIZED"},
		"signer id forged to the authorised key, another key presented": {func(in *Input) {
			s := stranger.signature("artifact:sign", art)
			s.Signer = author.id // claims the authorised identity with a key that is not it
			in.Artifact.Signatures[0] = s
		}, "SIGNATURE_INVALID"},
		"a valid signature by a key the bundle does not authorise": {func(in *Input) { in.Artifact.Signatures[0] = stranger.signature("artifact:sign", art) }, "SIGNER_NOT_AUTHORIZED"},
		"junk key material":             {func(in *Input) { in.Artifact.Signatures[0].SPKI = []byte("junk") }, "SIGNATURE_INVALID"},
		"countersignature missing":      {func(in *Input) { in.Artifact.Signatures = in.Artifact.Signatures[:1] }, "SIGNATURE_MISSING"},
		"chain not ending at an anchor": {func(in *Input) { in.Artifact.Signatures[0].Chain = []string{"leaf", "root-EMBEDDED"} }, "UNTRUSTED_ANCHOR"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res := run(c.mut)
			assert.False(t, res.Admitted)
			assert.Equal(t, c.want, res.Claims["authenticity"], "%v", res.Claims)
			assert.Equal(t, c.want, res.Code, "the authenticity claim is the first failing one")
		})
	}
	// positive control of the scenario helper itself
	assert.True(t, run(func(in *Input) {}).Admitted)
}

func TestTheAuthorityOfAKeyComesFromTheBundleNotFromTheKey(t *testing.T) {
	author, counter := edKey(t), edKey(t)
	in, _ := scenario(t, author, counter)
	// swap the roles in the bundle: the same valid signatures now belong to keys holding the other role
	raw := mustDecode(t, `{"kind":"TrustBundle","version":5,"anchors":["root-CIC"],"authorities":[{"key_id":"`+author.id+`","roles":["artifact:countersign"]},{"key_id":"`+counter.id+`","roles":["artifact:sign"]},{"key_id":"k-status","roles":["release-status:issue"]}],"required_roles":["artifact:sign","artifact:countersign"],"initial_checkpoint":{"min_head_sequence":5}}`)
	b, err := ParseBundle(raw)
	require.NoError(t, err)
	in.Bundle = b
	in.Operator.PinnedBundleDigest, _ = b.Digest()
	res := Admit(in)
	assert.False(t, res.Admitted)
	assert.Equal(t, "SIGNER_NOT_AUTHORIZED", res.Claims["authenticity"])
}

func TestRotationNeedsARealSignatureOverTheNewBundle(t *testing.T) {
	rotator := edKey(t)
	curRaw := `{"kind":"TrustBundle","version":5,"anchors":["r"],"authorities":[{"key_id":"` + rotator.id + `","roles":["trust-rotation"]}],"required_roles":[],"initial_checkpoint":{"min_head_sequence":1}}`
	nextRaw := `{"kind":"TrustBundle","version":6,"anchors":["r","r2"],"authorities":[{"key_id":"` + rotator.id + `","roles":["trust-rotation"]}],"required_roles":[],"initial_checkpoint":{"min_head_sequence":1}}`
	cur, err := ParseBundle(mustDecode(t, curRaw))
	require.NoError(t, err)
	next, err := ParseBundle(mustDecode(t, nextRaw))
	require.NoError(t, err)
	nd, _ := next.Digest()
	rot := Rotation{AuthorizedBy: rotator.id, Signs: nd, Signature: rotator.signature(RotationCapability, nd)}
	assert.Equal(t, "OK", AcceptRotation(cur, next, rot, CryptoVerifier{}))
	assert.Equal(t, "UNAUTHORIZED_ROTATION", AcceptRotation(cur, next, rot, nil), "no verifier")
	bad := rot
	bad.Signature = rotator.signature(RotationCapability, sha("another bundle"))
	assert.Equal(t, "UNAUTHORIZED_ROTATION", AcceptRotation(cur, next, bad, CryptoVerifier{}), "a signature over another digest")
	wrongRole := rot
	wrongRole.Signature = rotator.signature("artifact:sign", nd)
	wrongRole.Signature.Role = RotationCapability
	assert.Equal(t, "UNAUTHORIZED_ROTATION", AcceptRotation(cur, next, wrongRole, CryptoVerifier{}), "a signature made for another role")
	other := edKey(t)
	assert.Equal(t, "UNAUTHORIZED_ROTATION", AcceptRotation(cur, next, Rotation{AuthorizedBy: other.id, Signs: nd, Signature: other.signature(RotationCapability, nd)}, CryptoVerifier{}), "a key without the rotation authority")
	down, _ := ParseBundle(mustDecode(t, strings.Replace(nextRaw, `"version":6`, `"version":5`, 1)))
	dd, _ := down.Digest()
	assert.Equal(t, "ROTATION_DOWNGRADE", AcceptRotation(cur, down, Rotation{AuthorizedBy: rotator.id, Signs: dd, Signature: rotator.signature(RotationCapability, dd)}, CryptoVerifier{}))
	empty, _ := ParseBundle(mustDecode(t, strings.Replace(nextRaw, `"anchors":["r","r2"]`, `"anchors":[]`, 1)))
	ed, _ := empty.Digest()
	assert.Equal(t, "ROTATION_EMPTY_ANCHORS", AcceptRotation(cur, empty, Rotation{AuthorizedBy: rotator.id, Signs: ed, Signature: rotator.signature(RotationCapability, ed)}, CryptoVerifier{}))
}

func TestSignedBytesAreDomainSeparatedAndKeyIdentityIsTheSPKIDigest(t *testing.T) {
	a := SignedBytes("sha256:x", "artifact:sign", "k", AlgEd25519)
	assert.True(t, strings.HasPrefix(string(a), "CICRELSIGv1\nartifact_sha256=sha256:x\nrole=artifact:sign\nsigner_key_id=k\nsigner_alg=ed25519\n"))
	for _, other := range [][]byte{SignedBytes("sha256:y", "artifact:sign", "k", AlgEd25519), SignedBytes("sha256:x", "artifact:countersign", "k", AlgEd25519),
		SignedBytes("sha256:x", "artifact:sign", "k2", AlgEd25519), SignedBytes("sha256:x", "artifact:sign", "k", AlgECDSAP256)} {
		assert.NotEqual(t, a, other)
	}
	k := edKey(t)
	assert.Equal(t, KeyID(k.spki), k.id)
	assert.Regexp(t, `^sha256:[0-9a-f]{64}$`, k.id)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	spki, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	d := sha256.Sum256(SignedBytes("sha256:x", "artifact:sign", KeyID(spki), AlgECDSAP256))
	sig, _ := ecdsa.SignASN1(rand.Reader, p384, d[:])
	assert.False(t, CryptoVerifier{}.Verify(Signature{Role: "artifact:sign", Signer: KeyID(spki), Algorithm: AlgECDSAP256, SPKI: spki, Value: sig}, "sha256:x"), "only P-256")
}

// One key can never be both author and countersigner, and a key_id is unique: such a bundle is refused as a bundle, even if it is
// the pinned one and the key really signed both roles.
func TestAKeyCannotHoldTwoSeparatedRolesAndAKeyIDIsUnique(t *testing.T) {
	author, counter := edKey(t), edKey(t)
	base, _ := scenario(t, author, counter)
	admitWith := func(authorities string) Result {
		in := base
		raw := mustDecode(t, `{"kind":"TrustBundle","version":5,"anchors":["root-CIC"],"authorities":`+authorities+`,"required_roles":["artifact:sign","artifact:countersign"],"initial_checkpoint":{"min_head_sequence":5}}`)
		b, err := ParseBundle(raw)
		require.NoError(t, err)
		in.Bundle = b
		in.Operator.PinnedBundleDigest, _ = b.Digest()
		return Admit(in)
	}
	one := `[{"key_id":"` + author.id + `","roles":["artifact:sign","artifact:countersign"]},{"key_id":"k-status","roles":["release-status:issue"]}]`
	// the same key presents both signatures
	in2 := base
	in2.Artifact.Signatures = []Signature{author.signature("artifact:sign", sha(payload)), author.signature("artifact:countersign", sha(payload))}
	rawOne := mustDecode(t, `{"kind":"TrustBundle","version":5,"anchors":["root-CIC"],"authorities":`+one+`,"required_roles":["artifact:sign","artifact:countersign"],"initial_checkpoint":{"min_head_sequence":5}}`)
	bOne, err := ParseBundle(rawOne)
	require.NoError(t, err)
	in2.Bundle = bOne
	in2.Operator.PinnedBundleDigest, _ = bOne.Digest()
	res := Admit(in2)
	assert.False(t, res.Admitted)
	assert.Equal(t, "BUNDLE_INVALID", res.Code)
	assert.True(t, Admit(base).Admitted, "control: the separated scenario is admitted")

	dup := `[{"key_id":"` + author.id + `","roles":["artifact:sign"]},{"key_id":"` + author.id + `","roles":["release-status:issue"]},{"key_id":"` + counter.id + `","roles":["artifact:countersign"]}]`
	assert.Equal(t, "BUNDLE_INVALID", admitWith(dup).Code, "a repeated key_id")
	sep := `[{"key_id":"` + author.id + `","roles":["artifact:sign","release-status:issue"]},{"key_id":"` + counter.id + `","roles":["artifact:countersign"]}]`
	assert.Equal(t, "BUNDLE_INVALID", admitWith(sep).Code, "a key holding sign and release-status:issue")
	assert.True(t, admitWith(`[{"key_id":"`+author.id+`","roles":["artifact:sign"]},{"key_id":"`+counter.id+`","roles":["artifact:countersign"]},{"key_id":"k-status","roles":["release-status:issue"]}]`).Admitted, "control: separated keys")

	// the same invalid bundle cannot be rotated in
	cur, _ := ParseBundle(mustDecode(t, `{"kind":"TrustBundle","version":5,"anchors":["r"],"authorities":[{"key_id":"`+author.id+`","roles":["trust-rotation"]}],"required_roles":[],"initial_checkpoint":{"min_head_sequence":1}}`))
	bad, _ := ParseBundle(mustDecode(t, `{"kind":"TrustBundle","version":6,"anchors":["r"],"authorities":[{"key_id":"`+author.id+`","roles":["trust-rotation"]},{"key_id":"`+author.id+`","roles":["trust-rotation"]}],"required_roles":[],"initial_checkpoint":{"min_head_sequence":1}}`))
	d, _ := bad.Digest()
	assert.Equal(t, "ROTATION_INVALID_BUNDLE", AcceptRotation(cur, bad, Rotation{AuthorizedBy: author.id, Signs: d, Signature: author.signature(RotationCapability, d)}, CryptoVerifier{}))

	for name, raw := range map[string]string{"authorities is the old map form": `{"kind":"TrustBundle","version":5,"anchors":["r"],"authorities":{"k":["artifact:sign"]},"required_roles":[],"initial_checkpoint":{"min_head_sequence":1}}`,
		"entry without key_id":   `{"kind":"TrustBundle","version":5,"anchors":["r"],"authorities":[{"roles":["artifact:sign"]}],"required_roles":[],"initial_checkpoint":{"min_head_sequence":1}}`,
		"entry with an empty id": `{"kind":"TrustBundle","version":5,"anchors":["r"],"authorities":[{"key_id":"","roles":[]}],"required_roles":[],"initial_checkpoint":{"min_head_sequence":1}}`,
		"entry roles not a list": `{"kind":"TrustBundle","version":5,"anchors":["r"],"authorities":[{"key_id":"k","roles":"artifact:sign"}],"required_roles":[],"initial_checkpoint":{"min_head_sequence":1}}`,
		"entry is not an object": `{"kind":"TrustBundle","version":5,"anchors":["r"],"authorities":["k"],"required_roles":[],"initial_checkpoint":{"min_head_sequence":1}}`} {
		_, err := ParseBundle(mustDecode(t, raw))
		assert.Error(t, err, name)
	}
}
