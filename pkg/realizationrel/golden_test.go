package realizationrel

import (
	"encoding/json"
	"os"
	"testing"
)

// TestGoldenVectorsMatchIndependentScript reads the vectors, runs the Go code on the same inputs and compares every
// intermediate with the output of testdata/make_realization_vectors.py (python3 -I, stdlib only), which shares no code with this package.
func TestGoldenVectorsMatchIndependentScript(t *testing.T) {
	var in []struct {
		Name     string          `json:"name"`
		Contract json.RawMessage `json:"contract"`
		Observed json.RawMessage `json:"observed"`
		SCS      json.RawMessage `json:"scs"`
	}
	var want []map[string]string
	for path, dst := range map[string]any{"testdata/vectors-input.json": &in, "testdata/vectors-expected.json": &want} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, dst); err != nil {
			t.Fatal(err)
		}
	}
	if len(in) != len(want) || len(in) < 5 {
		t.Fatalf("vectors: %d inputs, %d expected", len(in), len(want))
	}
	for i, v := range in {
		t.Run(v.Name, func(t *testing.T) {
			w := want[i]
			if w["name"] != v.Name {
				t.Fatalf("vector order: %s", w["name"])
			}
			digest, err := DigestOf(v.Contract)
			ok(t, err)
			a, err := Admit(v.Contract, []string{digest})
			ok(t, err)
			if string(a.Canonical()) != w["contract_canonical"] || a.Digest() != w["contract_digest"] {
				t.Fatalf("contract: %s %s", a.Canonical(), a.Digest())
			}
			scs, err := ParseSCS(v.SCS)
			ok(t, err)
			sc, _ := scs.Canonical()
			sd, _ := scs.Digest()
			if string(sc) != w["scs_canonical"] || sd != w["scs_digest"] {
				t.Fatalf("scs: %s %s", sc, sd)
			}
			obs, err := ParseObserved(v.Observed)
			ok(t, err)
			e, err := Derive(a, obs, scs)
			ok(t, err)
			d, sent, err := ComputeDigests(a, e.Value)
			ok(t, err)
			if string(e.CanonicalBytes) != w["body_canonical"] || string(sent) != w["body_canonical"] {
				t.Fatalf("body: %s", e.CanonicalBytes)
			}
			if e.CanonicalPRRDigest != w["canonical_prr_digest"] || d.CanonicalPRR != w["canonical_prr_digest"] {
				t.Fatalf("canonical_prr_digest %s", e.CanonicalPRRDigest)
			}
			if d.RequestBodySHA256 != w["request_body_sha256"] || d.SerializerID != w["serializer_id"] {
				t.Fatalf("request_body_sha256 %s", d.RequestBodySHA256)
			}
			// the verifier's view of the same request
			ok(t, VerifySent(a, w["canonical_prr_digest"], sent, d))
			// and a candidate with the module's own spelling (indented) is accepted but never sent as is
			var pretty []byte
			pretty, _ = json.MarshalIndent(e.Value, "", "   ")
			sd2, err := Compare(a, e, pretty)
			ok(t, err)
			if string(sd2.Bytes) != w["body_canonical"] {
				t.Fatal("sent bytes are not the host serialization")
			}
		})
	}
}
