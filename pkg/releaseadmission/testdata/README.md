# Shared vectors and the reference oracle

`status-vectors.json` (21), `admission-vectors.json` (37 admission + 9 rotation) are the scratch, non-normative vector files of the
O-6 reference model (`poc-integration-2026-11-27/tests/release-status/`), copied byte for byte. `reference-results.json` is what the
Python reference model computes for every vector (codes, every claim, content and artifact digests, the advanced verifier state),
produced by `python -m tools.releaseadmission_ref.generate_results pkg/releaseadmission/testdata <out.json>` (the Python reference model in `tools/releaseadmission_ref/`: executable code under the repository's Python gates, with `tests/test_tools/test_releaseadmission_ref.py` proving the checked-in results are exactly its output; Python 3.12, PyYAML). The Go package must reproduce all of it
(`releaseadmission_test.go`). Abstract signatures and the placeholder canonical form are the reference's; nothing here is a real
signature or a normative canonicalisation.

## The strict YAML profile corpus

`yaml-corpus.json` (71 cases) is run through two INDEPENDENT implementations of the contract CICYAMLv1 (`strictyaml.go` here and
`tools/releaseadmission_ref/strict_yaml.py`, a Python implementation over PyYAML's event stream that uses no implicit resolver); `yaml-corpus-python-results.json`
is the Python outcome. The Go test requires the same refusal category or the same content digest for every case, so neither
library's defaults decide the content identity.

| file | sha256 |
|---|---|
| status-vectors.json | a523d240d1e2b7ed2af20cfaf1ee83d7c60b528f851009aff42454dcedf8568c |
| admission-vectors.json | 2381653ab15e1f9de623f87cfb8c0a6b237715e76110b00db7f5d2ee697e6c58 |
| reference-results.json | cd4fbbab3f8d2da235a60c5e16b276d3e2f80c992b12c7103836ee4c5c3f66bc |
| yaml-corpus.json | 9fde3a7756caaccc22cc97110ecb61b8e10a58daf0303af441f7149975f0cad8 |
| yaml-corpus-python-results.json | 76021fc9c6da3f28f775c6f96c99185b90facb27e6ae885c4085efa4cdb0ce65 |
