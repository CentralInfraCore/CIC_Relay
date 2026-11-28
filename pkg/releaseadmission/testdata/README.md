# Shared vectors and the reference oracle

`status-vectors.json` (21), `admission-vectors.json` (33 admission + 7 rotation) are the scratch, non-normative vector files of the
O-6 reference model (`poc-integration-2026-11-27/tests/release-status/`), copied byte for byte. `reference-results.json` is what the
Python reference model computes for every vector (codes, every claim, content and artifact digests, the advanced verifier state),
produced by `golden.py.txt` (a Python script kept as text so that the repository's Python gates do not treat it as repository code; rename to golden.py and run it next to the reference files) run in the directory of the reference files (Python 3.12, PyYAML). The Go package must reproduce all of it
(`releaseadmission_test.go`). Abstract signatures and the placeholder canonical form are the reference's; nothing here is a real
signature or a normative canonicalisation.

## The strict YAML profile corpus

`yaml-corpus.json` (71 cases) is run through two INDEPENDENT implementations of the contract CICYAMLv1 (`strictyaml.go` here and
`strict_yaml.py.txt`, a Python implementation over PyYAML's event stream that uses no implicit resolver); `yaml-corpus-python-results.json`
is the Python outcome. The Go test requires the same refusal category or the same content digest for every case, so neither
library's defaults decide the content identity.

| file | sha256 |
|---|---|
| status-vectors.json | a523d240d1e2b7ed2af20cfaf1ee83d7c60b528f851009aff42454dcedf8568c |
| admission-vectors.json | 9c0cd557f59f102ade3041be0078ddfa8465dc1dfb7232d85723b130362042ad |
| reference-results.json | 1f139dde7e0c0722c981badbf680f88d7fc89dda6bfe0687145a5ca6f22d7671 |
| golden.py.txt | a346223121d7cf92f7d48ec8fafc7813d41c949c8b2c3e021d18526d67047437 |
| yaml-corpus.json | 9fde3a7756caaccc22cc97110ecb61b8e10a58daf0303af441f7149975f0cad8 |
| strict_yaml.py.txt | c57b088a6d3fed943ceb2e4a0037b141c49ed1aa9d7675e6771de3633da3b98e |
| yaml-corpus-python-results.json | 76021fc9c6da3f28f775c6f96c99185b90facb27e6ae885c4085efa4cdb0ce65 |
