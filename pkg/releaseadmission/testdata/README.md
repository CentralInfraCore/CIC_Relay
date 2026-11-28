# Shared vectors and the reference oracle

`status-vectors.json` (21), `admission-vectors.json` (33 admission + 7 rotation) are the scratch, non-normative vector files of the
O-6 reference model (`poc-integration-2026-11-27/tests/release-status/`), copied byte for byte. `reference-results.json` is what the
Python reference model computes for every vector (codes, every claim, content and artifact digests, the advanced verifier state),
produced by `golden.py` run in the directory of the reference files (Python 3.12, PyYAML). The Go package must reproduce all of it
(`releaseadmission_test.go`). Abstract signatures and the placeholder canonical form are the reference's; nothing here is a real
signature or a normative canonicalisation.

| file | sha256 |
|---|---|
| status-vectors.json | a523d240d1e2b7ed2af20cfaf1ee83d7c60b528f851009aff42454dcedf8568c |
| admission-vectors.json | 9c0cd557f59f102ade3041be0078ddfa8465dc1dfb7232d85723b130362042ad |
| reference-results.json | 1f139dde7e0c0722c981badbf680f88d7fc89dda6bfe0687145a5ca6f22d7671 |
| golden.py | a346223121d7cf92f7d48ec8fafc7813d41c949c8b2c3e021d18526d67047437 |
