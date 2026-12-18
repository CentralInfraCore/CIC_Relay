# Recorded ORIGIN-1 run, verdict schema version 4

The run of `origin1/` repeated with the evaluator of the final candidate, recorded by `TestWP4E2E_RealEngineObservationOrigin`. Test keys and invented
identifiers only; `pins.json` holds the digests that run's operator gives the verifier. `origin1/` stays, byte for byte, as the evidence of the
earlier contract (verdict schema version 2): it is judged by the verifier of its time, not by this one.

**Evaluator and build.** The evaluator is the published cic-primitive-engine `91c412d30fd4d510bcf0c9550125fcb84013f840` (source tree `c869cd27a9c49a0b729fd85addc6b532d52d9b0f`), built with the pinned Go image
(`golang@sha256:957952ae74dc010608717144399a59a2c6e82ea03d63be1c7ff6577c5a135f93`, `-trimpath`) to `sha256:16089aba96fd69741b93f014008d6bc97d4646e239fba8c75b3def47f81c9eef`. The run is the acceptance run of
`scripts/engine_vertical_slice.sh` at the Relay commit `b67e281cf1a74d5b080d6370fdd999b74689621f` with the Oracle module `a59e0fc473dbc8073dba64c5ba7caf9bf48d69c3`. The binding module `bind.wasm` of that build has the raw
digest `sha256:541ba1608e4a4d738897e22a9e2d219ed5bd64e4dab2470f6152c9273b72e030`; the `executed_digest` of the record is the digest of its canonical (stripped) form (`wasmcanon.ExecutedDigest`),
`sha256:91509c2bc175f92d102ff24a5b2297f3945152357c82a7c4aef75d9d6eca8407`. Not measured: other Go toolchains.
An earlier recording of this run, made with an unpublished evaluator build, is kept in the original archive and is not part of this tree.
The run has two executed modules: the binding module (above) and the hand-written guest of the test, whose `executed_digest` is
`sha256:8233e8d4913dd9baed226e75ab15d5c5120218ca90a48eb65219a8867b10c275` (not reproduced separately).
