# Recorded ORIGIN-1 run

One workflow of two successful steps, recorded by `TestWP4E2E_RealEngineObservationOrigin` in the Relay's runtime with the
real binding module and evaluator (cic-primitive-engine `91c412d30fd4d510bcf0c9550125fcb84013f840`): a hand-written guest
reads the object through `cic-flow.send` (the provider is a stub) and states the observation, the binding module evaluates
it. Test keys and invented identifiers only. The files are the bytes the run wrote; `pins.json` holds the send policy and
realization context digests that run's operator gives the verifier.

**Reprodukció.** A kötési modul és az evaluátor a `scripts/engine_vertical_slice.sh` pinelt Go image-ével (`golang@sha256:957952ae74dc010608717144399a59a2c6e82ea03d63be1c7ff6577c5a135f93`)
épült, `-trimpath`-szal. Mért: a `bind.wasm` nyers digestje `sha256:dcfbe2da58522f06f94b93e36deae8acdeb9fcfaed6232629cd079bd600ee78d`; a rekordban szereplő
`executed_digest` a modul **kanonizált** (lecsupaszított) alakjának digestje (`wasmcanon.ExecutedDigest`), és ez `sha256:be9ee138957c98a4735f1bce633696c29165add92bd61647b605636b92c078c6`,
bitre azonos a rögzítettel. Nem mért: más Go-toolchainnel épített modul digestje.
