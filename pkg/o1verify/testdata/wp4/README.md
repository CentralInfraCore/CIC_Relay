# Recorded WP4 run

One successful step of the real binding module (`cmd/cic-bind-module`) with the real evaluator (cic-primitive-engine
`91c412d30fd4d510bcf0c9550125fcb84013f840`), recorded by `TestWP4E2E_RealEngineBindingModule` in the Relay's runtime:
the signed chain's artifact and records, and the evidence objects. Test keys and invented identifiers only. The files are
the bytes the run wrote; `accepted.txt` is the evaluator policy digest that run's trust list held.

**Reprodukció.** A kötési modul és az evaluátor a `scripts/engine_vertical_slice.sh` pinelt Go image-ével (`golang@sha256:957952ae74dc010608717144399a59a2c6e82ea03d63be1c7ff6577c5a135f93`)
épült, `-trimpath`-szal. Mért: a `bind.wasm` nyers digestje `sha256:dcfbe2da58522f06f94b93e36deae8acdeb9fcfaed6232629cd079bd600ee78d`; a rekordban szereplő
`executed_digest` a modul **kanonizált** (lecsupaszított) alakjának digestje (`wasmcanon.ExecutedDigest`), és ez `sha256:be9ee138957c98a4735f1bce633696c29165add92bd61647b605636b92c078c6`,
bitre azonos a rögzítettel. Nem mért: más Go-toolchainnel épített modul digestje.
