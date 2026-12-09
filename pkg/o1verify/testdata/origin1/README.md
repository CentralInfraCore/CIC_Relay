# Recorded ORIGIN-1 run

One workflow of two successful steps, recorded by `TestWP4E2E_RealEngineObservationOrigin` in the Relay's runtime with the
real binding module and evaluator (cic-primitive-engine `91c412d30fd4d510bcf0c9550125fcb84013f840`): a hand-written guest
reads the object through `cic-flow.send` (the provider is a stub) and states the observation, the binding module evaluates
it. Test keys and invented identifiers only. The files are the bytes the run wrote; `pins.json` holds the send policy and
realization context digests that run's operator gives the verifier.
