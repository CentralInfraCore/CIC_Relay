# Recorded ORIGIN-1 run

One workflow of two successful steps, recorded by `TestWP4E2E_RealEngineObservationOrigin` in the Relay's runtime with the
real binding module and evaluator (cic-primitive-engine `109d3e2b57b7b21bef3c5e29e2f2335e422b9860`): a hand-written guest
reads the object through `cic-flow.send` (the provider is a stub) and states the observation, the binding module evaluates
it. Test keys and invented identifiers only. The files are the bytes the run wrote; `pins.json` holds the send policy and
realization context digests that run's operator gives the verifier.
