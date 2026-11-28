# Fixtures and provenance

- `vcn-v1/<case>/`: the shared VCN fixture of the primitive engine (`cic-primitive-engine` `main` `c785a19`, `fixtures/vcn-v1/cases`):
  the raw OCI answer (`response.json` or `error.json`) and `expected.observed.oci.json`, the observed state with coverage that the
  OCI module's own `normalizeObserved` produces for it (copied from `expected/observed.oci.json`, unchanged).
- `coverage-rules.json`: the provider's coverage rules per kind (field names, JSON types, input-only, derivation sources, which
  omissions mean "not set"), dumped from the module's contract tables (`cic-module-oracle-cloud` integration/o1 `6f59c5e`:
  `resourceContracts`, `correspondences`, `unsetWhenOmitted`) by a throw-away test in the module (`dump_rules_test.go.txt`).
  The rules are DATA the operator pins by digest; the Relay applies them and invents none.
