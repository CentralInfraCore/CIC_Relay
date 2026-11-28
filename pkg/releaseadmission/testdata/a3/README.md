# A3 fixtures: the three PoC schema candidates and the releases they replace

`candidate/` are the three UNSIGNED candidates of the finding REG-2026-001 round 7 (`network-space` v0.1.1, `subnet` v0.1.1,
`network-interface` v0.4.5), byte for byte; `old/` are the registry releases they replace (cic-schema-registry `main` `3d493d5`:
`network-space` v0.1.0, `subnet` v0.1.0, `network-interface` v0.4.4), byte for byte. They are PAYLOAD fixtures: the test signs them
with TEST keys, there is no real signature or countersignature on any of them.

| file | sha256 |
|---|---|
| candidate/network-interface.yaml | 0ac8186d2b9340497da4f6d5555f50132ae7f0d1c4f05629cb5267a5e824d597 |
| candidate/network-space.yaml | c18e4ccee2689e3e597ad8e7c4fca3905d1b2933097f3c865e9253ed2a3dcea0 |
| candidate/subnet.yaml | a6d67f27893d1d94c985eac1a162f23e49d3212cbe0488f3687fbc166995591f |
| old/network-interface.yaml | 4fd5e18492ed159a94492250a2607c05aeb270ce902547949a1cbdfb13bf62fa |
| old/network-space.yaml | 11745f42488f93a3a4cb1d4dbc300919b7c11f6fcd8f53e8523f3ea5cf2468a8 |
| old/subnet.yaml | e1b20d957a4cc27afd8599c7da8776a0cf2ac0985bb984f19a8e31040097f3ac |
