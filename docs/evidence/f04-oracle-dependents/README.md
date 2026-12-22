# F-04 Oracle integration: measured evidence (baseline `f04o`)

Local isolated demonstration, synthetic provider, pinned Relay code `e4f384e` (binary sha256 `61c67fc75e0a7ed86b6bb9f81c5600e761d4335453e2444eb647ec17b954efec`), Oracle module `88f8f105` (cic-module-oracle-cloud#64), locally built WASM with the pinned builder (executed identity equal to the earlier local WASM; the signed `module/module.wasm` is not replaced). Nothing here is a real-OCI measurement.

* `dependents-controls.result.tsv`: 18/18 PASS on the running relay. Per kind (VCN, subnet, instance): an external dependent unknown to the ledger, a listing that continues, no evidence, forged evidence, a dependents list of the caller's own: all refused with **zero provider writes**; the positive control deletes, closes on the host's read of the absence, and is exactly one provider write. 42 provider calls in the run, 6 writes (3 creates, 3 deletes).
* `dependents-offline.result.tsv`: 6/6 PASS. The three pinned delete packages verify offline; a delete made under a configuration that pins no read (and that therefore deletes a VCN with a subnet it never saw) writes a package the old policy accepts and the pinned policy refuses (`EVIDENCE_NOT_RETAINED`, `dependents.bin is not retained`).
* The 13 earlier acceptance measurements were repeated on the new pins, all exit 0, same verdicts as `f04`; the lifecycle refusals of a parent now come from the provider read (`DEPENDENTS_PRESENT`) instead of the ledger (`HAS_DEPENDENTS`). One harness defect was found and fixed (a script built the offline verifier from a default older tree); that one measurement was repeated.
* Limits: see `docs/engineering/f04-provider-dependents-evidence.md` section 6. Real OCI (criterion 7 of #322) is not measured.

The full logs and the baseline record are kept with the local demonstration (`BASELINE-f04o.md`, run-dir list sha256 `6802c619c440a65fa25eee5cd6a708203f14d8051a49535cd2276a38b889417f`).
