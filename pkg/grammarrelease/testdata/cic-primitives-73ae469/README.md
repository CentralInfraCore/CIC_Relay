# Pinned grammar `cic-primitives-73ae469-6a188078` (third-party licences, not relicensed)

Unchanged bytes, kept as **evidence** for the combined acceptance measurement. They are not a source of truth: tests hold
them, the pin of `pkg/grammarrelease`, the pin list of the linked Forms version and the primitive release records to one
another. The `.fixture` suffix only keeps the repository's linters and generators off the files; the licence of CIC_Relay
does **not** apply to anything in this directory but this README.

## `files/`: the twelve grammar files

- Source: [`CentralInfraCore/cic-primitives`](https://github.com/CentralInfraCore/cic-primitives) at commit
  `73ae4692f0680a316d367179ce057195a0031688`, each file at the path below.
- Licence of every file: [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/legalcode), as the
  `LICENSE.md` of that repository (itself one of the twelve) states for the project. The files carry no header of their own.
- Author of every file: © 2025 Sinkó Gábor Zoltán / OpenIntentSign / CentralInfraCore.

| Path in the source | sha256 |
| --- | --- |
| `LICENSE.md` | `4fffcdac095c0623fefb8515ab80b3e9629c0febc454456cd08b3cdf3c941720` |
| `proposals/atom-grammar/P0-4-ACCESS-GRAMMAR.md` | `bc90c0ee03b418485d3e5d8ebbe2db52b60f8181dd57d0762973eef053d33279` |
| `proposals/atom-grammar/P0-4-MIGRATION.md` | `b2a95bbee08c84aa4a2a88814617b630bb6dae0082ee4b1bbc258c0a27f76622` |
| `proposals/atom-grammar/README.md` | `3e5e335199815e1035511584bc610f0034bacdfe2ec9fdd7189b2af47f48a92b` |
| `proposals/atom-grammar/access-vectors/resolution.yaml` | `2d5c485d85fe0fa25011b7b49136deb9f396596b63046ea8e2bb28a733961be0` |
| `proposals/atom-grammar/access_policy.py` | `62978692ec2e4987f62c666c667a18a272b7f9b15078aa2451cda9114e821e72` |
| `proposals/atom-grammar/check_grammar.py` | `ef2d6a6e0f692c0e8a92cb813021193a8904cb41a7abc0ea838730b106726375` |
| `proposals/atom-grammar/instance-grammar.schema.yaml` | `3af267cd6e7f0b9317e62bfcb8f0d1d20ef7f9b274d70a3c87538dff64fda657` |
| `schemas/aggregate/policy-surface.yaml` | `96e6f21d2752ac76332fc8ec092626fdbf56c91103875383ffee7a0ed8a3b8f0` |
| `schemas/atomic/access.yaml` | `281a0a5ec91c6e068bd50263cd4070ee8e2a5f8fdd559965e4c4da2818667df5` |
| `schemas/atomic/role.yaml` | `71fc185a0bf78b7ba57b30bdea7fabda370a63b5c73de1cc4444aeea4f679659` |
| `schemas/atomic/shape.yaml` | `3faf92f5dd57aaf384052e86fe2a06ac7cac545c26dbd1359d8c74fdb097bea7` |

Manifest digest (sha256 of the `sha256sum` text in path order): `6a188078cce5dcbd14576d1ae4391602cd6720d22c6c482c1d78e5a4d9eefca3`.

## `primitives-v0.2.1.yaml.fixture`: the published release record

`release/cic-primitives-v0.2.1.yaml` of `cic-primitives` at tag `primitives/@v0.2.1` (commit `5e8c3219`, git blob
`2c97a96b`), CC BY-NC-SA 4.0, same author. It releases all twelve files with the digests above. **Its signature chain is
not admitted here**: under the synthetic trust of the tests it is refused. The record the measurement admits is a separate,
synthetically re-signed one in `pkg/materialization/testdata/acceptance_vectors.json`.

## `forms-pins-3656153ca44c.yaml.fixture`: the pin list of the linked Forms version

`corpus/pins.yaml` of [`cic-primitive-forms`](https://github.com/CentralInfraCore/cic-primitive-forms) at commit
`3656153ca44c` (git blob `405c60ed`, the same bytes as at the previous linked commit `f12801700f4d`: only documentation changed in Forms between the two), Apache-2.0. The file is outside the Forms Go module, so what binds it to the linked
module is the commit id in the module version, not the module's content hash.
