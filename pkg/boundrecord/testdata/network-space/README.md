# NetworkSpace measurement material

## `schema.yaml` (third-party licence, not relicensed)

- Source: `general/network/network-space/network-space.v0.1.0-src2026.yaml` of
  [`CentralInfraCore/cic-schema-registry`](https://github.com/CentralInfraCore/cic-schema-registry) at commit `9560122`,
  unchanged bytes (git blob `44801ede`, sha256 `11745f42488f93a3a4cb1d4dbc300919b7c11f6fcd8f53e8523f3ea5cf2468a8`).
- Author: © Sinkó Gábor Zoltán / OpenIntentSign / CentralInfraCore.
- Licence: [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/legalcode), as in the source repository.
  The licence of CIC_Relay does **not** apply to this file.

It is the provider-independent `NetworkSpace` schema.

## `oracle-cloud.schema.yaml` (third-party licence, not relicensed)

- Source: `providers/oracle-cloud/network/network-space/network-space.v0.1.0-src2026.yaml` of the same repository and
  commit, unchanged bytes (git blob `08779e24`, sha256 `659b0d06bd244e9a564ef5f1ba9aa9da459f944bb35e137b0765739b8977ead7`).
- Author and licence: as above.

It is the `NetworkSpaceOracleCloud` specialisation, measured separately from the general schema.

## `correspondence.yaml`

**Synthetic**, written for these tests. It is not a published or admitted release.

The combined acceptance measurement signs a copy of it, and for the Oracle schema a copy with the source kind replaced,
under a synthetic trust.

Nothing here shows that a published schema release was admitted, and no live provider was read.
