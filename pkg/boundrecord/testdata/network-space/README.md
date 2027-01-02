# NetworkSpace measurement material

## `schema.yaml` (third-party licence, not relicensed)

- Source: `general/network/network-space/network-space.v0.1.0-src2027.yaml` of
  [`CentralInfraCore/cic-schema-registry`](https://github.com/CentralInfraCore/cic-schema-registry) at commit `c24399d`,
  unchanged bytes (git blob `5da45077`, sha256 `93be964120b9115dd47b990aa8d98d970d8f107a306de70a64a352ddae391477`).
- Author: © Sinkó Gábor Zoltán / OpenIntentSign / CentralInfraCore.
- Licence: [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/legalcode), as in the source repository.
  The licence of CIC_Relay does **not** apply to this file.

It is the provider-independent `NetworkSpace` schema.

## `oracle-cloud.schema.yaml` (third-party licence, not relicensed)

- Source: `providers/oracle-cloud/network/network-space/network-space.v0.1.0-src2027.yaml` of the same repository and
  commit, unchanged bytes (git blob `408111d0`, sha256 `2b71c0af4e0ac8dc3f541050ceeb69956b803530803004b6d168cd6213920f07`).
- Author and licence: as above.

It is the `NetworkSpaceOracleCloud` specialisation, measured separately from the general schema.

## `correspondence.yaml`

**Synthetic**, written for these tests. It is not a published or admitted release.

The combined acceptance measurement signs a copy of it, and for the Oracle schema a copy with the source kind replaced,
under a synthetic trust.

Nothing here shows that a published schema release was admitted, and no live provider was read.
