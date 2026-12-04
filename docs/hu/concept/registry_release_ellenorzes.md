# Registry release ellenőrzése pinelt trust policyval (ORIGIN-3, 1. egység)

A `cic-schema-registry` **ma aláírt** fájlformátumát ellenőrzi (`pkg/registryrelease`); új aláírási formátum nincs.
Alap: `cic-factory` `docs/poc-origin/d3-trust-policy-2026-12-04.md` (T1, T2, T5, T7).

## Állapot

| Rész | Állapot |
|---|---|
| formátum, hét külön követelmény, pinelt policy | kód és teszt, független Python referencia-vektorok (`testdata/make_release_vectors.py`) |
| bekötés a verifierbe (`schema_release_admission`) és a futás sémájához kötés | **nincs** |
| valódi release admissziója | **nem állítható:** nincs elfogadott tényleges policy (Root CA, aláírók) |
| történeti admisszió | mindig elutasít: időbizonyítékot a csomag nem ellenőriz (T3 HOLD) |

A csomagot ma semmi nem hívja: **scaffold**.

## Követelmények

| Követelmény | Mikor áll fenn |
|---|---|
| `content_integrity` | a tartalom, majd pontosan a `release` és `cic_countersign` blokk; nincs ismeretlen vagy kétszer írt kulcs; a `build_hash` a tartalomé |
| `release_signature`, `countersignature` | ECDSA a tartalom SHA-256-án, a blokk saját tanúsítványával; az ellenjegyzés a `build_hash`-t nevezi meg |
| `certificate_chain` | mindkét tanúsítvány a **policy** köztes tanúsítványain át a policy `current` horgonyáig, az ellenőrzés idején érvényesen; a fájlban hordozott root egyezik a horgonnyal, de bizalmat nem ad |
| `signer_authorization` | a policy az identitást (tárgy és kulcs) az adott szerepre és időre jogosítja; a két identitás és kulcs különbözik |
| `revocation` | lejárt jogosultság a hatályától; kompromittált kulcs a hatálytól függetlenül |
| `time_semantics` | aktuális ellenőrzés; a történeti `TIME_EVIDENCE_REQUIRED` |

A köztes tanúsítvány megadása nem jogosít aláírót. Elutasított fájlból a csomag sem tartalmat, sem identitást nem ad ki;
elfogadottból csak az aláírt bájtokat.

## Mérés a publikált rekordokon (2026-12-04, `cic-schema-registry` `bc87596`)

89 fájl: a tartalom szétválasztása és mindkét aláírás ellenőrzése sikeres, a hordozott root olvasható. Az 1 más
borítékú bundle: `UNSUPPORTED_ENVELOPE`. Láncot és jogosultságot valódi policy hiányában **nem** mértem.

## Nyitott

- A policy hitelessége a digest-pin; ki adja ki és hogyan frissül, tulajdonosi döntés.
- Hitelesített időállítás (T4) és történeti ellenőrzés (T7).
- A más borítékú kernel bundle ellenőrzése.
