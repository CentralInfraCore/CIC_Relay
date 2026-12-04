# Registry release ellenőrzése pinelt trust policyval (ORIGIN-3, 1. egység)

A `cic-schema-registry` **ma aláírt** fájlformátumát ellenőrzi (`pkg/registryrelease`); új aláírási formátum nincs.
Alap: `cic-factory` `docs/poc-origin/d3-trust-policy-2026-12-04.md` (T1, T2, T5, T7).

## Állapot

| Rész | Állapot |
|---|---|
| formátum, hét külön követelmény, pinelt policy | kód és teszt, független Python referencia-vektorok (`testdata/make_release_vectors.py`) |
| bekötés a verifierbe (`schema_release_admission`) és a futás sémájához kötés | `o1verify` 7-es verzió, szintetikus policyval mérve |
| valódi release admissziója | **nem állítható:** nincs elfogadott tényleges policy (Root CA, aláírók) |
| történeti admisszió | mindig elutasít: időbizonyítékot a csomag nem ellenőriz (T3 HOLD) |

Valódi bizalmi policy nélkül a képesség **scaffold**: a bekötés mért, valódi release elfogadása nem.

## Bekötés a verifierbe (`o1verify` 7)

`schema_release_admission` pontosan akkor `ESTABLISHED`, ha minden sikeres kiértékelő lépés **sémabájtjai**, amelyekből
a kötési rekord újraszámolódik, egy az operátor pinelt policyja szerint elfogadott, aláírt fájlt adnak. A futás mellett
heverő aláírt release nem számít: a lépést magával az aláírt fájllal kell kötni.

| Szabály | Viselkedés |
|---|---|
| policy | `--release-policy` + `--release-policy-digest`; a kettő csak együtt, hibás pin: a parancs 2-vel kilép |
| ellenőrzés ideje | a verifier folyamat saját órája (`Options.Now`), soha nem az artifact állítása; a claim `checked_at` mezője rögzíti |
| nincs policy / idő | `NO_RELEASE_POLICY` / `NO_VERIFICATION_TIME` |
| bármelyik séma elutasítva | `SCHEMA_RELEASE_REFUSED`; a `releases` lépésenként a nem teljesült követelményeket adja |
| `acceptance` | nem változik; a claim a `full_acceptance` kötelező eleme |

**Elfogadott ≠ elvárt.** Hogy melyik release volt az elvárt, külön, kötelező claim: `expected_schema_release`. Ma
`NOT_ESTABLISHED` (`NO_CHECK_IMPLEMENTED`), mert nincs olyan hitelesített bemenet, amely megnevezné; a helye az ORIGIN-2
intent/receipt kötése (`cic-factory` `docs/poc-origin/origin2-preparation-2026-12-05.md`). Új pin nem került be.
Elfogadott, de nem a feladathoz tartozó sémával a teljes acceptance így nem teljesülhet.

**Amit még nem ellenőriz:** a `registry_commit` állítást és a történeti elfogadást (T7).

## Lelet a publikált sémákkal

A publikált hálózati sémák `config_surface` mezőnevei `snake_case` alakúak (`dns_label`, `cidr_block`), a kötési modul
lefedési szabályai és az Oracle megfigyelés `camelCase` mezőket használ (`dnsLabel`, `cidrBlock`). A mérés ezért egy
**szintetikus** release-szel megy. Valódi publikált release-szel végzett futáshoz névleképezés vagy más séma kell; ezt
valódi release-re még nem mértem végig.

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
