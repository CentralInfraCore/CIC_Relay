# Együttes `full_acceptance` mérés a publikált hálózati sémákon

Döntés (tulajdonos, 2026-12-05): a következő integrációs mérésben a publikált séma, a Forms-materializáció, a hitelesített
jegyzék, a megfeleltetés, a grammar release azonossága és az önálló `o1verify` együtt szerepel; a `general/NetworkSpace`
és a `NetworkSpaceOracleCloud` acceptance külön; a publikált eredeti release és a szintetikus trust policyhoz készült
tesztrekord nem keveredik.

## Állapot

| Rész | Állapot |
|---|---|
| mindkét séma teljes futása és ellenőrzése, `o1verify` 10 külön processzben | **mérve** a `wp4-acceptance` szeletben (`TestComposedE2E_FullAcceptance*`, `full-*` csomagok), **szintetikus** aláírásokkal és szolgáltatói válaszokkal |
| a publikált release-ek valódi PKI szerinti admissziója | **nincs mérve** (Root CA elfogadás: tulajdonosi HOLD) |
| valódi szolgáltató (OCI), éles aláírás, valódi megfeleltetés-release | **nincs** (HOLD) |

## Mi publikált és mi szintetikus

| Anyag | Eredet |
|---|---|
| a két séma **tartalma** (a `release:` előtti bájtok) | publikált (`cic-schema-registry` `9560122`); a teszt a publikált `build_hash`-sel egyezteti |
| a két séma **aláírásblokkjai** a mérésben | szintetikus újraaláírás, külön fixture; az eredeti fájlok változatlanok |
| a 12 grammar-fájl | publikált bájtok (`cic-primitives` `73ae469`) |
| a `PrimitiveRelease` rekord tartalma (artifact-lista, provenance) | publikált (`primitives/@v0.2.1`) |
| a rekord aláírása, `createdBy`, `build_hash` a mérésben | szintetikus, külön fixture; a `build_hash` ezért eltér a publikálttól |
| megfeleltetés, szerzői dokumentum, jegyzék, bundle, trust policy | szintetikus; az Oracle-megfeleltetés a general mása a forrás `kind` cseréjével |
| objektum, receipt, element evidence | Forms és Go nélkül, Pythonban írt referencia (`pkg/materialization/testdata/make_acceptance_vectors.py`), a linkelt Forms újraszámolásával bájtra egyezik |
| szolgáltatói válasz | stub; az Oracle WASM modul és az Engine a pinelt, valódi |

## Mért esetek (mindkét sémán külön)

| Eset | Eredmény |
|---|---|
| egyező lista- és tagelemek (a szándékban más sorrendben) | `CONFORMANT`, `full_acceptance` = `ACCEPTED` |
| többlet CIDR blokk | `DRIFT`, `full_acceptance` = `ACCEPTED` |
| nem üres vagy meg nem figyelt `definedTags` | nincs kiértékelés (`EVALUATION_MISSING`); a levezetés oka a megfelelő elutasítás |
| hiányzó primitive release vagy policy; megváltoztatott vagy hiányzó grammar-fájl; a publikált rekord a szintetikus trust alatt | `NOT_ACCEPTED`, a grammar claim megnevezett okkal |
| hiányzó materializációs trust, release policy, lépésszöveg-pin, send policy; megváltoztatott szerzői dokumentum | `NOT_ACCEPTED` |
| hiányzó kiértékelő policy vagy evidencia | `NOT_EVALUATED` |
| a futásban a publikált (nem újraaláírt) séma; a jegyzékben meg nem nevezett megfeleltetés; jóvá nem hagyott bemeneti tag | a futás lefut, `NOT_ACCEPTED` |

A teszt megköveteli, hogy az elvevő esetek együtt **minden kötelező claimet** legalább egyszer kinyissanak.

A `full_acceptance` = `ACCEPTED` a bizonyítás teljességét jelenti, **nem** a megfelelőséget: a `DRIFT` futás is elfogadott.

## Állítási határ

- A négy leképezett mezőre vonatkozik (`cidr_block`, `secondary_cidr_blocks`, `dns_label`, `tags` → `freeformTags`,
  üres `definedTags` mellett). Az Oracle-séma további mezői (`ipv6_enabled`, DNS kapcsolók) nincsenek mérve.
- A grammar pin fájllistája a Forms Go modulon kívül van: a linkelt verzióhoz a modulverzió commit-azonosítója köti, nem a
  modul tartalomhash-e. Automatikus egyezéshez a Formsnak exportálnia kell a pint.
- A fixture-ök evidencia, nem igazságforrás (`pkg/grammarrelease/testdata/cic-primitives-73ae469/README.md`).
