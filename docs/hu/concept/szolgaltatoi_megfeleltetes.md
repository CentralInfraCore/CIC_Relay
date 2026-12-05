# Szolgáltatói megfeleltetés (`cic-provider-correspondence/1`, `cic-object-request-map/2`)

Döntés: M-D1 (`cic-factory` `docs/poc-origin/origin2-preparation-2026-12-05.md` 7. szakasz): hálózati
ProviderCorrespondence aláírt release-ként, a `cic-schema-registry` #134 döntés szűk újranyitásával, `direct` és
`first-element` műveletekkel. Ez nem általános transzformációs nyelv.

## Állapot

| Rész | Állapot |
|---|---|
| szerződés, leképezés, kötés, jegyzék `/2`, `provider_correspondence` claim (`o1verify` 9) | kód és teszt; a `wp4-acceptance` kapuban valódi Engine-nel és Oracle-modullal, **szintetikus** séma- és megfeleltetés-release-szel, aláíróval és bundle-lel mérve |
| valódi, aláírt megfeleltetés-release a registryben | **nincs:** éles aláírás tulajdonosi HOLD; ezért a képesség scaffold |
| a valódi `NetworkSpaceOracleCloud` séma | **nem dolgozható fel:** két kulcsos listát tartalmaz (`secondary_cidr_blocks`, kulcs `cidr`; `tags`, kulcs `key`), amelyekre sem megfeleltetés, sem megfigyelt oldal nincs; a registry mai `network-space.correspondence.yaml` fájlja más alakú dokumentációs konvenció, ez a szerződés nem olvassa |

## A dokumentum

YAML fájl; a `spec` tag zárt (ismeretlen kulcs elutasított), a `metadata` és a release aláírásblokkjai nem része a
leképezésnek. Azonossága a **teljes fájl** sha256 digestje.

| `spec` tag | Tartalom |
|---|---|
| `kind`, `contract` | `ProviderCorrespondence`, `cic-provider-correspondence/1` |
| `source.schema`, `source.version` | a forrásreprezentáció: a séma `namespace:kind` azonossága és verziója |
| `target.representation`, `target.observed_kind` | a célreprezentáció neve és a megfigyelési fajta |
| `fields[]` | `source` (sémamező), `target` (szolgáltatói attribútum), `operation` |

## Műveletek (normatív)

| Művelet | Jelentés |
|---|---|
| `direct` | az attribútum JSON értéke változatlanul a sémamező megfigyelt értéke |
| `first-element` | az attribútum string-lista, a mező értéke a 0. elem a szolgáltató által közölt sorrendben. Üres lista, nem lista érték és nem string első elem: elutasítás. A további elemeket a verdikt **nem hasonlítja össze és nem állítja**; a sorrendre vonatkozó szolgáltatói garanciát a szerződés nem állít |

A coverage a célattribútumé; a megfeleltetés nem javít rajta. A típusátalakítás, alapérték, összefűzés, átnevezési
szabály (snake_case–camelCase) nem létezik: ami nincs felsorolva, nincs leképezve.

## Elutasítások

| Eset | Kód |
|---|---|
| nem zárt, ismeretlen művelet, kétszer leképezett forrás, két mező egy célból, nem egyszerű név | `OBJREQ_CORRESPONDENCE_INVALID` |
| más séma vagy verzió; nem a séma skalár mezője | `OBJREQ_CORRESPONDENCE_SCHEMA` |
| a terv olyan mezőt hasonlít, amelynek nincs megfeleltetése | `OBJREQ_FIELD_UNMAPPED` |
| más megfigyelési fajta | `BOUND_MAP_MISMATCH` |

Kulcsos listának ebben a szerződésben nincs megfeleltetése: a listát tartalmazó objektum leképezése egészben elutasított
(`OBJREQ_FIELD_UNMAPPED`).

**Lista a kérésben (a `/1` útvonalon is):** a kötési rekord kérése egyetlen lista megfigyelt oldalát sem vezeti le, ezért a
listát megnevező terv elutasított (`BOUND_COVERAGE_MISMATCH`). Indok, mérve a pinelt Engine-nel: a csak kulcsmezőből álló
kulcsos listának nincs elem-összehasonlítása, és az Engine `CONFORMANT` verdiktet ad üres `fields` mellett akkor is, ha a
szolgáltatónál több vagy kevesebb elem van, vagy a lista meg sem figyelt.

## Kötés

- `cic-object-request-map/2`: az intent és a terv a **séma neveit** használja; a megfigyelt oldalt a megfeleltetés olvassa
  a szolgáltatói állapotból. A `/1` jelentése és bájtjai változatlanok.
- A leképezett dokumentum `correspondence_digest` tagot kap, így a kötési rekord map linkje, ezen át a kiértékelési
  binding a megfeleltetés bájtjait köti. A rekord alakja nem változott; a `verifier.id` a használt map azonosítója.
- A kötőmodul opcionális bemenete `correspondence_b64`; jelen, de üres érték elutasított. A bájtokat a modul átadja az
  evidenciatárnak.
- Megfeleltetést csak `cic-materialization-manifest/2` nevezhet meg; a `/2` `correspondence_digest` tagja lehet `null`
  is. Az aláíró bundle bejegyzésének a `/2` jóváhagyására külön fel kell hatalmaznia.

## `provider_correspondence` claim (kötelező)

Igazolt, ha hitelesített jegyzék mellett minden sikeres kiértékelt lépés pontosan a jegyzékben megnevezett
megfeleltetéssel lett leképezve, és az a pinelt registry trust policy szerint a verifier idején elfogadott release.
Ha a hitelesített jegyzék nem nevez meg megfeleltetést (`/1`, vagy `/2` `null` értékkel), akkor igazolt, ha a tényleges
kiértékelés sem használ.

Nem állítja: hogy a megfeleltetés a szolgáltatói API szemantikáját helyesen írja le (ez az aláíró állítása), és a
`first-element` további elemeiről semmit.

## Referencia-vektorok

A `network` eset (`pkg/materialization/testdata/make_materialization_vectors.py`) a leképezett dokumentumot és a megfigyelt
oldalt a Go implementáció nélkül írja.
