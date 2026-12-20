# Szolgáltatói megfeleltetés (`cic-provider-correspondence/1`, `cic-object-request-map/2`)

Döntés: M-D1 (`cic-factory` `docs/poc-origin/origin2-preparation-2026-12-05.md` 7. szakasz): hálózati
ProviderCorrespondence aláírt release-ként, a `cic-schema-registry` #134 döntés szűk újranyitásával, `direct` és
`first-element` műveletekkel. Ez nem általános transzformációs nyelv.

## Állapot

| Rész | Állapot |
|---|---|
| szerződés, leképezés, kötés, jegyzék `/2`, `provider_correspondence` claim (`o1verify` 9) | kód és teszt; a `wp4-acceptance` kapuban valódi Engine-nel és Oracle-modullal, **szintetikus** séma- és megfeleltetés-release-szel, aláíróval és bundle-lel mérve |
| valódi, aláírt megfeleltetés-release a registryben | **nincs:** éles aláírás tulajdonosi HOLD; ezért a képesség scaffold |
| listák (`cic-provider-correspondence/2`, `cic-object-request-map/4`) | kód és teszt; a 2026-12-05-i baseline még a `/3` map-pel készült; a publikált, szolgáltatófüggetlen `general/NetworkSpace` séma bájtjain, **szintetikus** megfeleltetéssel és szolgáltatói válaszokkal, a pinelt Engine-nel mérve (lásd lent) |
| a `general/NetworkSpace` és a `NetworkSpaceOracleCloud` séma teljes lánca (release-admisszió, Forms materializáció, jegyzék, `wp4-acceptance`) | **mérve**, külön-külön, **szintetikusan** újraaláírt séma- és grammar-rekorddal ([`teljes_acceptance_meres.md`](teljes_acceptance_meres.md)) |
| a registry mai `network-space.correspondence.yaml` fájlja | más alakú dokumentációs konvenció, ez a szerződés nem olvassa |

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

Kulcsos listának az `/1` szerződésben nincs megfeleltetése: a listát tartalmazó objektum leképezése egészben elutasított
(`OBJREQ_FIELD_UNMAPPED`).

**Lista az `object-request-map/1` és `/2` kérésében:** a kötési rekord kérése egyetlen lista megfigyelt oldalát sem vezeti le, ezért a
listát megnevező terv elutasított (`BOUND_OBSERVATION_COVERAGE`). Indok: ezekben a változatokban a kérés a lista megfigyelt
oldalát nem képezi le, és a listát az Engine-nek sem lehet másképp átadni. (A korábbi indoklás, hogy a csak kulcsmezőből álló
kulcsos listára az Engine üres `fields` mellett `CONFORMANT` verdiktet adna, a pinelt Engine 0.3.0-val nem áll: az ilyen tervet,
vagyis olyan listát, amelynek nincs összehasonlított elem-mezője, az Engine `E_PLAN_INVALID`-dal elutasítja.)

## Kötés

- `cic-object-request-map/2`: az intent és a terv a **séma neveit** használja; a megfigyelt oldalt a megfeleltetés olvassa
  a szolgáltatói állapotból. A `/1` jelentése és bájtjai változatlanok.
- A leképezett dokumentum `correspondence_digest` tagot kap, így a kötési rekord map linkje, ezen át a kiértékelési
  binding a megfeleltetés bájtjait köti. A rekord alakja nem változott; a `verifier.id` a használt map azonosítója.
- A kötőmodul opcionális bemenete `correspondence_b64`; jelen, de üres érték elutasított. A bájtokat a modul átadja az
  evidenciatárnak.
- Megfeleltetést csak `cic-materialization-manifest/2` nevezhet meg; a `/2` `correspondence_digest` tagja lehet `null`
  is. Az aláíró bundle bejegyzésének a `/2` jóváhagyására külön fel kell hatalmaznia.

## `cic-provider-correspondence/2` és `cic-object-request-map/4` (listák)

Döntés: L-D1–L-D4 (`cic-factory` `docs/poc-origin/network-schema-lists-2026-12-05.md` 5. szakasz). Az `/1` szerződés és a
`/1`, `/2` map jelentése és bájtjai változatlanok.

| Művelet | Jelentés |
|---|---|
| `direct`, `first-element` | mint az `/1`-ben |
| `rest-records` | az attribútum nem üres, ismétlődés nélküli string-lista; a sémalista egyetlen, string kulcsmezőből áll; elemei az 1. pozíciótól a lista további elemei. Ugyanarra az attribútumra mutató `first-element` mellett és csak azzal együtt használható |
| `map-records` | az attribútum string értékű objektum; a sémalista egy string kulcsmezőből és egy további mezőből áll; tagonként egy elem. Kötelező `require_empty` (lehet üres lista): a felsorolt attribútumoknak megfigyelt üres objektumnak kell lenniük |

Szabályok:

- A kulcsmező maga is összehasonlított elem-mező, így az elem megléte is összehasonlítás.
- Ismételt elemazonosság elutasított, az intentben és a megfigyelt oldalon is. A `first-element` és a `rest-records` párnál
  az ismétlődés a teljes forráslistára vonatkozik, és a terv vagy mindkettőt nevezi meg, vagy egyiket sem.
- Lista és `require_empty` attribútum csak **megfigyelt** coverage mellett használható; a meg nem figyelt lista nem
  azonos a megfigyelt üres listával, és nincs belőle kérés (`BOUND_OBSERVATION_COVERAGE`).
- A kérés a lista **saját** coverage-ét is megnevezi, és ezt abból az attribútum-coverage-ből veszi, amelyből a lista
  levezethető. A verifier a kérés bejegyzését a válaszból újraszámolt coverage-dzsel veti össze, a teljes kérést bájtra a
  levezetettel. Egyező skalármező nem pótolja a lista hiányzó bejegyzését.
- A `/3` map kérése nem nevezte meg a listát; a `/4` verifier a `/3` rekordot nem fogadja el. A korábbi rekordok a saját,
  pinelt verifierükkel ellenőrizhetők.
- A **megfigyelt üres lista értékelhető állapot**: ha a terv csak listát nevez meg, és sem az intentben, sem a megfigyelt
  oldalon nincs elem, van kérés (a lista saját bejegyzése `observed`), és az Engine verdiktje `CONFORMANT` (az intent
  tartalmazza a listát) vagy `DRIFT`. A meg nem figyelt lista továbbra sem ad kérést.
- A nem üres `require_empty` attribútum: nincs kérés (`BOUND_OBSERVATION_MISMATCH`, benne
  `OBJREQ_ATTRIBUTE_NOT_EMPTY`).
- A `NetworkSpaceOracleCloud` leírása szerint a `tags` mező `freeformTags` és `definedTags` együtt: a PoC-ban a `freeformTags` olvasott, a
  `definedTags` pedig `require_empty`. Névteres tagek támogatása nincs.

Mért esetek (`cmd/relay/e2e_network_test.go`, a `scripts/engine_vertical_slice.sh` futtatja): azonos és átrendezett
elemek `CONFORMANT`; többlet, hiány, eltérő érték, felcserélt elsődleges blokk `DRIFT`; megfigyelt üres lista üres
intenttel `CONFORMANT`; meg nem figyelt lista, ismétlődés, nem üres vagy meg nem figyelt `definedTags`: nincs kérés. A
séma bájtjai a publikált `general/NetworkSpace` sémáéi (`pkg/boundrecord/testdata/network-space/`, CC BY-NC-SA 4.0); a megfeleltetés, az intent projekció és a
szolgáltatói válaszok kézzel írt, szintetikus anyagok, release-admisszió nem történt.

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

## `cic-provider-correspondence/4` és `cic-object-request-map/6` (méretek: beágyazott érték, egységváltás, nem-képezhető mező)

A 4-es verzió a 3-as minden műveletét változatlan jelentéssel tartalmazza; a 1–3-as dokumentum a három újat nem használhatja. Nem
transzformációs nyelv: három rögzített szabály, zárt táblákkal.

| művelet | jelentés |
|---|---|
| `nested` | a szolgáltatói attribútum megfigyelt JSON-objektum; a `path` (1–3 sima név, csak objektumtagok, listaindex nincs) a skalárt adja. Hiányzó, `null`, objektum vagy lista érték → `unknown`, soha nem alapérték. |
| `scaled` | `nested`, amelynek értéke JSON-szám a `from_unit` egységben; a séma mezője ennek `to_unit` egységű, **egész** értéke. A pár a zárt táblában van (`GB→MB` ×1000, `GiB→MiB` ×1024, azonos-egységű párok); a decimális és bináris előtag külön egység, `GB→GiB`, `GB→MiB`, `GiB→MB` és `ocpu→core` nincs a táblában. Nem egész eredmény → `unknown`, kerekítés nincs; a szám pontos tizedes törtként olvasódik (nem float). |
| `unprovable` | a séma mezője a szolgáltatói válaszból nem képezhető; zárt `reason` (`shape-dependent-ratio`, `not-reported`). Nem olvas attribútumot; a mező minden válaszban `unknown`, ezért semmilyen ítélet nem lehet rá CONFORMANT. |

A `nested` és a `scaled` `read: effective_config` tagja a modul által levezetett (társmegfigyelésből származó) effective config tagot
olvassa, ahogy a 3-as `reference`. Mért: `pkg/objreqmap/sizing_test.go`, `pkg/boundrecord/sizing_test.go`.
