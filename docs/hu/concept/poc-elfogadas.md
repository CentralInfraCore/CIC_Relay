# Az izolált PoC elfogadása (tervezet)

**Állapot: elfogadási tervezet (2026-12-10). Nem végleges `ACCEPTED`.** Az elfogadás a tulajdonos döntése; ez a lap a döntés tárgyát rögzíti:
mit fed az elfogadás, milyen állításokat kell igazolni, melyik commithoz és digesthez kötött evidencia igazolja őket, mi az előfeltétele a használatnak,
mit fogadunk el korlátként, és mi nem teljesült még.

A lap **nem mérési dokumentum**. A mérések és a vektorok a hivatkozott dokumentumokban vannak ([`wp4-acceptance.md`](wp4-acceptance.md),
[`teljes_acceptance_meres.md`](teljes_acceptance_meres.md), [`poc-origin-claims.md`](poc-origin-claims.md),
[`szolgaltatoi_megfeleltetes.md`](szolgaltatoi_megfeleltetes.md)); ide csak a rájuk épülő döntés kerül, nem másolódnak át.

| Szempont | Állapot (2026-12-10) |
|---|---|
| Engine | elfogadva az izolált PoC hatókörére (tulajdonosi döntés két független review után) |
| Publikus Relay–Engine integráció (#306) | mergelve, célzott review-val és teljes CI-vel elfogadva |
| Egységes végleges PoC-jelölt | **nincs még**: a nem publikált Relay-változtatások integrációja hátra van |
| Az izolált PoC teljes elfogadása (`full_acceptance`) | **nem teljesült** (`NOT_ACCEPTED` a két rögzített futáson) |

## 1. Elfogadási hatókör

**Benne van:** egy izolált, helyben futtatott bemutató, amelyben a Relay a valódi Engine evaluátorát (`cic-primitive-eval`, protokoll 2), a valódi kötési
modult és az Oracle modult hívja szolgáltatói csonkkal, aláírt bizonyítéklánc készül, és egy külön folyamat (`o1verify`) hálózat nélkül ítéli meg a futást.

**Nincs benne, és továbbra is HOLD:** production futtatás, éles OCI-végrehajtás, valódi PKI, T3 (külső időbizonyíték), release, a Relay biztonsági
javításainak publikálása (külön tartalmi ellenőrzést és tulajdonosi döntést kér), új funkció. A rögzített futások kulcsai tesztkulcsok, az azonosítók
kitaláltak, a szolgáltató csonk.

## 2. Kötelező elfogadási állítások

| # | Állítás | Állapot |
|---|---|---|
| Á1 | Az Engine a pinelt, elfogadott állapot, és a forrásfája azonos az elfogadott jelölttel | igazolt (3.1) |
| Á2 | A Relay kliens a protokoll 2 verdiktet pontosan a 4-es `verdict_schema_version` szerint olvassa; a 2-es és az 5-ös elutasított | igazolt (3.2) |
| Á3 | A levezetett kérés a lista saját lefedettségét az Engine szerződése szerint adja; a megfigyelt üres lista értékelhető; a hamisított kérést a verifikáló elutasítja | igazolt (3.2) |
| Á4 | Valódi evaluátor, valódi kötési modul, Oracle modul, aláírt lánc és külön verifikáló együtt PASS-t ad | igazolt (3.3) |
| Á5 | A rögzített futások ellenőrizhetők, és a verifikáló az elvárt eredményt adja rájuk | igazolt, **részleges** (3.4) |
| Á6 | Egységes, végleges PoC-jelölt áll össze, és az evidencia rá vonatkozik | **nyitott** (6) |
| Á7 | Az izolált PoC teljes elfogadása (`full_acceptance: ACCEPTED`) | **nyitott** (6) |

## 3. Commithoz és digesthez kötött evidencia

### 3.1 Engine (`CentralInfraCore/cic-primitive-engine`)

| Tárgy | Érték |
|---|---|
| elfogadott jelölt (PR #74 feje) | `fb973067ca6fc237a6efaf8833e81822a4015f84` |
| `main` a merge után | `91c412d30fd4d510bcf0c9550125fcb84013f840` |
| forrásfa, mindkettőn | `c869cd27a9c49a0b729fd85addc6b532d52d9b0f` (a két commit között 0 fájl eltérés) |
| evaluátor-bináris digestje | `sha256:16089aba96fd69741b93f014008d6bc97d4646e239fba8c75b3def47f81c9eef` |
| a bináris előállítása | a `main` commitból, a pinelt Go image-ben (`golang@sha256:957952ae74dc010608717144399a59a2c6e82ea03d63be1c7ff6577c5a135f93`), `-trimpath`, kétszer építve **egy** binárisra; független építés a review-ban ugyanezt a digestet adta |
| GitHub CI a jelöltön | `gate`, `docgate`, `mutation`, `fuzz`: success |
| GitHub CI a `main` merge-commitján | `gate`, `docgate`: success |
| független review | r7 (a `2251b44`-en) és a célzott delta-review (az `fb97306`-on): a B1, B2 és a mélységőr tesztrésének lezárása elfogadva; normatív vagy biztonsági blokkoló nincs |
| paritásmátrix a jelölten | 2248 eset, 98 spec-elvárás, 0 eltérés, 0 spec-hiba (`tools/parity/matrix.py`), a delta-review is újramérte |

### 3.2 Relay (`CentralInfraCore/CIC_Relay`), PR #306

| Tárgy | Érték |
|---|---|
| PR feje | `df355a18bd09cc48b2d63992a31e5f29f2f3202f` |
| `main` a merge után | `53e12cd1f86795f562f2366d707b81a8cdb9af60` (a fája, `6b28402aee585bdb7e32a0cc2e41a59c8e641ef5`, azonos a PR fejével) |
| változtatás | Engine-pin `91c412d` és bináris-digest (`wp4-acceptance.yml`, `engine-cross-repo-v2.yml`); a protokoll 2 verdikt pontosan a 4-es verzió (`pkg/enginecli`); a lista saját `observed` bejegyzése a levezetett kérésben (`pkg/boundrecord/request.go`); két újrarögzített futás |
| CI a PR fején | 19 ellenőrzés `pass`, 1 `skipping` (a Rust-shard mátrix-sablon sora, nem valódi futás), 0 bukó |
| célzott integrációs review | a #306 lezárható; normatív vagy biztonsági blokkoló nincs; a hamisított kérések (kimaradt, `unobserved`, `absent`, kettőzött, felcserélt, idegen útvonalú bejegyzés) elutasítva |

### 3.3 Post-merge CI a `main` `53e12cd1f86795f562f2366d707b81a8cdb9af60` commitján

| Workflow | Futás | Eredmény |
|---|---|---|
| `wp4-acceptance` | 48493241007 | success |
| `engine-cross-repo-v2` | 48493240991 | success |
| `engine-cross-repo` | 48493241225 | success |
| `o1-cross-repo` | 48493241011 | success |
| `verify` | 48493241051 | success |
| `docgate` | 48493241043 | success |
| `manifest-check` | 48493241170 | success |

A `wp4-acceptance` a valódi evaluátort, a kötési modult, az Oracle modult, az aláírt láncot és a külön verifikálót futtatja, és hiányzó komponensre vagy kihagyott tesztre
elbukik, nem ugrik át. A lista-esetek bizonyítéka a `TestWP4E2E_RealEngineNetworkLists` és a `TestWP4E2E_RealEngineNetworkBindingModule`.

### 3.4 Rögzített futások (`pkg/o1verify/testdata/{wp4,origin1}`)

| Fixtúra | Verifikáló eredménye | Igazolja | Nem igazolja |
|---|---|---|---|
| `wp4` | `VERIFIED` / `ACCEPTED`, `full_acceptance: NOT_ACCEPTED` | láncépség, a kiértékelő jogosultsága, a kiértékelési kötés | megfigyelés eredete (`NO_SEND_RECORD`), intent, séma-release |
| `origin1` | `VERIFIED` / `ACCEPTED`, `full_acceptance: NOT_ACCEPTED` | ugyanez, és pinekkel a megfigyelés kötése | intent, séma-release, szolgáltatói hitelesség (a szolgáltató csonk) |

**A két részleges `ACCEPTED` nem helyettesíti az izolált PoC teljes elfogadását.** Egyik fixtúra sem tartalmaz listát; a lista-lefedettséget a 3.3 tesztjei igazolják.

**Reprodukció (mért).** A kötési modul a pinelt Go image-ben, `-trimpath`-szal épült. A `bind.wasm` nyers digestje
`sha256:dcfbe2da58522f06f94b93e36deae8acdeb9fcfaed6232629cd079bd600ee78d`. A rekordban szereplő `executed_digest` a modul **kanonizált** (lecsupaszított) alakjának digestje
(`wasmcanon.ExecutedDigest`), nem a nyers fájlé: `sha256:be9ee138957c98a4735f1bce633696c29165add92bd61647b605636b92c078c6`, bitre azonos a rögzítettel. A mérvadó a kanonizált digest.
Egy review azt állította, hogy a rögzített digest nem reprodukálható; ez a nyers és a kanonizált digest összehasonlításából fakadt tévedés volt, az újramérés megcáfolta.
Más Go-toolchainnel épített modul digestjét nem mértük, és erre nincs elfogadási igény.

## 4. A használat előfeltételei

- **Kizárólag megbízható, kontrollált bemenet.** Az Engine erőforrás-amplifikációja (E1) backlogban van; a PoC csak olyan bemenettel használható, amelynek mérete és alakja a futtató felügyelete alatt áll.
  Nem megbízhatatlan vagy külső forrásból érkező kéréshez.
- **A teljes paritásmátrix külön futtatott evidencia, nem automatikus CI-kapu.** A `tools/parity/matrix.py` egyik workflow-ban sem fut. A védelmet a CI-ben a közös vektorok és a szerződéstesztek adják;
  a mátrix eredménye (3.1) a jelölt SHA-jához kötött kézi mérés.
- Tesztkulcsok, kitalált azonosítók, szolgáltatói csonk: a rögzített futások nem állítanak szolgáltatói hitelességet vagy éles kulcskezelést.
- A pinek mozgatása felülvizsgált változtatás, utána friss futás kell; a bináris-digest nem hagyható el.

## 5. Elfogadott korlátok és backlog

Egyik sem blokkolja az izolált PoC elfogadását; mind tulajdonosi döntéssel elfogadott vagy backlogba tett.

**Engine**
- E1, erőforrás-amplifikáció (lásd 4.).
- Kilenc normatív Go-tesztrés; a Go-mutáció nem fut a CI-ben, a 101 Go-túlélő osztályozása az r7 review-n túl nem történt meg.
- Hét mutációs időtúllépés, az r7 jelentés indoklásával elfogadva; három ismert Rust-túlélő (kettő ekvivalens, egy konstrukció szerint elérhetetlen).
- A `gate.yml` a Rust `@stable`-t használja, a `Cargo.lock` nincs verziókezelve: a Rust-oldali toolchain és függőségek nem rögzítettek (a `docgate` 1.96.1-re rögzített).
- Az r6 Rust-mutáció nyers kimenete nem maradt meg.
- A delta-review backlogja: Go–Rust eltérés egy különleges kulcsnévre (`$serde_json::private::RawValue` mint első kulcs; a Rust elutasít, téves verdikt nincs); a `"protocol":-0` eltérő hibakódja;
  a `Request` burkoló védelmét csak a mátrix fogja, CI-teszt nem.

**Relay**
- B-2: a szerződés- és verifier-verzióazonosítók (`cic-object-request-map/3`, `cic-bound-request-record/1`, az `o1verify` 10-es verziója) a levezetés változása után nem emelkedtek.
  A régi bizonyíték elutasított, téves elfogadás nincs. A rendezés a nem publikált változtatások integrációjával együtt történik: a történeti bizonyítékot a létrehozásakor érvényes verifier-verzióhoz kötjük,
  nincs automatikus fallback, újracímkézés vagy történeti bizonyíték-átírás.
- B-3: a verdikt belső olvasása nem szigorú (más betűállású vagy kétszer szereplő tag elfogadott); kihasználásához a pinelt motornak kell hibáznia. Backlog.
- B-4: két teszthiány (a 3-as verzió elutasítása, az `observation` rendezése), és a hamisított lista-bejegyzésekre nincs állandó `VerifyInput`-teszt. Backlog.
- A régi, protokoll 1 evaluátor-határ (`engine-cross-repo.yml`, `scripts/poc-baseline.env`) pinje szándékosan nem mozdult.
- Dokumentációs korrekció: B-1, B-5 és B-6 külön PR-ban (#308).

## 6. Még nem teljesített elfogadási feltételek

1. **Egységes végleges PoC-jelölt.** A nyilvános integráció lezárt; a még nem publikált, tulajdonosi felülvizsgálatot váró Relay-változtatások integrációja hátra van. Ezek részletei itt nem szerepelnek.
   Az integráció után a kapcsolatot (mi került be, mi lett kiváltva) és az érintett verzióazonosítókat (B-2) ebbe a lapba kell felvenni.
2. **Végleges integrációs evidencia** a végleges jelölt commitjához kötve; a jelen lap 3. szakaszának evidenciája a `53e12cd` publikus állapotra szól, nem a végleges jelöltre.
3. **A `full_acceptance: ACCEPTED`** az izolált PoC-ra: a megfigyelés eredetének, az intentnek és a séma-releasenek a kötése a teljes láncban (a fixtúrák ezeket nem állítják).
4. **A tulajdonos elfogadó döntése** a végleges jelöltre. Addig a lap állapota tervezet.

## 7. HOLD

Production, éles OCI-végrehajtás, valódi PKI, T3, release, a Relay biztonsági javításainak publikálása és új funkció: a lap nem érinti, és az elfogadás sem engedélyezi őket.
