# Eredetkötés: Forms-kimenet és Oracle-megfigyelés — következő munkacsomag

**Státusz: concept, szerződéses előkészítés.** Nincs kódja. A cél: a WP4 fixture-bemenetei helyén igazolható eredetű bemenetek álljanak.

## Mi van ma

| Bemenet | Amit a lánc ma ellenőriz | Amit csak elhisz |
|---|---|---|
| Forms objektum | a projekció bájtjainak digestje; a receipt, az element evidence és az objektum-digest egymáshoz való viszonya (`pkg/boundrecord`) | a Forms `output_digest` helyessége és az, hogy a receiptet ki adta |
| séma | a bájtok digestje | hogy a séma admittált kiadás: a release-admisszió szemantikája megvan (`pkg/releaseadmission`), bekötés nélkül (az aláírás-ellenőrző kód, `CryptoVerifier`, létezik, de nincs hívója, és nem a registry kiadásformátumát ellenőrzi) |
| Oracle megfigyelés | azonosság és scope a realization contexttel, lefedettség a pinelt szabályokból (`pkg/observation`) | hogy a nyers válasz a szolgáltatótól, ebben a futásban jött |
| láncszemek `verifiers` mezője | jelen van | a megnevezett verifier valóban lefutott |

## Célállítások

- **ORIGIN-1.** A kötési rekord megfigyelés-linkje ugyanannak az artifactnak egy jogosított, rögzített `cic-flow.send` válaszára mutat: a válasz digestje egyezik, a kérés a pinelt realization context scope-jában ment.
- **ORIGIN-2.** A Forms objektum, receipt és element evidence a hitelesített materializációs bemenetekből (szerzői dokumentum, admittált séma, capability-térkép, release-adatok, a Forms implementáció identitása) determinisztikus újraszámolással helyesen származik. Nem a receipt önálló kibocsátójának identitását igazolja.
- **ORIGIN-3.** A séma azonossága admittált kiadáshoz kötött.
- **ORIGIN-4.** Ami nem ellenőrizhető, azt az eredmény külön, meg nem szerzett állításként nevezi meg.

## Tulajdonosi döntések (2026-12-04)

1. **Hatókör:** az első PoC egyetlen workflow több lépése: admittált séma → Forms (intent, receipt, projekció) → jogosított Oracle megfigyelés → kötési modul → kiértékelő → proof chain, bizonyítéktár, verifier. Külön artifactok bizalmi összekapcsolása későbbi bővítés.
2. **Válaszbájtok:** a ténylegesen rögzített szolgáltatói válasz eredeti bájtjai kötendők, és az ezekből képzett megfigyeléshez vezető átalakításnak ellenőrizhetőnek kell lennie; két külön digest nem elég.
3. **Forms receipt:** a meglévő Forms receipt-, release- és trust-szerződések szerinti, explicit felhatalmazott kibocsátó hitelesíti, nem automatikusan a Relay rögzítő kulcsa. Új aláírói mechanizmus csak akkor, ha a meglévő bizonyíthatóan elégtelen.
4. **Release-admisszió:** az aláírás-ellenőrzés az ORIGIN-3 **blokkoló előfeltétele**.
5. **Állítási határ:** a jogosított Relay meghatározott végrehajtásban és scope mellett rögzítette az adott szolgáltatói választ. Szolgáltatói kriptográfiai attestációt sem a dokumentáció, sem a verifier eredménye nem állíthat.

## Döntések a szerződésfelmérés után (2026-12-04)

A felmérés: `cic-factory` `docs/poc-origin/contract-survey-2026-12-04.md`. Ezek a fenti 3. döntést módosítják.

| # | Döntés |
|---|---|
| D1 | determinisztikus Forms-újraszámolás; új receipt-aláírási tartomány és szerepkör nincs. Az `output_digest` és a `schema_digest` tényleges újraszámolása kötelező |
| D2 | a registry meglévő `release` és `cic_countersign` formátumát kell ellenőrizni; kötelező a `build_hash` tartalmi kötése, az X.509 lánc, a jogosultság és a külső, pinelt horgony |
| D3 | külön P0 munkaszál; a horgonyt, az aláírói jogosultságot és az időszabályt a tulajdonos választja |
| D4 | a Forms #175–#176–#180 verem ellenőrzött integrációja; a fixture nem production receipt |
| D5 | az Oracle modul `cic-flow.send` migrációja a `devel` ágra, utána pin-emelés; a régi pin megmarad |
| D6 | a nyers választ a host tárolja, tartalom szerint címezve, méretkorláttal, érzékeny adatként kezelve; hiányzó bizonyíték elutasítás |

Sorrend: ORIGIN-4 ([`poc-origin-claims.md`](poc-origin-claims.md)), ORIGIN-1, a Forms és Oracle verem befogadása (párhuzamosan D3), ORIGIN-3, ORIGIN-2, teljes PoC. Az evaluator replay HOLD.

## Nyitott a szerződéses előkészítésben

- A meglévő Forms receipt-, release- és trust-szerződések felmérése a 3. döntéshez.
- A rögzített host-interakció ma a válasz mely bájtjait köti, és ezek a bizonyítéktárba kerülnek-e.
- A tanúsítványlánc 2026-12-31-i lejárata és a kulcsőrzés tulajdonosi ügy.

Valódi OCI-hozzáférés az első elfogadási vektorokhoz nem szükséges; a valódi infrastruktúrán futó PoC-hoz igen.
