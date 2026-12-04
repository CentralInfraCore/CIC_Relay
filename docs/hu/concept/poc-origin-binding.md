# Eredetkötés: Forms-kimenet és Oracle-megfigyelés — következő munkacsomag

**Státusz: concept, előkészítés.** Nincs kódja. A cél: a WP4 fixture-bemenetei helyén igazolható eredetű bemenetek álljanak.

## Mi van ma

| Bemenet | Amit a lánc ma ellenőriz | Amit csak elhisz |
|---|---|---|
| Forms objektum | a projekció bájtjainak digestje; a receipt, az element evidence és az objektum-digest egymáshoz való viszonya (`pkg/boundrecord`) | a Forms `output_digest` helyessége és az, hogy a receiptet ki adta |
| séma | a bájtok digestje | hogy a séma admittált kiadás: a release-admisszió szemantikája megvan (`pkg/releaseadmission`), aláírás-ellenőrzés nélkül |
| Oracle megfigyelés | azonosság és scope a realization contexttel, lefedettség a pinelt szabályokból (`pkg/observation`) | hogy a nyers válasz a szolgáltatótól, ebben a futásban jött |
| láncszemek `verifiers` mezője | jelen van | a megnevezett verifier valóban lefutott |

## Célállítások

- **ORIGIN-1.** A kötési rekord megfigyelés-linkje ugyanannak az artifactnak egy jogosított, rögzített `cic-flow.send` válaszára mutat: a válasz digestje egyezik, a kérés a pinelt realization context scope-jában ment.
- **ORIGIN-2.** A Forms receipt kibocsátója az operátor trust bundle-jében felhatalmazott, és a verifier ezt az artifactból és a tárolt bájtokból ellenőrzi.
- **ORIGIN-3.** A séma azonossága admittált kiadáshoz kötött.
- **ORIGIN-4.** Ami nem ellenőrizhető, azt az eredmény külön, meg nem szerzett állításként nevezi meg.

## Eldöntendő a megvalósítás előtt

1. A megfigyelés és a kiértékelés egy workflow két lépése legyen, vagy külön artifactok hivatkozása?
2. A rögzített host-interakció ma a válasz mely bájtjait köti, és elég-e a megfigyelés-linkhez (a bájtok tárolása a bizonyítéktárban)?
3. Ki és mivel írja alá a Forms receiptet? A tanúsítványlánc 2026-12-31-i lejárata és a kulcsőrzés tulajdonosi döntés.
4. A release-admisszió aláírás-ellenőrzése HOLD: ORIGIN-3 e nélkül nem teljesíthető.
5. A szolgáltatói válasz hitelessége: a szolgáltató nem ír alá, ezért a legerősebb állítás a Relay rögzítése a jogosított hívásról.

Valódi OCI-hozzáférés az első elfogadási vektorokhoz nem szükséges; a valódi infrastruktúrán futó PoC-hoz igen.
