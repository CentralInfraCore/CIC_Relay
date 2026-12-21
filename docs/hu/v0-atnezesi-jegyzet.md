# v0 szintetikus átnézési jegyzet — forráskód-review ág

Ez az ág **forráskód-review célú**; nem kiadás, nincs merge-kérés, nincs tanúsítványkiadás. Az alapja a publikus `main` (`c7a64dd`, PR #318).

## A futtatott és a repóban található WASM eltérése (kiadási korlát)

A mérések a cic-module-oracle-cloud modul `35a3d3d` forrásából épített **lokális** WASM-ot futtatták (`oracle-module-e34.wasm`, sha256 `aa0de1b7689b9a7bb7a488f0d31ded784a9faa04b28f1064851955a638010a0d`). A modul-repó review-ágában commitolt `module/module.wasm` (sha256 `88ff6b03befeb87630b7e34611ec34455b7f82cda83828757836301f96f408eb`) régebbi build, nem a mért kód; nem lett lecserélve. Kiadás előtt újra kell építeni és aláírni (külön döntés). A Relay-oldali tesztek a modult a környezetből kapják, nem commitolt artefaktumként.

## Titokkeresés

A `.gitleaks.toml` az alapértelmezett szabályokat bővíti három pontos kivétellel: a `SECRET_IN_EVIDENCE` negatív tesztek három kitalált canary értéke (fájl ÉS pontos érték egyszerre). Más érték ugyanezekben a fájlokban, vagy ugyanez az érték máshol, továbbra is találat.

## Szintetikus mérési eredmények és bizonyítási korlátok

**Hatókör.** A v0 mérések egy helyi, izolált, szintetikus környezetben készültek: szimulált szolgáltató (nem valódi OCI), egyszer használatos dev Vault, szintetikusan aláírt sémák és trust. Az eredmények a szimulált szolgáltatóra és a helyi aláírt láncokra vonatkoznak; valódi OCI-ról, valódi egységekről vagy CPU-arányról nem állítanak.

**Mért (a `pinned4` baseline, Relay `92006be`, Oracle `35a3d3d`, registry `194c9cd`; a relay bináris sha256 `08a3b7ee59a2506d07ebc25be4e9c423bf8e69e610f138ff94f6d4b0fb63a07a`):**
- VCN, Subnet: CONFORMANT → külső drift → DRIFT → felhatalmazott helyreállítás (egy UPDATE) → CONFORMANT; minden lánc független offline verifierrel `full_acceptance: ACCEPTED`.
- Instance (eredeti `ComputeResourceOracleCloud` séma, szintetikus egység- és CPU-szerződéssel): legjobb ítélet **INCOMPLETE**; drift → DRIFT; helyreállítás után a drift eltűnik.
- Boot volume társmegfigyelés: 1 pozitív, 1 méret-drift, 8 negatív kontroll.
- Instance–Subnet kapcsolat: RELATION_CONFORMANT / RELATION_DRIFT / RELATION_NOT_VERIFIED; a teljes acceptance a nem megfelelő kapcsolatot elutasítja.
- Háromobjektumos forgatókönyv: 9/9 lánc ACCEPTED, 3 szolgáltatói írás.

**Nem állítjuk / ismert korlátok:**
- Az Instance CONFORMANT ítélete nem érhető el: a `spot` és a `network_interfaces` bizonyítatlan (megnevezett hiány).
- Szintetikus egységpár: `synthetic-ocpu` → `synthetic-core` (1:2) és GiB; valódi `ocpu`→`core` pár nincs a táblában.
- A numerikus profil a `2.0`/`16.0` alakot elutasítja; valódi OCI-válaszon nincs mérve.
- Nincs valódi OCI-mérés, nincs független (külső) review, nincs független idő-bizonyíték a v0 futásokhoz.
- Az Instance séma a registry munkapéldánya (nincs kiadott, aláírt fájl).
