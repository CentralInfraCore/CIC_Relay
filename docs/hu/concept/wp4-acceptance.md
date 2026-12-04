# WP4 elfogadási megfeleltetés

A [`wp4-evaluation-evidence.md`](wp4-evaluation-evidence.md) 10. szakaszának vektorai, a hozzájuk tartozó tesztek és futási bizonyítékok. Ez a lap megfeleltetés, nem elfogadás: az elfogadás a tulajdonos döntése.

## Futtatási helyek

| Jel | Mi futtatja |
|---|---|
| **E** | valódi Engine (`109d3e2`, `sha256:758b2147…`): `scripts/engine_vertical_slice.sh`, CI-ben a `wp4-acceptance` workflow, a futás `wp4-acceptance` artifactjával |
| **V** | az E futás exportált csomagjai, külön, hálózat nélküli `o1verify` folyamatban (`scripts/wp4_verify_packages.py`) |
| **T** | a rendes Go tesztfutás (Engine nélkül; CI: `verify`, `coverage`) |

## Vektorok

| § 10 | Vektor | Tesztek | Hely |
|---|---|---|---|
| 1 | pozitív `CONFORMANT` és `DRIFT` | `TestWP4E2E_RealEngineBindingModule`; csomagok: `conformant`, `drift` | E, V |
| 2 | két azonos bemenetű végrehajtás | `TestWP4E2E_RealEngineTwoExecutionsOfOneInput`; csomagok: `same-input-0/1` és a két azonosító | E, V |
| 3 | a 8. szakasz sorai külön negatívként | `TestEveryRowOfTheEvaluationBindingIsRefusedOnItsOwn`, `TestEveryStoredObjectIsNeededAndChecked`, `TestAnUnknownHostBoundaryIsRefused`, `TestABadVersion3RecordIsRefused`, `TestAClaimIsReadAndReuseAcrossChainsIsRefused`; sérült csomag és újrahasznált azonosító | T, V |
| 4 | a korábbi verifier elutasít | egyszeri mérés, lásd lent — **részben** | kézi |
| 5 | második kiértékelő policy-bejegyzéssel és anélkül | `TestWP4E2E_RealEngineSecondBinaryNeedsAPolicyEntry` (ugyanaz az Engine egy hozzáfűzött bájttal, nem független megvalósítás); csomagok: `second-evaluator`, `second-evaluator-refused` | E, V |
| 6 | csere vagy helyben módosítás; dinamikusan linkelt elutasítva | `TestTheExecutedBytesCannotBeChangedAfterTheDigest`, `TestASelfContainedExecutableIsRequiredWhenAsked`, `TestOnlyThePinnedBytesRun` | T |
| 7 | idegen modul; átemelt rekord | `TestEveryRowOfTheEvaluationBinding…` (`foreign module`, `execution`, `workflow`, `step`), `TestAValidSignatureDoesNotMakeAWrongStatementAcceptable` | T |
| 8 | a 8.1 sorainak egyenkénti megrontása | `TestEveryRowOfTheEvaluationBinding…`; a döntés és a kontextus mezői: `pkg/o1verify/authz_test.go`; a kötés mezői: `TestEverySwappedLinkIsRefusedWithItsOwnCode` | T |
| 9 | második hívás; igazolható sikertelen végrehajtás | `TestAnAcceptedEvaluationIsRecordedAndASecondCallFailsTheStep`, `TestASecondCallFailsTheStepAfterADeniedAndAFailedOne`, `TestWP4E2E_AFailedEvaluationFailsTheStep…`, `TestWP4Store_WithoutTheStoreNothingIsClaimed`; `ungranted-module` csomag | T, E, V |
| 10 | eltérő bemenet, azonos verdikt, eltérő kötés | `TestWP4E2E_RealEngineAnotherInputWithTheSameVerdict`, `TestTheInputBindingDigestCoversEveryLink` | E, T |

## Érvényesen aláírt, tartalmilag hibás láncok

`cmd/o1verify/wp4_forged_test.go` a rögzített valódi futás állításait átírja, minden digestet a lánc-hashig újraszámol, a tárolási tanúsítást a pinelt bundle-ben szereplő tesztkulccsal aláírja, és a teljes parancsot futtatja. A változatlanul újraépített futás elfogadott és a lánc-hash azonos az eredetivel. A hamisítások mindegyikénél az aláírás igazolódik (`PERSISTED`), az eredmény `NOT_VERIFIED`, és kizárólag a saját szemantikai kód jelenik meg: más végrehajtás vagy bemenet rekordja, nem jogosult modul, saját policy, nem engedett kiértékelő, a verdikttel ellentétes eredmény, a megfigyeléstől eltérő `observed` oldal, második kiértékelés, sikertelen kiértékelés feletti siker, kiértékelés nélküli siker, visszatartott bizonyíték.

**Ismert korlát (`TestKnownLimitAConsistentlyForgedAnswerIsAccepted`):** a verifier nem futtatja újra a kiértékelőt. Aki a rögzítő kulcs birtokában a kiértékelő válaszát és mindent, ami rá épül, következetesen átírja, annak az artifactja **elfogadott**. Ez a 11. szakasz határa (a Relay megbízhatóságát nem bizonyítjuk). Lezárása az `o1verify` opcionális újrafuttatása lehetne a pinelt binárissal; nincs eldöntve.

## A 4. vektor mérése

A WP4 verifier-egységek előtti `o1verify` (`2462196`) a `conformant` csomagra `NOT_VERIFIED`: `HOST_INTERACTIONS_INVALID` (ismeretlen `CICEVALINTv1` rekord) és `EXECUTION_CONTEXT_DIGEST_MISMATCH` (v3 kontextus). Az `evaluate` határt **külön nem** utasítja el: a régi verifier a `host_boundary` értékét nem vizsgálta. A jelenlegi verifier ismeretlen értékre elutasít. A `main` ágon még nincs `o1verify`.

## Amit ez a megfeleltetés nem állít

- A szerződés fejléce még `concept`, „kód nélkül” állapotot ír; a státusz átírása az elfogadás része, nem ezé a lapé.

- A bemenetek teszt-fixture-ök, nem Forms-kimenet; a scope, a megfigyelés eredete és a láncszemek `verifiers` mezői a hívó állításai.
- Független reprodukció nincs: ugyanaz a forrás épül kétszer.
- A lefedő szabályok modulkiadáshoz tartozását a modul jogosítása hordozza.
- Az elfogadott végrehajtási azonosítók listáját a hívó vezeti.
- Integráció a `main` ágra nem történt; az egységek egymásra épülő draft PR-ek.
