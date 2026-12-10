# WP4 elfogadási megfeleltetés

A [`wp4-evaluation-evidence.md`](wp4-evaluation-evidence.md) 10. szakaszának vektorai, a hozzájuk tartozó tesztek és futási bizonyítékok. Ez a lap megfeleltetés; az elfogadás a tulajdonos döntése.

| Szempont | Állapot (2026-12-04) |
|---|---|
| helyi PASS | igen |
| CI PASS | igen, a `main` ágon is |
| normatív megfelelés | a tulajdonos a bizonyított hatókörben lezárta, a 10.1 pontosításával |
| integráció a `main` ágra | igen, 2026-12-04 (`801a1b6`); a Forms- és Oracle-eredet **nincs** bekötve |

## Futtatási helyek

| Jel | Mi futtatja |
|---|---|
| **E** | valódi Engine (`91c412d`, `sha256:16089aba…9eef`): `scripts/engine_vertical_slice.sh`, CI-ben a `wp4-acceptance` workflow, a futás `wp4-acceptance` artifactjával |
| **V** | az E futás exportált csomagjai, külön, hálózat nélküli `o1verify` folyamatban (`scripts/wp4_verify_packages.py`) |
| **T** | a rendes Go tesztfutás (Engine nélkül; CI: `verify`, `coverage`) |

## Vektorok

| § 10 | Vektor | Tesztek | Hely |
|---|---|---|---|
| 1 | pozitív `CONFORMANT` és `DRIFT` | `TestWP4E2E_RealEngineBindingModule`; csomagok: `conformant`, `drift` | E, V |
| 2 | két azonos bemenetű végrehajtás | `TestWP4E2E_RealEngineTwoExecutionsOfOneInput`; csomagok: `same-input-0/1` és a két azonosító | E, V |
| 3 | a 8. szakasz sorai külön negatívként | `TestEveryRowOfTheEvaluationBindingIsRefusedOnItsOwn`, `TestEveryStoredObjectIsNeededAndChecked`, `TestAnUnknownHostBoundaryIsRefused`, `TestABadVersion3RecordIsRefused`, `TestAClaimIsReadAndReuseAcrossChainsIsRefused`; sérült csomag és újrahasznált azonosító | T, V |
| 4 | verifier-verziók (10.1) | teljes artifact a régi verifierrel: egyszeri mérés, lásd lent; támogatott verifier önálló elutasításai: `TestAnUnknownHostBoundaryIsRefused`, `TestABadVersion3RecordIsRefused`, `TestEveryRowOfTheEvaluationBinding…`, a „dressed as one from before” ellenpróba | kézi, T |
| 5 | második kiértékelő policy-bejegyzéssel és anélkül | `TestWP4E2E_RealEngineSecondBinaryNeedsAPolicyEntry` (ugyanaz az Engine egy hozzáfűzött bájttal, nem független megvalósítás); csomagok: `second-evaluator`, `second-evaluator-refused` | E, V |
| 6 | csere vagy helyben módosítás; dinamikusan linkelt elutasítva | `TestTheExecutedBytesCannotBeChangedAfterTheDigest`, `TestASelfContainedExecutableIsRequiredWhenAsked`, `TestOnlyThePinnedBytesRun` | T |
| 7 | idegen modul; átemelt rekord | `TestEveryRowOfTheEvaluationBinding…` (`foreign module`, `execution`, `workflow`, `step`), `TestAValidSignatureDoesNotMakeAWrongStatementAcceptable` | T |
| 8 | a 8.1 sorainak egyenkénti megrontása | `TestEveryRowOfTheEvaluationBinding…`; a döntés és a kontextus mezői: `pkg/o1verify/authz_test.go`; a kötés mezői: `TestEverySwappedLinkIsRefusedWithItsOwnCode` | T |
| 9 | második hívás; igazolható sikertelen végrehajtás | `TestAnAcceptedEvaluationIsRecordedAndASecondCallFailsTheStep`, `TestASecondCallFailsTheStepAfterADeniedAndAFailedOne`, `TestWP4E2E_AFailedEvaluationFailsTheStep…`, `TestWP4Store_WithoutTheStoreNothingIsClaimed`; `ungranted-module` csomag | T, E, V |
| 10 | eltérő bemenet, azonos verdikt, eltérő kötés | `TestWP4E2E_RealEngineAnotherInputWithTheSameVerdict`, `TestTheInputBindingDigestCoversEveryLink` | E, T |

## Érvényesen aláírt, tartalmilag hibás láncok

`cmd/o1verify/wp4_forged_test.go` a rögzített valódi futás állításait átírja, minden digestet a lánc-hashig újraszámol, a tárolási tanúsítást a pinelt bundle-ben szereplő tesztkulccsal aláírja, és a teljes parancsot futtatja. A változatlanul újraépített futás elfogadott és a lánc-hash azonos az eredetivel. A hamisítások mindegyikénél az aláírás igazolódik (`PERSISTED`), az eredmény `NOT_VERIFIED`, és kizárólag a saját szemantikai kód jelenik meg: más végrehajtás vagy bemenet rekordja, nem jogosult modul, saját policy, nem engedett kiértékelő, a verdikttel ellentétes eredmény, a megfigyeléstől eltérő `observed` oldal, második kiértékelés, sikertelen kiértékelés feletti siker, a WP4 előttinek öltöztetett `evaluate` lépés, kiértékelés nélküli siker, visszatartott bizonyíték.

**Ismert korlát (`TestKnownLimitAConsistentlyForgedAnswerIsAccepted`):** a verifier nem futtatja újra a kiértékelőt. Aki a rögzítő kulcs birtokában a kiértékelő válaszát és mindent, ami rá épül, következetesen átírja, annak az artifactja **elfogadott**. Ez a 11. szakasz határa (a Relay megbízhatóságát nem bizonyítjuk). Lezárása az `o1verify` opcionális újrafuttatása lehetne a pinelt binárissal; nincs eldöntve.

## A 4. vektor mérése

Régi verifier: `o1verify` a `2462196` commitból (`verifier.version` = `1`). Bemenet: a `47299601992` CI futás hét csomagja, valamint az újra aláírt, „WP4 előttinek öltöztetett” ellenpróba fájljai.

**A teljes WP4 artifact visszautasítása** — teljesül, mind a hét csomagra `NOT_VERIFIED`:

| Csomag | Kódok |
|---|---|
| `conformant`, `drift`, `same-input-0/1`, `second-evaluator`, `second-evaluator-refused` | `EXECUTION_CONTEXT_DIGEST_MISMATCH`, `HOST_INTERACTIONS_INVALID` |
| `ungranted-module` (nincs kiértékelési rekord) | `EXECUTION_CONTEXT_DIGEST_MISMATCH` |

**Az új elemek önálló elutasítása**

| Új elem | régi verifier | támogatott verifier (`2`) |
|---|---|---|
| v3 kontextus | elutasítja | ismeri; ismeretlen változatot elutasít |
| `CICEVALINTv1` rekord | elutasítja | ismeri; ismeretlen fejlécet elutasít |
| `evaluate` határ egyedüli elemként | **elfogadja** (`VERIFIED`, `COMPLETE`) | `EVALUATION_MISSING` |

A harmadik sor a régi verifier korlátja (WP4-VER-C); a lezárás a WP4-VER-A, nem a történeti viselkedés átírása. A CI csomag `provenance.txt` fájljában és az eredményben szereplő verifier-digest azonosít egy buildet, de önmagában nem teszi elfogadott implementációvá. A `main` ágon még nincs `o1verify`.

## A megőrzött bizonyítékcsomag

A tulajdonos által technológiailag elfogadott futás (`wp4-acceptance`, run `47299601992`, ág-fej `c8bc3ac`, a futtatott `48c1341` a GitHub PR merge-commitja `eca442c` fölött):

| Elem | sha256 |
|---|---|
| az artifact zip | `9dc75b1b1c2259b682e2d11e752d3e7b438192ed71693f870fac7cdf139b896d` |
| a kicsomagolt tartalom `SHA256SUMS` fájlja | `259a00c123d0ab68fd5f2f766389ce02c6faf73cef858edd34e74472dd87fb65` |

A CI 90 napig tartja meg. A tartós példány a tulajdonos gépén, a repón kívül van (`evidence/wp4-acceptance/run-47299601992/`: zip, tartalom, a 4. vektor mérése). Második, független tárolási hely nincs kijelölve.

## A `main` ágon futott acceptance

`wp4-acceptance`, run `47382998643`, commit `801a1b6`: Engine `109d3e2`, bináris `sha256:758b2147…`, a hét csomag és a negatív próbák PASS.

| Elem | sha256 |
|---|---|
| az artifact zip | `bfeeed86117c11beb17996426afe4587f31aecaa70759279fff12199173c7c84` |
| a kicsomagolt tartalom `SHA256SUMS` fájlja | `1ff1d4e2bfa271f3001eaaacfbf848deac7c092bd35b000e521d6dc6cacd220f` |

A korábbi futások a PR-láncon, az újraépítés előtti commitazonosítókat igazolják. A régi–új megfeleltetés: `cic-factory` `docs/o1s-rebuild/`.

## Amit ez a megfeleltetés nem állít


- A bemenetek teszt-fixture-ök, nem Forms-kimenet; a scope, a megfigyelés eredete és a láncszemek `verifiers` mezői a hívó állításai.
- Független reprodukció nincs: ugyanaz a forrás épül kétszer.
- A lefedő szabályok modulkiadáshoz tartozását a modul jogosítása hordozza.
- Az elfogadott végrehajtási azonosítók listáját a hívó vezeti.
