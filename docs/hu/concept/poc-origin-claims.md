# ORIGIN-4: a verifier állításlistája és a teljes elfogadás

**Státusz: implemented** (`pkg/o1verify/claims.go`, verifier verzió `15` (a `14` óta)). Szerződéses kiegészítés a `cic:o1:verification-result` eredményhez: két új, kötelezően jelen lévő mező. A verifier aláírása a teljes eredményre vonatkozik, ezért ezeket is fedi; új aláírási formátum nincs. A korábban közzétett zárt séma (`additionalProperties: false`) a `3`-as és későbbi verziók eredményét **nem** fogadja el.

## Mezők

| Mező | Jelentés |
|---|---|
| `claims` | rögzített sorrendű lista: `id`, `status` (`ESTABLISHED` / `NOT_ESTABLISHED`), `mandatory`, nem igazolt állításnál `reason`, kiértékelési és megfigyelési állításnál `steps`, a megfigyelési kötésnél `basis` (az operátori pinek), a séma-admissziónál `releases` és `checked_at` is |
| `full_acceptance` | `ACCEPTED` csak akkor, ha `acceptance` = `ACCEPTED` **és** minden kötelező állítás igazolt; egyébként `NOT_ACCEPTED`, illetve ha az `acceptance` nem értékelt, `NOT_EVALUATED` |

A listát, a sorrendet, a kötelezőséget és minden státuszt a verifier dönti el a saját ellenőrzéseiből. Nincs kapcsoló, bemenet vagy artifact-mező, amely állítást hozzáadna, elvenne, lazítana vagy kijelentene. A hívó által megadott operátori pinek (kiértékelő policy, küldési policy, realization context, lépésszöveg, registry trust policy, materializációs bundle) azt mondják meg, mely operátori dokumentumok elfogadottak; nélkülük az állítás nem igazolt. A lista, egy jelentés vagy a kötelezőség változása új verifier-verzió.

## Állítások

| `id` | Kötelező | Mikor igazolt |
|---|---|---|
| `proof_chain_integrity` | igen | `evidence_verdict` = `VERIFIED` |
| `evaluator_authorization` | igen | `VERIFIED`, és van sikeres kiértékelt lépés; a `steps` sorolja fel |
| `evaluation_binding` | igen | ugyanígy |
| `intent_origin` | igen | minden sikeres kiértékelt lépés receiptje a hitelesített szerzői dokumentumot nevezi meg bemenetként ([`materializacios_jegyzek.md`](materializacios_jegyzek.md)) |
| `forms_materialization` | igen | a receipt, az objektum és az element evidence bájtra azonos a hitelesített bemenetekből végzett Forms-újraszámolással |
| `schema_release_admission` | igen | minden sikeres kiértékelt lépés sémabájtjai a pinelt trust policy szerint elfogadott release-t adnak ([`registry_release_ellenorzes.md`](registry_release_ellenorzes.md)) |
| `expected_schema_release` | igen | a lépés sémája bájtra a hitelesített jegyzékben megnevezett release |
| `observation_response_binding` | igen | [`poc-observation-origin.md`](poc-observation-origin.md) lánca minden sikeres kiértékelt lépésre fennáll |
| `step_input_composition` | igen | [`osszetett_lepesbemenet.md`](osszetett_lepesbemenet.md): **minden sikeres kiértékelt lépés bemenete összeállítás**, minden összeállító lépés bemenete a megőrzött bájtokból újraépíthető, és az adatút minden lépésszövege pinelt (`--accept-step-text`) |
| `workflow_input_origin` | igen | a hitelesített `/2` jegyzék a bemenetet egészben olvasó lépés megőrzött kanonikus bájtjait hagyja jóvá, és a `step_input_composition` igazolt ([`materializacios_jegyzek.md`](materializacios_jegyzek.md)) |
| `provider_correspondence` | igen | a lépések pontosan a jegyzékben megnevezett, elfogadott release-ű megfeleltetéssel (vagy megnevezés híján anélkül) lettek leképezve ([`szolgaltatoi_megfeleltetes.md`](szolgaltatoi_megfeleltetes.md)) |
| `grammar_release_identity` | igen | az újraszámolt materializáció grammarjának fájljai, a jegyzék release-tagjai és egy elfogadott, aláírt `PrimitiveRelease` rekord egyeznek (PR-D1, `grammar_release_azonossag.md`) |
| `workflow_input_client_bytes` | nem | a kliens által küldött bájtok nem maradnak meg (`NO_RAW_EVIDENCE`) |
| `composition_source_tokens` | nem | a forrásszámok eredeti írásmódja nem része az evidenciának (`NO_RAW_EVIDENCE`) |
| `observation_effective_config` | nem | még nincs ellenőrzés |
| `observation_response_headers` | nem | még nincs ellenőrzés |
| `observation_time` | nem | még nincs ellenőrzés |
| `provider_attestation` | nem | a PoC nem állítja (`NOT_CLAIMED`) |
| `independent_time_evidence` | nem | a követelmény tulajdonosi döntés (D3), addig `OWNER_DECISION_PENDING` |

Következmény: `full_acceptance` = `ACCEPTED` csak akkor adható, ha az operátor és a hívó minden fenti bemenetet és pint megad. Szintetikus bizalmi környezetben ez mérve van ([`teljes_acceptance_meres.md`](teljes_acceptance_meres.md)); valódi release-admisszióval **nincs**. Az `acceptance` jelentése nem változott.

## Állítási határ

A kiértékelési állítások a `steps`-ben felsorolt lépésekre vonatkoznak. Az eredet-állítások bevezetésekor meg kell kötni, hogy a teljes elfogadáshoz mely lépéseket kell lefedniük. A `proof_chain_integrity` nem mond semmit a bemenetek eredetéről. A verifier saját identitása továbbra is önbevallás (WP4-VER-A).

## Eredményséma-kompatibilitás

A közzétett `cic:o1:verification-result` séma zárt, és **nem változik**: nem lazítjuk.

| Verifier verzió | Eredmény a közzétett sémához képest |
|---|---|
| `1`, `2` | elfogadja |
| `3` | **nem fogadja el:** új tagok `claims`, `full_acceptance`; a `claims` elemei `id`, `status`, `mandatory`, `reason`, `steps` |
| `4` | **nem fogadja el:** a `3`-as tagjai, továbbá a `claims` elemein `basis`, és új `reason` értékek ([`poc-observation-origin.md`](poc-observation-origin.md)) |
| `5` | **nem fogadja el:** a `4`-es tagjai, továbbá két új állítás, a `claims` elemein `members` (`step`, `target`, `origin`, `source_step`, `source_digest`) és új `reason` értékek |
| `6` | az `5`-össel azonos alakú; a `step_input_composition` jelentése szigorodott (a kiértékelt bemenetet kell fednie), új `reason`: `EVALUATED_INPUT_NOT_COMPOSED` |

| `7` | **nem fogadja el:** a `6`-os tagjai, továbbá új állítás (`expected_schema_release`), a `claims` elemein `releases`, `checked_at` és új `reason` értékek |

| `8` | a `7`-essel azonos tagok; új állítás (`workflow_input_origin`), `basis` a materializációs állításokon, új `reason` értékek |
| `9` | a `8`-assal azonos tagok; új állítások (`provider_correspondence`, `grammar_release_identity`, `workflow_input_client_bytes`), a `workflow_input_origin` ellenőrzést kapott, és új `reason` értékek |
| `10` | a `9`-essel azonos tagok és állítások; a `grammar_release_identity` ellenőrzést kapott, új `reason` értékek |
| `14` | a `10`-essel azonos tagok és állítások; szigorúbb ellenőrzések, lásd lent |

### A `14`-es verzió a `10`-eshez képest

A `11`–`13` fejlesztési szám volt, kiadás nélkül. A `14` nem fogadja el visszamenőleg és nem migrálja a korábbi eredményeket: egy eredmény azt a verziót nevezi meg, amelyik hozta. Ugyanarra a bizonyítékra a `14` szigorúbb lehet, enyhébb nem.

| Változás | Kód | Hatás |
|---|---|---|
| elküldött interakció a lépés engedélyező, hitelesített sign+send döntése nélkül | `HOST_INTERACTION_UNAUTHORIZED` | probléma |
| az interakció más műveletet nevez meg, mint a döntés | `HOST_INTERACTION_OPERATION_MISMATCH` | probléma |
| a HTTP-metódus nem fér a döntés effektjébe | `HOST_INTERACTION_EFFECT_MISMATCH` | probléma |
| elutasítottként rögzített interakció választ hordoz | `HOST_INTERACTION_DENIED_BUT_ANSWERED` | probléma |
| ismerten hatással bíró natív komponens lépése (`http@1.0`, `cic.artifact.sign@1.0`, `cic.pipeline.*@1.0`, `cic.repo.build@1.0`, `ci.build@1.0`): a hatásairól nincs rekord | `NATIVE_EFFECT_NOT_COVERED` | feloldatlan hivatkozás, `NOT_VERIFIED` |
| engedélyező döntés principalja nem hiteles (azonosító, módszer, ismert vagy üres típus a feltétel, ugyanaz a szabály, mint a hostban) | `AUTHORIZATION_WITHOUT_PRINCIPAL` (meglévő kód, szigorúbb feltétel) | probléma |
| a kiértékelő verdiktje kétféleképpen olvasható (kétszer szereplő kulcs, más betűállású kulcs) | a kiértékelési rekord meglévő hibakódjai | probléma |

A host-interakciók effekt-ellenőrzése a `LegacyDigestOnlyAuthorization` könyvtári opcióval nem fut; a parancssori verifier ezt nem kínálja. A natív lépés feloldatlanként jelölése ettől az opciótól független. **Ez nem teljes körű effektlefedettségi bizonyítás:** a lista azonosítók felsorolása, ami nincs rajta, arról a verifier nem állítja, hogy hatásmentes; az artifact nem jelöli, hogy egy lépés natív-e. Teljes fehérlistás szerződéshez új bizonyítékformátum kell.

Aki a `3`–`8` verziójú eredményt sémával ellenőrzi, annak új, saját azonosítójú sémaverzió kell; ilyet még nem adtunk ki. A `cic-flow.send` válaszának két új kódja (`EVIDENCE_UNAVAILABLE`, `EVIDENCE_NOT_KEPT`) ugyanígy a közzétett válaszséma bővítése, és csak bekapcsolt megőrzésnél fordulhat elő. A küldési policy `retain_response` tagja nélkül a policy digestje változatlan.
