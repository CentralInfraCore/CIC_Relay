# WP-4 — a kiértékelés bizonyítéka (normatív kiegészítés)

**Státusz.** A 10. szakasz vektoraival lefedett hatókör a `main` ágon **implemented** (kód, teszt, zöld CI a valódi kiértékelős `wp4-acceptance` futással; `801a1b6`, 2026-12-04). A tulajdonos a technológiai elfogadást 2026-12-04-én megadta; a normatív elfogadást a bizonyított hatókörben a 10.1 rendezésével (WP4-VER-A pontosítás) ugyanaznap lezárta. Ez nem merge-engedély. A megfeleltetés: [`wp4-acceptance.md`](wp4-acceptance.md); a státusz az ott fel nem sorolt pontokra nem állít többet. Nem része: a kiértékelés újrafuttatása ([`wp4-evaluation-replay.md`](wp4-evaluation-replay.md), concept) és a bemenetek hiteles eredete ([`poc-origin-binding.md`](poc-origin-binding.md), concept).

A kulcsszavak (KELL, TILOS, SHOULD) normatívak. Az aláírás és a `CICCHAINv2` lánc formátuma **nem változik**; a `cic-path/1` és a `cic-elemid/1` szerződés változatlanul érvényes.

## 1. Szerepek

| Szereplő | Mit végez | Mit nem állíthat |
|---|---|---|
| Relay (host, rekorder) | futtat, jogosít, rögzít, a bizonyítékot eltárolja | a tartalom helyességét |
| WASM kötési modul | összeállítja a bemeneti kötést, kiértékelést kér, lezárja a kötési rekordot | hogy a kiértékelés megtörtént: ezt a host rögzíti |
| kiértékelő | a szerződés szerint verdiktet ad | saját identitását: azt a host állapítja meg |
| operátor | a pinelt trust bundle és a kiértékelő-policy kiadója | — |
| verifier | a bizonyítékból, futtatás nélkül ellenőriz | — |

## 2. A kötési modul és jogosultsága (WP4-AUTH)

- **WP4-AUTH-1.** A jogosultság neve `binding:evaluate`. Modulkiadásonként adható: a kiértékelő-policy `binding_modules` listájának egy eleme (`envelope_digest`, `profile_id`, `profile_digest`).
- **WP4-AUTH-2.** `evaluate` műveletet csak olyan modul hívhat, amelynek lépése `trust_state = authenticated`, `envelope_digest`-je nem null, és a hármasa szerepel a listában. A döntéshez hitelesített principal és rögzített végrehajtás (`execution_id`, V2 trace) is kell: ezek nélkül az `evaluate` lépés a végrehajtás előtt elutasított.
- **WP4-AUTH-3.** A jogosultság kizárólag az `evaluate` host-határt nyitja meg. Hálózati, aláírási és fájlrendszer-képességet nem ad.
- **WP4-AUTH-4.** A jogosultság nem öröklődik: más modulkiadás, más profil vagy módosított envelope új bejegyzést igényel.

Elvetett alternatíva: új aláírói szerep a trust bundle-ben. Az kulcshoz adná a jogot, nem a konkrét modulkiadáshoz, ezért tágabb.

### A reactor inicializálása (WP4-LIFE)

- **WP4-LIFE-1.** Az inicializálás **életciklus-művelet**, nem CIC művelet. Csak akkor fut, ha a modulhoz kötött, befogadott ABI-profil kéri: `"lifecycle": {"initialize": "wasi-reactor@1"}`. Más érték, hiányos vagy ismeretlen tag elutasított profil; a régi profil-olvasó a `lifecycle` tagot elutasítja. Profil nélküli és `lifecycle` nélküli modul viselkedése változatlan.
- **WP4-LIFE-2.** A host az `_initialize` exportot példányonként pontosan egyszer, a művelet előtt hívja. `_start` automatikusan továbbra sem hívódik. A WASM start section ettől eltérő mechanizmus; kontrolljait ez a szöveg nem módosítja.
- **WP4-LIFE-3.** Hiányzó export (`INITIALIZE_EXPORT_MISSING`), paraméteres vagy visszatérő értékű export (`INITIALIZE_EXPORT_INVALID`), trap, kilépés vagy időtúllépés (`INITIALIZE_FAILED`) a lépést a művelet előtt elbuktatja; a példány lezárul és nem használható.
- **WP4-LIFE-4.** Inicializáláskor nincs műveleti jogosultság: a hívás kontextusa nem hordoz példányidentitást, kiértékelési scope-ot, principalt vagy interaction listát, és minden CIC host funkció elutasítja. Már a hívás kísérlete is elbuktatja az inicializálást (`INITIALIZE_HOST_CALL`). A WASI hívások a vendég konfigurációja szerint a Relay semmilyen erőforrását nem érik el.
- **WP4-LIFE-5.** Korlátok: a példány időkorlátja, a profil `limits.timeout_ms` értékével tovább szűkítve, és a hívó megszakítása. Memória: egy példány lineáris memóriája legfeljebb `default_memory_pages` (64 KiB-os) lap, beállítás nélkül 4096 (256 MiB); 65536 feletti érték indulási hiba. A korlát az inicializálásra és a műveletre egyaránt áll: ennél nagyobb kezdő memóriát deklaráló modul nem példányosítható, a `memory.grow` a korlát felett elutasított. Profilonkénti memóriakorlát nincs; a WASM-on kívüli host-memóriát ez nem korlátozza.
- **WP4-LIFE-6.** Bizonyítás a meglévő mechanizmusokkal: az alkalmazott életciklus-policyt a lépés `executed.profile.digest`-je, illetve a jogosítási rekord `profile_digest`-je köti (a profil bájtjai tartalmazzák). Sikertelen inicializálás: `FAILED` lépés a végrehajtott identitással, kimenet és host-interakció nélkül — a modul kódja elindult, ezért a megengedő jogosítás mellett ez nem `REJECTED`. A fenti kód a hívás hibájában jelenik meg; a meglévő artifact-alak `FAILED` lépésen nem hordoz kódot. Sikeres lépés egy ilyen profil alatt a host állítása arról, hogy az inicializálás lefutott; külön rekordot nem kap.

### Jogosítás és végrehajthatóság (WP4-GATE)

- **WP4-GATE-1.** A jogosítás és a végrehajthatóság külön kérdés. `ALLOWED` döntés csak végrehajtásba lépő lépéshez készül. Az effekt- és moduljogosítás elutasítása változatlanul `DENIED` döntés, `REJECTED` lépéssel.
- **WP4-GATE-2.** A megengedett, de nem végrehajtható kérés (`SCHEMA_VALIDATION_UNCONFIGURED`, `SCHEMA_UNAVAILABLE`, `REQUEST_SCHEMA_INVALID`, `REQUEST_TOO_LARGE`) `REJECTED` lépés a saját kódjával, jogosítási döntés nélkül (`NOT_EVALUATED`). Az artifact ilyenkor nem állítja, hogy a hívás megengedett volt, és nem is tagadja. A verifier szabályai változatlanok: `ALLOWED` döntés `REJECTED` lépés mellett továbbra is hiba.

## 3. Kiértékelő-policy (WP4-POL)

Szigorú JSON, zárt kulcskészlettel; ismeretlen kulcs elutasítás.

```json
{
  "kind": "CICEvaluatorPolicy",
  "version": 1,
  "binding_modules": [
    {"envelope_digest": "sha256:…", "profile_id": "…", "profile_digest": "sha256:…"}
  ],
  "contracts": [
    {"contract_id": "cic-eval/engine-process@2",
     "evaluators": [{"binary_sha256": "sha256:…", "label": "…"}]}
  ]
}
```

- **WP4-POL-1.** A policy digestje a fájl bájtjainak sha256-ja.
- **WP4-POL-2.** Hitelesítés: a pinelt trust bundle új, `accepted_evaluator_policies` listája nevezi meg a digestet (az `accepted_profiles` mintájára). Új aláírási tartomány nem keletkezik. A bundle zárt alakja bővül, ezért `bundle_version` lépés szükséges; a régi olvasó az ismeretlen kulcs miatt elutasít.
- **WP4-POL-3.** A Relay a policyt a betöltéskor egyszer olvassa, a digestjét a bundle-lel egyezteti, és a futás alatt ugyanazokat a bájtokat használja. Hiányzó, nem egyező vagy hibás policy indítási hiba, ha a policy meg van nevezve; ha nincs megnevezve, minden `evaluate` hívás elutasított.
- **WP4-POL-4.** A kiértékelési rekord a ténylegesen alkalmazott policy digestjét hordozza; a policy bájtjai a bizonyíték részei (7. szakasz).

## 4. A kiértékelési szerződés és a kiértékelő identitása (WP4-EVAL)

- **WP4-EVAL-1.** A host művelet **szerződést** nevez meg, nem implementációt. Az első: `cic-eval/engine-process@2` — az Engine protocol 2 folyamathatár, `cic-path/1`, `cic-elemid/1`, `cic-poc-numeric/1`. A Relay kódja kiértékelőnevet, forráspint vagy binárisdigestet nem tartalmazhat feltételként.
- **WP4-EVAL-2.** Engedélyezett az a kiértékelő, amelynek binárisdigestje a policyban a kért szerződés alatt szerepel. Másik megfelelő implementáció policy-bejegyzéssel, Relay-kódváltozás nélkül vehető fel.
- **WP4-EVAL-3.** A **végrehajtott bájtok KELL, hogy azonosak legyenek a digestelt bájtokkal.** A követelmény a tartalomra vonatkozik, nem az eszközre: a nyitott fájlleíró önmagában nem elég, mert a mögötte lévő tartalom más leírón át módosítható. Megfelelő megvalósítás például egy írás, csonkolás és növelés ellen lezárt memóriaobjektum, amelyet a lezárás **után** digestelnek és arról hajtanak végre. Ha a platformon a tartalom változatlansága nem biztosítható, a hívás elutasított.
- **WP4-EVAL-3a (hatókör).** A `cic-eval/engine-process@2` kiértékelője önálló, statikusan linkelt futtatható állomány: dinamikus betöltőt és megosztott könyvtárat nem igényel; az ettől eltérőt a host elutasítja. Kérést csak a standard bemeneten kap, parancssori argumentum és környezeti változó nélkül, üres, privát munkakönyvtárban. Konfigurációja a binárisban vagy a kérésben van; más fájlból vagy hálózatról származó bemenet a szerződés megsértése.
- **WP4-EVAL-3b (amit a digest nem bizonyít).** A binárisdigest a kernelt, a hardvert és a host környezetét nem azonosítja, és önmagában sem a determinizmust, sem a külső bemenet hiányát nem igazolja. A host ez utóbbit ma nem kényszeríti ki elszigeteléssel; az operátor engedélye a kiértékelőre vonatkozó bizalmi döntés. A bizonyíték ennél többet nem állít.
- **WP4-EVAL-4.** A kiértékelő önbevallása (név, verzió, forrás) tájékoztató adat; identitás a binárisdigest.
- **WP4-EVAL-5.** A szerződés determinisztikus: azonos kiértékelő-bájtok és azonos kérésbájtok azonos válasz- és verdiktbájtokat adnak. Időbélyeg, futásazonosító vagy gépfüggő adat a válaszban TILOS.

## 5. Végrehajtási identitás (WP4-EXEC)

A meglévő azonosítók vizsgálata: a `workflow_id` a workflow-definíciót nevezi meg és a hívótól jön; a rekorder `run_id`-ja ugyanez (bootstrapnál a host azonosítója); a HTTP-kérés `reqID`-ja csak naplóba kerül, nem része a hitelesített kontextusnak, és nem minden belépési úton létezik. **Egyik sem alkalmas.**

- **WP4-EXEC-1.** `execution_id`: a Relay host generálja, workflow-végrehajtásonként egyszer, az első lépés jogosítása előtt; 122 véletlen bit, kisbetűs UUIDv4 alak. Kérésből, modulból vagy konfigurációból nem vehető át.
- **WP4-EXEC-2.** Az execution context rekord új változata `CICEXECCTXv3`: a `CICEXECCTXv2` négy mezője változatlan sorrendben, ötödikként `execution_id`. Az új végrehajtások v3 rekordot kapnak. Egy végrehajtás minden lépése ugyanazt az `execution_id`-t hordozza.
- **WP4-EXEC-3.** Az azonosítót a lépés `execution_context.digest`-je viszi a láncba, a lánc hashét a meglévő rekorder-aláírás fedi.
- **WP4-EXEC-4.** **Tartalomidentitás ≠ végrehajtási identitás.** Ha **minden releváns tartalmi bemenet** bájtra azonos, akkor az `execution_id` és minden más végrehajtási adat eltérése nem változtathatja meg a tartalomdigesteket: a kérését, a válaszét, a verdiktét, a bemeneti kötését, a kötési rekordét és a lépés `output_digest`-jét. A láncnak eközben különböznie kell. Releváns tartalmi bemenet minden, amit a kötési rekord köt: a séma, az objektum, a nyugta, az elem-bizonyíték, a leképezés, a nyers megfigyelés és a lefedési szabályok, a realizációs hatókör, a kérés, a kiértékelő bináris, a válasz és a verdikt. Bármelyik **valódi** eltérése — akkor is, ha a verdikt véletlenül azonos, vagy a nyers megfigyelés csak egy mezőben tér el — jogosan ad eltérő digestet; ezt normalizálással eltüntetni TILOS. Ezért `execution_id`, a végrehajtás időpontja vagy interaction-hivatkozás a kérésbe, a válaszba, a verdiktbe, a kötési rekordba vagy a lépéskimenetbe nem kerülhet; a rekord locatorai tartalomból képzettek. A policy és a trust bundle nem része a kötési rekordnak: változásuk a kiértékelési rekordban látszik.
- **WP4-EXEC-5.** Az azonosító a host állítása: két végrehajtás megkülönböztethetőségét a Relayben való bizalom mértékéig igazolja. Frissességet nem állít. Ugyanaz az artifact kétszer bemutatva ugyanaz az esemény. Ha egy ellenőrzött halmazban két **eltérő** láncú artifact ugyanazt az `execution_id`-t hordozza, a verifier KELL, hogy elutasítsa (`EXECUTION_ID_REUSED`).

## 6. Host-határ és kiértékelési rekord (WP4-HOST)

- **WP4-HOST-1.** Az ABI-profil `host_boundary` zárt készlete bővül: `none | sign+send | evaluate`. Az `evaluate` művelet `effect`-je `local`; `sign+send` deklarációt nem hordozhat. A művelet verziója a profil verziója és a `contract_id`. A régi profil-betöltő az ismeretlen értéket elutasítja.
- **WP4-HOST-2.** A host a kiértékelőt csak akkor indítja, ha a modul jogosult (2.), a policy érvényes (3.), a bináris engedélyezett (4.), és a kérés bájtjainak digestje egyezik a hívás előtt lezárt bemeneti kötés kérésdigestjével. Verdiktet csak akkor ad vissza, ha a válasz a kérés digestjéhez kötött.
- **WP4-HOST-3.** Minden hívás rekordot kap, az elutasított és a hibás is. A rekordot a host írja.
- **WP4-HOST-4.** A rekord bájtalakja: `CICEVALINTv1` fejsor, majd rögzített sorrendű `kulcs=érték` sorok, mindegyik `\n` végű; csak ASCII, az értékben sortörés nincs; hiányzó érték `null`:

  `interaction_id, seq, decision, code, operation, contract_id, execution_id, workflow_id, step_index, input_digest, binding_module_envelope_digest, profile_digest, evaluator_binary_sha256, evaluator_policy_digest, intent.binding_digest, request_sha256, response_sha256, verdict_digest`

  `decision` ∈ `allowed | denied | failed`; `interaction_id` = `<execution_id>/<step_index>/<seq>`; `intent.binding_digest` a bemeneti kötés digestje.
- **WP4-HOST-5.** A rekord digestje a bájtok sha256-ja, és a meglévő `host_interactions` lista-digestbe (`CICHOSTINTv1`) `seq` szerint, a többi rekorddal közös, hézagmentes sorszámozásban kerül. A lánc formátuma nem változik.

- **WP4-HOST-6 (a hívás alakja).** Kérés: szigorú JSON, pontosan `contract_id`, `input_binding_b64` (a bemeneti kötés kanonikus bájtjai) és `request_b64`. Válasz: `ok`, hiba esetén `code`; elfogadott kiértékelésnél a nyers válasz, a verdikt, a host által számított digestek, a bináris pinje és a kiértékelő tájékoztató önbevallása. A válasz végrehajtást azonosító adatot nem tartalmaz (WP4-EXEC-4). Rögzített lépés minden hívása rekordot kap; ha a rekord nem írható, a válasz nem adható ki (`EVALUATION_NOT_RECORDED`).
- **WP4-HOST-7 (a lista archív alakja).** Az interaction lista fájljában a kiértékelési rekord egyetlen tagú objektum: `{"CICEVALINTv1": "<a rekord pontos bájtjai>"}`. A listadigest sora a bájtok sha256-ja. További tag, hibás bájtalak vagy a pozíciótól eltérő `seq` elutasítás. Kizárólag küldési rekordokból álló lista digestje változatlan.

- **WP4-HOST-8 (operátori bekötés a Relayben).** A WASM export `cic-eval.evaluate`, a `git` és `cic-flow` modulokkal azonos hívási ABI-val; a modul manifestje deklarálja az importot. Konfiguráció: `CIC_EVALUATOR_POLICY` (a policy útvonala; digestje a pinelt trust bundle listájában), `CIC_EVALUATOR_PATH` és `CIC_EVALUATOR_SHA256` (a `cic-eval/engine-process@2` futtatható állománya és pinje). Hiányzó konfiguráció mellett minden hívás elutasított; megnevezett, de hibás vagy el nem fogadott konfiguráció indítási hiba.

## 7. A kimenet és a bizonyíték tárolása (WP4-OUT, WP4-STORE)

- **WP4-OUT-1.** A kötési lépés kimenete:

  ```json
  {"kind":"CICBoundOutput","version":1,"binding_digest":"sha256:…","record_digest":"sha256:…","verdict_object":"…"}
  ```

  `binding_digest` a kötési rekord (`cic-bound-request-record/1`) azonos nevű mezője, `record_digest` a rekord bájtjainak sha256-ja, `verdict_object` a `result_binding.object` értéke. A lépés `output_digest`-je fedi.
- **WP4-OUT-2.** Az állítás: a jogosult modul ezt a rekordot állította elő ebben a lépésben, és a lépésnek van hozzá illeszkedő, `allowed` kiértékelési rekordja. Nem állítja, hogy az objektum megfelelő (azt a `verdict_object` mondja), sem hogy külső verifierek lefutottak. Tartalmi verdikt — `DRIFT` is — sikeres lépés; ellenőrzési hiba sikertelen lépés, kötés nélkül.
- **WP4-STORE-1.** Tartalom szerint címzett tár, kulcs a sha256. Digest alapján visszakereshető KELL legyen: lépéskimenet, kötési rekord, a rekord minden linkjének bájtjai, kérés, nyers válasz, verdikt, kiértékelési rekordok, execution context rekord, jogosítási rekord, kiértékelő-policy, trust bundle. A kiértékelő binárisa SHOULD megőrzött.
- **WP4-STORE-2.** A Relay a bizonyítékot **nem** jelentheti perzisztáltnak, amíg minden felsorolt objektum tárolva és visszaolvasva nincs; ahol a bizonyíték kötelező, a végrehajtás az `evidence_required` úton hibázik.
- **WP4-STORE-3.** Megőrzés: legalább addig, amíg az artifactot ellenőrizhetőnek tekintik. A PoC-ban nincs törlés. Törölt vagy elérhetetlen objektum mellett az artifact ellenőrzése **sikertelen**, nem kihagyott. A tár nem bizalmi gyökér: minden olvasott bájtot a verifier újra digestel.

- **WP4-STORE-4 (a gyűjtés).** A host a saját bájtjait maga gyűjti (kötés, kérés, válasz, verdikt, policy, kimenet, rekordok). A modul által előállított objektumokat a `cic-eval.keep` hívás adja át: csak jogosított `evaluate` lépésben, inicializáláskor soha; korlát objektumonként 8 MiB, lépésenként 128 objektum és 32 MiB. Az át nem vett objektum a lépést elbuktatja (`EVIDENCE_NOT_STORED`). A hívás nem host-interakció: nem kerül a láncba.
- **WP4-STORE-5 (a PoC tára).** A trace könyvtár `objects/` alkönyvtára, fájlnév a digest hexája. A perzisztálás minden hivatkozott digestet visszaolvas; sikeres kimenetnél a kötési rekordot és minden `cas:` locatorát is. Hiány esetén `persisted=false`, attestáció nincs; ahol a bizonyíték kötelező, a hívás `evidence_required` / `EVIDENCE_NOT_STORED` hibát ad. A tartalom helyességét ez nem ellenőrzi (8. szakasz).

### Sikertelen, megszakadt és tárolási hibás végrehajtás (WP4-FAIL)

A hibás végrehajtás történeti bizonyítéka ugyanolyan értékű, mint a sikeresé.

- **WP4-FAIL-1.** Elutasított (`denied`) és hibás (`failed`) kiértékelés is rekordot kap, a lépés sikertelen, kötés és `CICBoundOutput` nem keletkezik. Az artifact a meglévő hibás-kimenetű trace úton készül el, és a WP4-STORE minden szabálya — a megőrzést is beleértve — ugyanúgy érvényes rá.
- **WP4-FAIL-1a (nincs újrapróbálkozás a lépésen belül).** Egy lépés legfeljebb **egy** kiértékelési kísérletet kap. A `denied` vagy `failed` rekord után a lépés sikertelen, és a lépés további `evaluate` hívását a host elutasítja; ugyanígy elutasít egy második hívást sikeres kiértékelés után is. Minden elutasított további hívás saját `denied` rekordot kap (`EVALUATION_ALREADY_ATTEMPTED`), és a lépés sikertelen. Az újrapróbálkozás új végrehajtás, új `execution_id`-vel.
- **WP4-FAIL-2.** A rekord csak azt nevezi meg, ami létezett: a létre nem jött objektum mezője `null`. Minden nem `null` digest mögötti bájt tárolandó.
- **WP4-FAIL-3.** Megszakadt kiértékelés (időkorlát, visszavonás, méretkorlát, rendellenes kilépés): `decision = failed`, a hibakóddal; `response_sha256` és `verdict_digest` `null`. Részleges kimenet nem válasz; diagnosztikaként megőrizhető, de a rekord nem hivatkozza.
- **WP4-FAIL-4.** Tárolási hiba: a Relay nem jelent perzisztált bizonyítékot, a meglévő bizonyíték-státusz hibakódot ad, és ahol a bizonyíték kötelező, a válasz kimondja, hogy a végrehajtás **megtörtént**, de a bizonyítéka nem maradt meg. Ugyanazon bájtok újratárolása megengedett; a kiértékelés megismétlése új végrehajtás, új `execution_id`-vel.
- **WP4-FAIL-5.** Ha a host a lánc lezárása előtt áll le, artifact nem biztos, hogy keletkezik. A tárban maradt objektumok önmagukban nem bizonyítékok, és az artifact hiánya sem a lefutást, sem az elmaradást nem bizonyítja. Új naplómechanizmust ez a szöveg nem vezet be.

### A kérés levezetése (WP4-REQ)

- **WP4-REQ-1.** A kérés a kötött anyagból **levezetett**: az `intent` és a `plan` a térképből, az `observation` lista a terv minden útvonalára a lefedés-levezetésből, az `observed` oldal pedig pontosan a nyers válasz `state` értékei az `observed` lefedésű útvonalakra. A bemeneti kötés ellenőrzése bájtra ezt a kérést fogadja el; más tartalom, többlet-tag vagy hiány elutasítás.
- **WP4-REQ-2 (korlát).** Ez a változat csak felső szintű skalár útvonalra ad kérést. Olyan útvonalra, amelynek lefedése `observed`, de a `state` nem tartalmaz saját értéket (származtatott mező), nincs kérés: elutasítás.

### A kötési modul (WP4-MOD)

- **WP4-MOD-1.** `cmd/cic-bind-module`: Go reactor (`GOOS=wasip1 GOARCH=wasm -buildmode=c-shared`), egyetlen művelete `bind`; `wasi-reactor@1` életciklust kérő ABI-profil alatt fut. CIC importjai: `cic-eval.evaluate` és `cic-eval.keep`.
- **WP4-MOD-2.** A bemenet szigorú JSON; minden bájtsorozat base64. A kérést a modul vezeti le (WP4-REQ), a hívótól kérést nem vesz át. A lefedési szabályok a modul részei: más szabály más modulkiadás.
- **WP4-MOD-3.** A kötési rekord locatorai `cas:sha256:…` alakúak, kizárólag tartalomból képzettek.
- **WP4-MOD-4 (a hívó állításai).** A `verifiers` térkép, a `registry_commit`, a `scope_id` és a megfigyelés eredete a lépés bemenetéből jön; a rekord megismétli, nem igazolja őket.

## 8. Ellenőrzés (WP4-VER)

### 8.1 Az illeszkedés teljes feltételrendszere

Egy `allowed` kiértékelési rekord akkor és csak akkor támaszt alá egy kötési kimenetet, ha **minden** sor teljesül. A „rekord” a kiértékelési rekord, a „kötés” a kimenet `record_digest`-jén feloldott kötési rekord.

| Rekordmező | Egyeznie kell ezzel |
|---|---|
| `decision`, `code` | `allowed`, `null` |
| `seq`, `interaction_id` | a lépés interaction listájában elfoglalt hely; `<execution_id>/<step_index>/<seq>` |
| `execution_id` | a lépés `CICEXECCTXv3` rekordjának `execution_id`-ja |
| `workflow_id` | az artifact `workflow.id`-ja és az execution context `workflow_id`-ja |
| `step_index`, `input_digest` | a lépés `index`-e és `input_digest`-je |
| `operation` | a lépés `requested.operation`-je; a profilban ennek `host_boundary`-ja `evaluate` |
| `binding_module_envelope_digest` | a lépés `executed.envelope_digest`-je |
| `profile_digest` | a lépés `executed.profile.digest`-je |
| (envelope, `executed.profile.id`, profil digest) | a policy `binding_modules` egyik hármasa |
| `evaluator_policy_digest` | a tárból feloldott policy bájtjainak digestje, és szerepel a pinelt bundle `accepted_evaluator_policies` listájában |
| `contract_id` | a policy egyik szerződése; a kérés és a válasz protokollja, útvonal-, elem- és numerikus profilja ennek megfelelő |
| `evaluator_binary_sha256` | a policyban ez alatt a `contract_id` alatt szerepel, és azonos a kötés `result_binding.binary_digest`-jével |
| `intent.binding_digest` | a kötés `input_binding`-jének digestje, és azonos a `result_binding.input_binding_digest`-del |
| `request_sha256` | a kérésbájtok digestje, `input_binding.request.digest`, `result_binding.request_digest` és a válaszban visszaadott kérésdigest |
| `response_sha256` | a tárolt nyers válasz digestje |
| `verdict_digest` | a válaszból a szerződés szerint kivett verdiktbájtok digestje és `result_binding.verdict_digest` |

A lépés további feltételei: a jogosítási rekord `ALLOWED`, `host_boundary`-ja `evaluate`, modulja, envelope-ja, profilja, műveleti, workflow-, lépés- és bemeneti mezői a meglévő szabályok szerint egyeznek; a `principal` az execution contexté; a `CICBoundOutput` digestje a lépés `output_digest`-je, mezői a kötéséi. Sikeres kötési lépés interaction listájában **pontosan egy** kiértékelési rekord van, és az `allowed` (WP4-FAIL-1a); `denied` vagy `failed` kiértékelési rekordot tartalmazó lépés csak sikertelen lehet, kötési kimenet nélkül.

### 8.2 Kötelező elutasítások

Hiányzó bizonyíték FAIL, nem SKIP. Ismeretlen rekordfejléc, rekordfajta, kontextusváltozat vagy `host_boundary` FAIL; ezt a **támogatott** verifierre (10.1) külön vektornak kell igazolnia, nem feltételezhető.

| Eset | Kód |
|---|---|
| hivatkozott objektum nem oldható fel | `EVIDENCE_MISSING` |
| objektum bájtjai nem a hivatkozott digestűek | `EVIDENCE_DIGEST_MISMATCH` |
| ismeretlen rekordfejléc vagy rekordfajta | `EVIDENCE_KIND_UNKNOWN` |
| a modul nem jogosult, nem authenticated, vagy nincs envelope-ja | `BINDING_MODULE_UNAUTHORIZED` |
| a policy digestje nincs a pinelt bundle-ben | `EVALUATOR_POLICY_UNACCEPTED` |
| a bináris nincs a policyban a szerződés alatt | `EVALUATOR_UNAUTHORIZED` |
| a rekord `execution_id`, `workflow_id`, `step_index` vagy `input_digest` mezője nem illeszkedik | `EVALUATION_CONTEXT_MISMATCH` |
| kiértékelési rekorddal bíró lépés v3-nál régebbi kontextussal | `EVALUATION_CONTEXT_UNBOUND` |
| a 8.1 tábla bármely más sora nem teljesül | `EVALUATION_BINDING_MISMATCH` |
| a kimenethez nincs illeszkedő `allowed` rekord | `EVALUATION_MISSING` |
| egy lépésben egynél több kiértékelési rekord úgy, hogy a lépés sikeres | `EVALUATION_AMBIGUOUS` |
| `denied` vagy `failed` kiértékelés mellett kötési kimenet vagy sikeres lépés `allowed` rekord nélkül | `EVALUATION_OUTCOME_MISMATCH` |
| a kötési rekord saját ellenőrzése bukik | a `pkg/boundrecord` `BOUND_*` kódjai |
| azonos `execution_id` eltérő láncon | `EXECUTION_ID_REUSED` |

Sikertelen végrehajtás artifactjának ellenőrzése ugyanezeket a szabályokat alkalmazza a nem `null` hivatkozásokra; a sikeres ellenőrzés eredménye „igazolt sikertelen végrehajtás”, sosem sikeres kiértékelés. A `CICEXECCTXv2` kontextusú, kiértékelés nélküli artifactok ellenőrzése változatlan.

### 8.3 A verifier bemenetei és megvalósítása

A `pkg/o1verify` az artifact, a lépésrekordok és a jogosítási, kontextus- rekordok mellé a bizonyítéktárat (`Options.Evidence`; parancssorban `--evidence <objects könyvtár>`), a pinelt bundle `accepted_evaluator_policies` listáját (`--bundle`, `--bundle-pin`) és a korábban elfogadott végrehajtási azonosítókat (`--claims`) kapja. Az elfogadott artifact azonosítóját a parancs `execution_claim` néven adja ki; a listát a hívó vezeti, a verifier nem ír bele. Tár nélkül kiértékelt lépést tartalmazó artifact nem igazolható. A tárolt válaszra a verifier a futtatás nélküli `enginecli.AcceptResponse` szabályait alkalmazza. A lefedő szabályok bájtjait a modul a többi objektummal együtt adja át; azt, hogy ezek a modulkiadás szabályai, a modul jogosítása hordozza, a verifier ezt külön nem bizonyítja. Az `ALLOWED` jogosítási döntés ismeretlen `host_boundary` értéke `EVIDENCE_KIND_UNKNOWN`.

A nem Engine-nel futó vektorok egy rögzített valódi futáson (`pkg/o1verify/testdata/wp4-v4`; a korábbi szerződés futása a `wp4/` alatt változatlanul megmarad) mennek; a valódi kiértékelős vektorokat (10. szakasz 1., 2., 5.) a `scripts/engine_vertical_slice.sh` futtatja.

### Verdikt-szerződés verziója

Élő kiértékelésre és tárolt válasz ellenőrzésére (`AcceptResponse`) egyaránt csak `verdict_schema_version: 4` fogadható el
(Engine `0.3.0`); más verzió zárt hiba (`ENGINE_PROTOCOL_MISMATCH`). A verifier verziója `15`. Automatikus visszamenőleges
elfogadás és migráció nincs: a korábbi szerződés szerinti evidenciát a korabeli verifier ellenőrzi, a rekordok nem íródnak át.

## 9. Verdikt mint bemenet

Önálló, nem hitelesített verdikt nem bizonyíték. A kiértékelő által független módon hitelesített, a konkrét kérés digestjéhez kötött verdikt elvben egyenértékű bizonyítékfajta lehet; ma a kiértékelő nem ír alá, ezért ez a változat nem definiálja, és nem is zárja ki egy későbbi, saját azonosítójú bizonyítékfajtát.

## 10. Elfogadási vektorok

1. pozitív `CONFORMANT` és pozitív `DRIFT`, valódi kiértékelővel;
2. két azonos bemenetű végrehajtás: azonos `output_digest`, eltérő `execution_id` és lánc-hash;
3. a 8. szakasz minden sora külön negatív;
4. a teljes WP4 artifactot a WP4 előtti verifier nem fogadja el, a támogatott verifier pedig minden új elemet önállóan vizsgál (10.1);
5. második, eltérő binárisú megfelelő kiértékelő pusztán policy-bejegyzéssel elfogadott; bejegyzés nélkül elutasított;
6. a digestelés és a végrehajtás közötti csere, illetve helyben módosítás kísérlete nem változtatja meg a végrehajtott bájtokat; dinamikusan linkelt kiértékelő elutasított;
7. idegen modul azonos kimenettel; másik lépés, workflow vagy végrehajtás rekordjának átemelése;
8. a 8.1 tábla minden sorának egyenkénti megrontása;
9. második hívás ugyanabban a lépésben (`denied` után, `failed` után és `allowed` után is): a lépés sikertelen; `denied`, időkorlátos `failed` és tárolási hibás végrehajtás: igazolható sikertelen artifact, illetve kimondottan nem perzisztált bizonyíték;
10. eltérő tartalmi bemenet azonos verdikttel: eltérő kötési digest.

### 10.1 Verifier-verziók és a 4. vektor

- **WP4-VER-A.** Támogatott verifier: `o1verify`, legalább `2` verzió. Az eredményben közölt `verifier.version` és `verifier.implementation_digest` a verifier önbevallása, **nem hiteles implementációazonosítás**. `evaluate` határt tartalmazó artifact eredményére a bizonyítékra támaszkodó fél csak akkor támaszkodhat, ha mindkettő teljesül: (1) a futtatott implementáció digestje egyezik egy általa **megbízható forrásból elfogadott** implementációazonosítóval, amelyhez legalább `2` verzió tartozik; (2) az eredmény eredete hiteles: maga futtatta azt a binárist, amelynek digestjét a futtatott bájtokon ő állapította meg, vagy az eredmény egy általa elfogadott futtatótól hitelesített úton érkezett. TILOS pusztán az eredmény mezői alapján elfogadni. Az `o1verify` eredménye nincs aláírva; elfogadott implementációk listáját e szerződés nem ad ki.
- **WP4-VER-B.** A támogatott verifier az új elemeket egymástól függetlenül vizsgálja: ismeretlen kontextusváltozat, ismeretlen rekordfejléc vagy rekordfajta és ismeretlen `host_boundary` önmagában is elutasítás; `evaluate` határú, sikeres lépés kiértékelési rekord vagy v3 kontextus nélkül elutasítás.
- **WP4-VER-C (történeti korlát).** A WP4 előtti verifier (`2462196`, `verifier.version` = `1`) a v3 kontextust és a `CICEVALINTv1` rekordot elutasítja, a `host_boundary` értékét azonban nem vizsgálja. Az olyan aláírt artifactot, amelynek egyetlen WP4 eleme az `evaluate` határ (v2 kontextus, kiértékelési rekord nélkül), **`VERIFIED`** eredménnyel fogadja. Ez a kiadott viselkedés utólag nem változtatható; a WP4-VER-A zárja ki a használatát.

## 11. Ami ebből nem következik

Nem állít független reprodukciót, nem állítja a Relay megbízhatóságát, nem ad időbizonyítékot, és nem vezet be új aláírási formátumot.
