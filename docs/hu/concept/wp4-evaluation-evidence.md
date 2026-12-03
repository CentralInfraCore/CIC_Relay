# WP-4 — a kiértékelés bizonyítéka (normatív kiegészítés)

**Státusz: concept.** Ez a szöveg szerződés, nem leírás: egyetlen pontja sincs még megvalósítva a `host_boundary: evaluate`, a kiértékelési rekord, az execution identity és a kötési modul tekintetében. A kötési rekord (`pkg/boundrecord`) a báziságon **scaffold**. A megvalósítás a szöveg tulajdonosi jóváhagyása után indulhat.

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
- **WP4-AUTH-2.** `evaluate` műveletet csak olyan modul hívhat, amelynek lépése `trust_state = authenticated`, `envelope_digest`-je nem null, és a hármasa szerepel a listában.
- **WP4-AUTH-3.** A jogosultság kizárólag az `evaluate` host-határt nyitja meg. Hálózati, aláírási és fájlrendszer-képességet nem ad.
- **WP4-AUTH-4.** A jogosultság nem öröklődik: más modulkiadás, más profil vagy módosított envelope új bejegyzést igényel.

Elvetett alternatíva: új aláírói szerep a trust bundle-ben. Az kulcshoz adná a jogot, nem a konkrét modulkiadáshoz, ezért tágabb.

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
- **WP4-EVAL-3.** A digestelt és a végrehajtott bináris között **nem maradhat rés**: a host KELL, hogy pontosan azt a fájlobjektumot hajtsa végre, amelynek bájtjait digestelte (nyitott leíróról vagy lezárt memóriaobjektumból), nem egy útvonalat, amelynek tartalma a két lépés között cserélhető. Ha a platformon ez nem biztosítható, a hívás elutasított.
- **WP4-EVAL-4.** A kiértékelő önbevallása (név, verzió, forrás) tájékoztató adat; identitás a binárisdigest.
- **WP4-EVAL-5.** A szerződés determinisztikus: azonos kérésbájtokra azonos verdiktbájtok. Időbélyeg, futásazonosító vagy gépfüggő adat a verdiktben TILOS.

## 5. Végrehajtási identitás (WP4-EXEC)

A meglévő azonosítók vizsgálata: a `workflow_id` a workflow-definíciót nevezi meg és a hívótól jön; a rekorder `run_id`-ja ugyanez (bootstrapnál a host azonosítója); a HTTP-kérés `reqID`-ja csak naplóba kerül, nem része a hitelesített kontextusnak, és nem minden belépési úton létezik. **Egyik sem alkalmas.**

- **WP4-EXEC-1.** `execution_id`: a Relay host generálja, workflow-végrehajtásonként egyszer, az első lépés jogosítása előtt; 122 véletlen bit, kisbetűs UUIDv4 alak. Kérésből, modulból vagy konfigurációból nem vehető át.
- **WP4-EXEC-2.** Az execution context rekord új változata `CICEXECCTXv3`: a `CICEXECCTXv2` négy mezője változatlan sorrendben, ötödikként `execution_id`. Az új végrehajtások v3 rekordot kapnak. Egy végrehajtás minden lépése ugyanazt az `execution_id`-t hordozza.
- **WP4-EXEC-3.** Az azonosítót a lépés `execution_context.digest`-je viszi a láncba, a lánc hashét a meglévő rekorder-aláírás fedi.
- **WP4-EXEC-4.** **Tartalomidentitás ≠ végrehajtási identitás.** Azonos bemenet és verdikt esetén a kérés, a verdikt, a bemeneti kötés, a kötési rekord és a lépés `output_digest`-je KELL, hogy bájtra azonos legyen; a láncnak különböznie kell. Ezért `execution_id`, időbélyeg vagy interaction-hivatkozás a kérésbe, a verdiktbe, a kötési rekordba vagy a lépéskimenetbe TILOS; a rekord locatorai tartalomból képzettek.
- **WP4-EXEC-5.** Az azonosító a host állítása: két végrehajtás megkülönböztethetőségét a Relayben való bizalom mértékéig igazolja. Frissességet nem állít. Ugyanaz az artifact kétszer bemutatva ugyanaz az esemény. Ha egy ellenőrzött halmazban két **eltérő** láncú artifact ugyanazt az `execution_id`-t hordozza, a verifier KELL, hogy elutasítsa (`EXECUTION_ID_REUSED`).

## 6. Host-határ és kiértékelési rekord (WP4-HOST)

- **WP4-HOST-1.** Az ABI-profil `host_boundary` zárt készlete bővül: `none | sign+send | evaluate`. Az `evaluate` művelet `effect`-je `local`; `sign+send` deklarációt nem hordozhat. A művelet verziója a profil verziója és a `contract_id`. A régi profil-betöltő az ismeretlen értéket elutasítja.
- **WP4-HOST-2.** A host a kiértékelőt csak akkor indítja, ha a modul jogosult (2.), a policy érvényes (3.), a bináris engedélyezett (4.), és a kérés bájtjainak digestje egyezik a hívás előtt lezárt bemeneti kötés kérésdigestjével. Verdiktet csak akkor ad vissza, ha a válasz a kérés digestjéhez kötött.
- **WP4-HOST-3.** Minden hívás rekordot kap, az elutasított és a hibás is. A rekordot a host írja.
- **WP4-HOST-4.** A rekord bájtalakja: `CICEVALINTv1` fejsor, majd rögzített sorrendű `kulcs=érték` sorok, mindegyik `\n` végű; csak ASCII, az értékben sortörés nincs; hiányzó érték `null`:

  `interaction_id, seq, decision, code, operation, contract_id, execution_id, workflow_id, step_index, input_digest, binding_module_envelope_digest, profile_digest, evaluator_binary_sha256, evaluator_policy_digest, intent.binding_digest, request_sha256, response_sha256, verdict_digest`

  `decision` ∈ `allowed | denied | failed`; `interaction_id` = `<execution_id>/<step_index>/<seq>`; `intent.binding_digest` a bemeneti kötés digestje.
- **WP4-HOST-5.** A rekord digestje a bájtok sha256-ja, és a meglévő `host_interactions` lista-digestbe (`CICHOSTINTv1`) `seq` szerint, a többi rekorddal közös, hézagmentes sorszámozásban kerül. A lánc formátuma nem változik.

## 7. A kimenet és a bizonyíték tárolása (WP4-OUT, WP4-STORE)

- **WP4-OUT-1.** A kötési lépés kimenete:

  ```json
  {"kind":"CICBoundOutput","version":1,"binding_digest":"sha256:…","record_digest":"sha256:…","verdict_object":"…"}
  ```

  `binding_digest` a kötési rekord (`cic-bound-request-record/1`) azonos nevű mezője, `record_digest` a rekord bájtjainak sha256-ja, `verdict_object` a `result_binding.object` értéke. A lépés `output_digest`-je fedi.
- **WP4-OUT-2.** Az állítás: a jogosult modul ezt a rekordot állította elő ebben a lépésben, és a lépésnek van hozzá illeszkedő, `allowed` kiértékelési rekordja. Nem állítja, hogy az objektum megfelelő (azt a `verdict_object` mondja), sem hogy külső verifierek lefutottak. Tartalmi verdikt — `DRIFT` is — sikeres lépés; ellenőrzési hiba sikertelen lépés, kötés nélkül.
- **WP4-STORE-1.** Tartalom szerint címzett tár, kulcs a sha256. Digest alapján visszakereshető KELL legyen: lépéskimenet, kötési rekord, a rekord minden linkjének bájtjai, kérés, verdikt, kiértékelési rekordok, execution context rekord, jogosítási rekord, kiértékelő-policy, trust bundle. A kiértékelő binárisa SHOULD megőrzött.
- **WP4-STORE-2.** A Relay a bizonyítékot **nem** jelentheti perzisztáltnak, amíg minden felsorolt objektum tárolva és visszaolvasva nincs; ahol a bizonyíték kötelező, a végrehajtás az `evidence_required` úton hibázik.
- **WP4-STORE-3.** Megőrzés: legalább addig, amíg az artifactot ellenőrizhetőnek tekintik. A PoC-ban nincs törlés. Törölt vagy elérhetetlen objektum mellett az artifact ellenőrzése **sikertelen**, nem kihagyott. A tár nem bizalmi gyökér: minden olvasott bájtot a verifier újra digestel.

## 8. Ellenőrzés: kötelező elutasítások (WP4-VER)

Hiányzó bizonyíték FAIL, nem SKIP. Ismeretlen rekordfejléc, rekordfajta, kontextusváltozat vagy `host_boundary` FAIL; ezt a **mai** verifierre külön vektornak kell igazolnia, nem feltételezhető.

| Eset | Kód |
|---|---|
| hivatkozott objektum nem oldható fel | `EVIDENCE_MISSING` |
| objektum bájtjai nem a hivatkozott digestűek | `EVIDENCE_DIGEST_MISMATCH` |
| ismeretlen rekordfejléc vagy rekordfajta | `EVIDENCE_KIND_UNKNOWN` |
| a modul nem jogosult, nem authenticated, vagy nincs envelope-ja | `BINDING_MODULE_UNAUTHORIZED` |
| a policy digestje nincs a pinelt bundle-ben | `EVALUATOR_POLICY_UNACCEPTED` |
| a bináris nincs a policyban a szerződés alatt | `EVALUATOR_UNAUTHORIZED` |
| a kiértékelési rekord `execution_id`, `workflow_id`, `step_index` vagy `input_digest` mezője nem a lépésé, illetve a lépés execution contextjéé | `EVALUATION_CONTEXT_MISMATCH` |
| kiértékelési rekorddal bíró lépés v3-nál régebbi kontextussal | `EVALUATION_CONTEXT_UNBOUND` |
| a rekord és a kötés kérés-, verdikt-, bináris- vagy bemenetikötés-digestje eltér | `EVALUATION_BINDING_MISMATCH` |
| a kimenet kötési rekordjához nincs a lépésben pontosan egy illeszkedő `allowed` rekord | `EVALUATION_MISSING` |
| a kötési rekord saját ellenőrzése bukik | a `pkg/boundrecord` `BOUND_*` kódjai |
| azonos `execution_id` eltérő láncon | `EXECUTION_ID_REUSED` |

A `CICEXECCTXv2` kontextusú, kiértékelés nélküli artifactok ellenőrzése változatlan.

## 9. Verdikt mint bemenet

Önálló, nem hitelesített verdikt nem bizonyíték. A kiértékelő által független módon hitelesített, a konkrét kérés digestjéhez kötött verdikt elvben egyenértékű bizonyítékfajta lehet; ma a kiértékelő nem ír alá, ezért ez a változat nem definiálja, és nem is zárja ki egy későbbi, saját azonosítójú bizonyítékfajtát.

## 10. Elfogadási vektorok

1. pozitív `CONFORMANT` és pozitív `DRIFT`, valódi kiértékelővel;
2. két azonos bemenetű végrehajtás: azonos `output_digest`, eltérő `execution_id` és lánc-hash;
3. a 8. szakasz minden sora külön negatív;
4. a mai verifier a v3 kontextust, a `CICEVALINTv1` rekordot és az `evaluate` határt elutasítja;
5. második, eltérő binárisú megfelelő kiértékelő pusztán policy-bejegyzéssel elfogadott; bejegyzés nélkül elutasított;
6. a digestelés és a végrehajtás közötti csere kísérlete nem változtatja meg a végrehajtott bájtokat;
7. idegen modul azonos kimenettel; másik lépés, workflow vagy végrehajtás rekordjának átemelése.

## 11. Ami ebből nem következik

Nem állít független reprodukciót, nem állítja a Relay megbízhatóságát, nem ad időbizonyítékot, és nem vezet be új aláírási formátumot.
