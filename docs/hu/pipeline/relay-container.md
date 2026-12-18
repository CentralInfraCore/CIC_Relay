# A relay futtatása CI-végrehajtóként

> **Ez a funkció ebben a kiadásban nem fut.** Mindkét útvonal a `cic.pipeline.start` natív komponenssel kezdődik, amely a kérésben kapott repót klónozza, és erről nem készül bizonyíték. A komponenst tartalmazó workflow az első lépés előtt elutasított (`NATIVE_GIT_NOT_RECORDED`), tokennel és operátori beállítással sem engedélyezhető. A `make relay.ci`, a `POST /v1/repo/ci` és a `POST /v1/schemas/pipeline` ezért hibával tér vissza. **Törő változás**; az alábbi leírás a korábbi viselkedést rögzíti, amíg a git-hatás bizonyíték-szerződése el nem készül.

Ez a dokumentum azt írja le, hogyan kell a relayt konténerben megépíteni, elindítani
és vezérelni, hogy a „itt egy repo és egy commit" bemenetből aláírt artifact legyen.

Korábban a relay indítása kézzel összerakott `docker run` volt, több nem kézenfekvő
kapcsolóval. Ezek most a `Dockerfile.relay`-be, a `docker-compose.yml` `relay`
szolgáltatásába és a `relay.*` make célokba vannak beépítve.

## Gyors kezdés

```bash
make relay.build          # image megépítése
make relay.up             # indítás, várakozás a /readyz-re
make relay.status         # health + megy-e a ProofTrace rögzítés

make relay.ci \
  REPO_URL=https://github.com/org/repo \
  COMMIT=b0d1287abbb67a3ef79bfff27a5cc6b6a98ad5ee \
  SCHEMA=postgresql VERSION=v0.18.0
```

A `relay.ci` kiírja a `build_hash`, `verification_root`, `source_ref`,
`source_tree_digest`, `cic_sign`, `chain_hash` és `source_digest` értékeket.

Ha azt akarod tudni, **melyik revízió** épült, a `verification_root`-ot nézd, ne a
`build_hash`-t — az utóbbi `sha256(raw_artifact)`, tiszta tartalom-digest. Lásd:
[source-provenance.md](source-provenance.md).

## Két útvonal

| Útvonal | Workflow | Mire |
|---|---|---|
| `POST /v1/repo/ci` | `cic.repo.ci` | Bármely repó, amiben van `Makefile` |
| `POST /v1/schemas/pipeline` | `cic.schemas.pipeline` | CIC-Schemas repók |

### Általános repó

A `cic.repo.ci` lánca: `start(clone) → cic.repo.build → cic.artifact.sign`. A hívó
megnevezi a make célt és az általa előállított fájlt; ennek a fájlnak a bájtjai
kerülnek aláírásra.

```bash
make relay.ci \
  REPO_URL=https://github.com/org/repo \
  COMMIT=<sha> \
  ARTIFACT_OUTPUT=dist/app.bin \
  MAKE_TARGET=build            # opcionális, alapértelmezés: "build"
```

Az `artifact_output` a build könyvtárhoz képest oldódik fel, és **nem léphet ki
belőle**. A build `docker exec <builder_container> make <target>` formában fut — a
builder konténerben, nem a relay folyamatában, így a toolchain abban a konténerben
marad, amit az üzemeltető felügyel.

A `cic.source.assert` és a `cic.schema.build` szándékosan hiányzik ebből a
workflow-ból: azok egy fejlesztő által aláírt séma-artifact ellenőrzésére és
újrakibocsátására valók, ami egy általános repónak nincs. A klónból hozott
provenance viszont továbbra is eljut a verification manifestbe, tehát a
`verification_root` azonosítja a buildelt revíziót — lásd
[source-provenance.md](source-provenance.md).

### CIC-Schemas repó

A `cic.schemas.pipeline` ezen felül lefuttatja a `test`, `validate` és `release`
célokat, majd ellenőrzi a `source/<schema>.yaml`-ból olvasott, fejlesztő által
aláírt artifactot. `schema` és `version` kötelező.

```bash
make relay.ci \
  REPO_URL=https://github.com/org/cic-schemas \
  COMMIT=<sha> SCHEMA=postgresql VERSION=v0.18.0
```

## Konfiguráció

A `relay` szolgáltatás ezeket olvassa a környezetből (a `docker-compose.yml` melletti
`.env` fájl is jó):

| Változó | Alapérték | Mire való |
|---|---|---|
| `CIC_RELAY_PORT` | `8080` | Publikált port |
| `CIC_BUILD_DIR` | `./build` | Klón/build könyvtár — **lásd lentebb** |
| `CIC_AUDIT_DIR` | `./relay-audit` | ProofTrace audit git repó |
| `CIC_SECRETS_DIR` | `./relay-secrets` | Csak olvashatóként `/run/secrets/relay` alá |
| `CIC_BUILDER_CONTAINER` | `cic-py-builder` | Ebben a konténerben futnak a `make` célok |
| `VAULT_ADDR` | — | pl. `https://host.docker.internal:18200` |
| `VAULT_TOKEN` | — | **Enélkül nincs aláírt ProofTrace** |
| `VAULT_CACERT` | — | pl. `/run/secrets/relay/vault-ca.crt` |
| `CIC_VAULT_MOUNT` | `transit` | Vault transit mount |
| `CIC_VAULT_KEY` | — | Aláíró kulcs; a tokennek **erre a kulcsra** kell jogosultnak lennie |
| `CIC_CRL_REQUIRED_ISSUERS` | — | **`prod`-ban kötelező**: mely kibocsátóknak kell CRL-lel rendelkezniük. `none` (explicit: egy kibocsátó sem követel, figyelmeztetés), `all` (a bundle minden CA tanúsítványa) vagy CA-tanúsítvány SHA-256 ujjlenyomatok vesszős listája. Beállítatlan = indulási hiba. A követelt kibocsátóhoz a `CIC_PLATFORM_CA_BUNDLE`-ben (`X509 CRL` blokkként) kell egy pontosan tőle aláírt, jelenleg érvényes CRL; az érvényes, de üres CRL megfelel. Hiányzó, lejárt, hibás aláírású vagy idegen kibocsátótól származó CRL, illetve a bundle egyetlen CA-jára sem illeszkedő ujjlenyomat indulási hiba. A `dev` figyelmen kívül hagyja |
| `CIC_CRL_MAX_STALENESS` | `0` | Explicit tolerancia a CRL időzítésére `prod`-ban: türelmi idő a `NextUpdate` után és óraeltérés a `ThisUpdate` előtt (Go időtartam, pl. `30m`; érvénytelen vagy negatív érték indulási hiba) |
| `CIC_ALLOW_UNSIGNED_MODULES` | beállítatlan (ki) | **Csak `dev`.** Az `1` betölti az **aláírásfájl nélküli** modulokat; ezek nem kapnak `git`/`cic-flow` capabilityt. Beállítatlan, üres vagy `0`: az aláíratlan modult elutasítja. Bármi más indulási hiba. `prod`-ban figyelmeztetéssel figyelmen kívül marad. Jelen lévő, de érvénytelen aláírást soha nem legitimál; lásd [module-loading.md](../security/module-loading.md) |
| `CIC_TRUST_MODE` | — | PKI trust mód (`dev` vagy `prod`); **kötelező**, nincs alapértelmezés, üres érték indulási hiba |
| `CIC_EVIDENCE_REQUIRED` | `false` | `true` vagy `false` (bármi más indulási hiba). `true`: ha egy workflow-futás (a `/set`, a `/v1/schema/compile` vagy a pipeline-útvonalak bármelyikén) ProofTrace-e nem rögzült (a rögzítés hibázott, vagy nincs recorder), a hívás **503 `evidence_required`**-et ad; **ne próbáld újra automatikusan**. Ekkor a provider-lépést tartalmazó workflow-nak recorder is kell (a ProofTrace V2 rögzítés generic dispatch mellett amúgy is feltétele az ilyen lépésnek). Alapértelmezés: a hívás a V1 rögzítés hibája esetén sikeres marad, a `proof.persisted` mutatja; lásd [Provider-lépések és bizonyíték](#provider-lépések-és-bizonyíték) |
| `CIC_API_TOKEN` | — | Bearer token (`Authorization: Bearer …`) az artifactot aláíró vagy buildet futtató útvonalakhoz (`/v1/schema/compile`, `/v1/schemas/pipeline`, `/v1/repo/ci`) és a `/set` védett műveleteihez. **Védett művelet** az artifact aláírása, az a komponens, amely kérésből kapott repót klónoz vagy annak make célját futtatja, és a natív `http@1.0`; ezt ott érvényesítjük, ahol a workflow végrehajtódik (`Setx`), bármely lépés előtt, így semelyik útvonal nem indíthatja a token nélkül. Bekapcsolt generic dispatch mellett token kell az ABI-profilhoz kötött (provider-) lépést tartalmazó workflow-hoz is. Az a workflow, amelyben sem védett művelet, sem ilyen lépés nincs, a `/set`-en anonim is lefut, de a lépéseinek nincs külső hatásra jogosultsága; a `/set`-en megadott tokennek érvényesnek kell lennie. Beállítatlan: ezek az útvonalak minden kérést elutasítanak (fail closed). Legalább 16 karakter és 8 különböző (különben indulási hiba); `openssl rand -hex 32`-vel generáld. A `make relay.ci` a környezetéből olvassa |
| `CIC_ABI_GENERIC_DISPATCH` | `false` | `true` vagy `false` (bármi más indulási hiba). `true`: az ABI-profillal beengedett modulok a profil-kapun át futnak, és felhatalmazást kaphatnak külső hatásra. **Ilyen lépés csak bekapcsolt `CIC_TRACE_V2_DIR` mellett fut** |
| `CIC_TRACE_V2_DIR` | beállítatlan (ki) | A ProofTrace V2 artifactok könyvtára; megadása kapcsolja be a rögzítést. A `CIC_TRACE_V2_RECORDER_KEY` nélkül az artifact tárolódik, de a tárolást semmi nem attesztálja |
| `CIC_ABI_ALLOWED_EFFECTS` | beállítatlan | Az operátor effekt-policyje az ABI-profilhoz kötött műveletekre: `local`, `external-read`, `external-write` vesszővel. Beállítatlan: a host-határt használó művelet nem fut. Git hívás a policy-tól függetlenül sem engedett. Ismeretlen érték indulási hiba |
| `CIC_ALLOW_NATIVE_HTTP` | beállítatlan (tiltott) | `1`: a natív `http@1.0` képesség engedélye. Szükséges, de nem elégséges; lásd [A natív HTTP képesség](#a-natív-http-képesség). Beállítatlan, üres vagy `0`: tiltott. Bármi más indulási hiba |
| `CIC_GIT_GLOBAL_CONFIG` | — | Opcionális, egy git-konfigurációs fájl abszolút útvonala, amelyet a git host függvények *globális* konfigurációként olvasnak (például egy credential helper). Ha nincs megadva: nem olvas globális vagy XDG konfigurációt. Szabályos fájlnak kell lennie, amelyet csoport és mások nem írhatnak; különben a git műveletek elutasítottak. Lásd: `security/git-host-functions`. |

### A natív HTTP képesség

A `http@1.0` nem köthető lépés-effekthez, és nem rögzít host-interakciót: a relay nem tudja megmondani, mit küldött. Ezért a workflow bármely lépése előtt elutasításra kerül, hacsak **mind** teljesül:

1. az operátor engedélyezte (`CIC_ALLOW_NATIVE_HTTP=1`);
2. hitelesített principal indította;
3. nincs bizonyítékrögzítés és -követelmény: nincs beállított recorder, a ProofTrace V2 rögzítés ki van kapcsolva, és a `CIC_EVIDENCE_REQUIRED` nem `true`;
4. nincs effekt-korlátozás: a relayen nincs `CIC_ABI_ALLOWED_EFFECTS`, és a workflow-ban nincs ABI-profilhoz kötött komponens.

Az engedély tehát nem írja felül a jogosultságot, a bizonyítékrögzítést vagy az effekt-korlátot. Az elutasítás kódja `NATIVE_HTTP_NOT_AUTHORIZED` (principal nélkül `unauthorized`). Az engedélyezett futásról nem készül ProofTrace V2 artifact; egy natív HTTP lépést tartalmazó artifactot a verifier sosem tekint fedettnek (`NATIVE_EFFECT_NOT_COVERED`, `NOT_VERIFIED`).

**Törő változás, átállás.** A korábban futó `http@1.0` workflow alapértelmezésben leáll. Az operátor `CIC_ALLOW_NATIVE_HTTP=1`-gyel és tokennel csak olyan relayen engedheti vissza, amely nem rögzít és nem követel bizonyítékot, és nincs effekt-policyja, tudva, hogy a hívás nincs effekthez kötve és nem evidenciázott. Minden más esetben a műveletet ABI-profilhoz kötött modulra kell átvinni, amely `cic-flow.send`-et használ.

### Provider-lépések és bizonyíték

Provider-lépés az ABI-profilhoz kötött lépés; csak ilyen kaphat külső hatásra felhatalmazást, és csak bekapcsolt generic dispatch mellett (`CIC_ABI_GENERIC_DISPATCH=true`). Kikapcsolva a profilhoz kötött modul a beépített, régi dispatch-en fut, felhatalmazás nélkül: külső rendszert nem érhet el, token nem kell hozzá, és V2 rögzítés nélkül is fut, kivéve `CIC_EVIDENCE_REQUIRED=true` esetén.

**Az első lépés előtti elutasítás** (`EVIDENCE_NOT_RECORDABLE`, semmi nem fut le), ha a workflow-ban provider-lépés van, és:
- a ProofTrace V2 rögzítés ki van kapcsolva, és a generic dispatch be van kapcsolva **vagy** `CIC_EVIDENCE_REQUIRED=true`;
- `CIC_EVIDENCE_REQUIRED=true`, de nincs recorder (ez a követelmény csak ekkor él);
- a V2 rögzítés be van kapcsolva, de a workflow valamelyik lépésének nincs hitelesített végrehajtási azonosítója (ilyen minden natív komponens). Ilyen lépéssel az egész futásról nem készülne artifact.

Azt, hogy a tárolás sikerülni fog, előre nem lehet ellenőrizni. **Ha egy lépés külső hatásra szóló felhatalmazással meghívásra került, és a V2 artifact nem készül el vagy nem tárolódik, a hívás soha nem sikeres**, `CIC_EVIDENCE_REQUIRED` értékétől függetlenül:

| Mi történt | Válasz | `execution` | Újrapróbálás |
|---|---|---|---|
| a végrehajtás előtt elutasítva | 400 `invalid_request` (a kapu saját kódja, például `EVIDENCE_NOT_RECORDABLE`, az `error` szövegében van, nem a `code` mezőben) vagy 401 `unauthorized` | – | a kérés vagy a konfiguráció javítása után |
| minden lépés lefutott, a bizonyíték elveszett | 503 `evidence_required` | `completed` (`execution_completed: true`) | **nem biztonságos** (`retry_safe: false`) |
| a futás a külső hatásra jogosult lépés után hibázott, a bizonyíték elveszett | 503 `evidence_required` | `indeterminate` (nincs `execution_completed`) | **nem biztonságos**; a külső rendszer állapotát kell ellenőrizni |

A relay maga egyik esetben sem ismétli meg a műveletet. Ha a futás hibázott, de a bizonyítéka megvan, a futás saját hibája a válasz: 504 `timeout`, 400 `invalid_request` vagy 500 `internal_error`. A 400 tehát egy későbbi lépés hibája is lehet; `retry_safe` jelzés csak az `evidence_required` válaszban van.

**A folyamaton kívül ható natív komponensek** (`cic.artifact.sign@1.0` és a natív `http@1.0`). Az ezeket meghívó, majd elbukó futásról nem marad bizonyíték (a V1 csak a lefutott futást rögzíti, natív lépésnek nincs V2 artifactja). Az ilyen futás 503 `evidence_required` választ ad `execution: indeterminate` értékkel, a konfigurációtól, a HTTP-metódustól és a hibázó lépéstől függetlenül: nem állítjuk sem azt, hogy az aláírás megtörtént vagy a kérés megérkezett, sem az ellenkezőjét. **Törő változás:** natív HTTP-hívást tartalmazó futás ilyenkor eddig 500, 504 vagy 400 választ adott.

**Az izolált demonstrációs kiadás ismert korlátai.** Az `e5c599f` önálló review-ja találta őket; egyik sem funkcionális változás itt, és egyik sem enged többet a hívónak, mint korábban.

* **Elveszhet egy elutasítási rekord (V2 bekapcsolva, hitelesítés nélküli hívás).** Bekapcsolt ProofTrace V2 mellett az olyan workflow hitelesítés nélküli hívása, amelynek a védett lépése nem az első, helyesen 401-et kap, de a relay saját V2 elutasítási rekordja (`V2_DIGEST_REQUIRED`) nem tárolódik. A `4443f846` óta fennáll. Érinti például a `cic.schema.compile` hívást a `/set`-en. Nem futott le semmi és nem történt hatás; csak az elutasítás rekordja hiányzik.
* **Natív hívás utáni pánik nem ad 503-at (nem mért).** A kérés-kezelőkben nincs `recover()`. Ha a folyamaton kívül ható natív lépés után pánik történik, az nem alakul 503 `evidence_required` / `indeterminate` válasszá; a kapcsolat megszakad. Nem mértük, nem reprodukáltuk: a korlát a kódból és a review-ból olvasható ki. A választ nem kapó kliensnek a végrehajtást bizonytalannak kell tekintenie.
* **Nincs határidő a workflow-ra, rögzített 60 s-os írási időkorlát (nem mért).** A szerver írási időkorlátja rögzített 60 s, a workflow nem kap context-határidőt. A hosszabb futás befejeződhet (és hathat a folyamaton kívülre) azután is, hogy a kliens már nem vár, és a kliens nem kap választ. A kiadás előtt is fennállt. Nem mértük. A választ nem kapó kliensnek a végrehajtást bizonytalannak kell tekintenie; a következő kiadás tartós végrehajtás-előtti rekordjával zárandó.

**Minden workflow-t futtató útvonal** (`/set`, `/v1/schema/compile`, `/v1/schemas/pipeline`, `/v1/repo/ci`) ugyanígy válaszol ezekre az állapotokra, és a sikeres válasz mindegyiken tartalmazza a `proof` mezőt (`persisted`, hiányzó rekordnál `error_code`). A két git-alapú útvonal továbbra is az első lépés előtt elutasított.

**Ami ezzel nincs megoldva:** a külső művelet és a helyi rögzítés nem egy atomi tranzakció. Ha a relay a küldés és a tárolás között leáll, nem marad rekord. Tartós előzetes végrehajtási rekord, helyreállítás és utólagos egyeztetés nincs.

### A hiányzó V2 bizonyíték jelzése (`evidence_v2`)

Ha egy futás **sikeres, de nincs tárolt V2 artifactja**, a válasz a státuszkód változtatása nélkül ezt adja (`/set`, `/v1/schema/compile` és a pipeline-útvonalak törzsében):

```json
"evidence_v2": {"stored": false, "code": "V2_NOT_BUILT"}
```

| `code` | Mikor |
|---|---|
| `V2_NOT_BUILT` | a rögzítés be van kapcsolva, de artifact nem építhető (például a futásban natív lépés van, így a `cic.artifact.sign` is) |
| `V2_NOT_STORED` | az artifact elkészült, a tárolása hibázott, olyan futásnál, amelyben nem volt külső hatásra szóló felhatalmazás és összeállított bemenet, és nem (kiértékelő lépés `CIC_EVIDENCE_REQUIRED=true` mellett); ide tartozik a többi futás `CIC_EVIDENCE_REQUIRED=true` mellett is, mert az a V1 rekordot követeli meg |
| `V2_NOT_ENABLED` | a rögzítés ki van kapcsolva, és a futás a `cic.artifact.sign` komponenst használta |

A mező hiánya **nem** bizonyíték: kikapcsolt rögzítésnél a többi futás nem kapja meg. A `proof` mező ettől független, a V1 rekordra vonatkozik.

### Átállás a korábbi viselkedésről (törő változás)

- Aki `CIC_ABI_GENERIC_DISPATCH=true` mellett eddig V2 rögzítés nélkül futtatott provider-lépést, annak a hívása mostantól `EVIDENCE_NOT_RECORDABLE` hibát ad. Teendő: `CIC_TRACE_V2_DIR` beállítása írható, megőrzött könyvtárra, az indítás előtt.
- Natív lépést és provider-lépést vegyítő workflow elutasított; a kettőt külön workflow-ban kell futtatni.
- A válasz törzse új, elhagyható `evidence_v2` mezőt kaphat; a szigorú sémával olvasó kliensnek fel kell vennie.
- A küldés utáni bizonyítékvesztés 503 `evidence_required`; a klienst nem szabad automatikus újrapróbálásra állítani.
- A `/v1/schema/compile`, `/v1/schemas/pipeline` és `/v1/repo/ci` az elutasításra és az elveszett rekordra eddig 500 `internal_error` választ adott; mostantól a `/set`-tel egyezően 400-at, illetve 503 `evidence_required`-et ad. Az 500-as válasz `error` szövege a művelet nevével kezdődik, a `/set`-en is: `Internal server error: …` helyett `Workflow execution failed: …`. A másik három útvonal eddig nem adott `proof` mezőt.

### Mely natív komponensek futnak

A natív komponens a relay folyamatában fut, és nem rögzít host-interakciót. Csak akkor fut, ha az alábbi listán van; bármely más, a senki által nem osztályozott is, az egész workflow-t elutasítja az első lépése előtt (`NATIVE_EFFECT_NOT_RECORDED`). Ezen sem principal, sem effekt-policy, sem beállítás nem változtat.

| Komponens | Fut | Miért |
|---|---|---|
| `core.test@1.0`, `cic.source.assert@1.0`, `cic.schema.build@1.0`, `cert.selfsigned@1.0` | igen | a folyamaton belül számol |
| `cic.artifact.sign@1.0` | igen, tokennel | az egyetlen kivétel, lásd alább |
| `http@1.0` | csak a fenti feltételekkel | `NATIVE_HTTP_NOT_AUTHORIZED` |
| `cic.pipeline.start@1.0` | nem | `NATIVE_GIT_NOT_RECORDED` |
| `ci.build@1.0`, `cic.pipeline.test@1.0`, `cic.pipeline.validate@1.0`, `cic.pipeline.release@1.0`, `cic.repo.build@1.0` | nem | programot futtatnak a hoston vagy konténerben; `NATIVE_EFFECT_NOT_RECORDED` |

**Az aláírási kivétel.** A `cic.artifact.sign@1.0` hatása a folyamaton kívülre ér: a `CIC_VAULT_MOUNT` / `CIC_VAULT_KEY` által megnevezett Vault Transit kulcstól kér aláírást. Ez ugyanaz a kulcs, amellyel az audit recorder aláír. A komponens mindig a kapott `raw_artifact` 71 karakteres `sha256:<64 hex>` alakját adja a Vaultnak; a recorder a manifestje 32 bájtos digestjét. Az aláírás és az ellenőrzés is a Vaultra bízza a bemenet hashelését (`prehashed` nélkül), ezért a komponens aláírása csak erre a 71 karakteres szövegre érvényes, rekordként nem ellenőrizhető. Ez a három tény együtt adja; bármelyik változása esetén az érvelést újra kell végezni. A ProofTrace V2 attesztáció nem ezt a kulcsot használja: a recorder kulcsfájljával (Ed25519) készül. **Hogy mi írható alá, azt ezen túl semmi nem korlátozza:** egy hitelesített hívó bármely nem üres `raw_artifact`-ja, bármely workflow-ban. Az aláírást nem rögzíti host-interakció. Mivel a natív lépésnek nincs végrehajtási azonosítója, **az egész ilyen futásról nem készül ProofTrace V2 artifact**, és provider-lépéssel együtt a workflow elutasított; az e komponenstől származó aláírás nem bizonyítja, hogyan készült az artifact. A kivétel csak erre az azonosítóra szól.

**A kiadás hatóköre a kivétellel.** Izolált demonstrációra fogadható el (szemantikai feldolgozás és proof-chain), tesztkulcsokkal. **Nem** alapja megbízható modulhitelesítésnek vagy vállalati bizalmi infrastruktúrának: éles kulcsot ne állíts be. A hitelesített hívó ettől még nem jogosult minden aláírásra; ehhez előbb külön kulcs és az artifact-aláírásra külön jogosultsági szerződés kell.

**Az elutasításról nem készül artifact.** A `NATIVE_GIT_NOT_RECORDED`, `NATIVE_HTTP_NOT_AUTHORIZED`, `NATIVE_EFFECT_NOT_RECORDED` vagy `EVIDENCE_NOT_RECORDABLE` kóddal elutasított workflow-ról nem készül ProofTrace V2 artifact: az elutasítás csak a válaszban és a naplóban jelenik meg. Ez ismert korlát.

**Törő változás.** A `ci.build` és a pipeline build-lépései nem futnak, ezért ebben a kiadásban nincs build-végrehajtó.

### A `cic-flow.send` elutasításai a lépés felhatalmazása alapján

A relay a lépés engedélyezett műveletét, effektjét és host-határát a hívásra teszi; a guest nem állíthatja be. Az ezeken kívüli küldésből semmi nem megy ki, a válasz az alábbi kódok egyike:

| Kód | Mikor |
|---|---|
| `STEP_NOT_AUTHORIZED` | a hívásnak nincs engedélyezett lépése, vagy a lépés host-határa nem `sign+send` |
| `STEP_OPERATION_MISMATCH` | az intent más műveletet nevez meg, mint az engedélyezett lépés |
| `STEP_EFFECT_MISMATCH` | egy `external-read` lépés nem törzs nélküli `GET`-et vagy `HEAD`-et küld; egy `local` lépés egyáltalán küld; vagy egy fejléc (`X-HTTP-Method`, `X-HTTP-Method-Override`, `X-Method-Override`) megváltoztatná a metódust |

Ezek a kódok a `cic-flow.send` közzétett válaszsémájának bővítései; aki a séma alapján ellenőriz, annak el kell fogadnia őket.

### A `CIC_BUILD_DIR`-t meg kell osztani a builder konténerrel

A relay ide klónozza a repót, majd `docker exec <builder_container> make <target>`-et
futtat. A builder külön konténer: ha nem **ugyanazt a hoszt-útvonalat** mountolja, nem
látja a klónt, és a `make` üres vagy elavult könyvtáron fut.

A builder munkakönyvtárának is a klón helyére kell mutatnia, mert a relay `-w` nélkül
hívja a `docker exec`-et.

### Vault

Két hiba hasonlónak látszik, de nem az:

- **Nincs `VAULT_TOKEN`** — a relay elindul, és `ProofTrace recording disabled`-et
  logol. Minden működik, csak aláírt trace nem keletkezik. A `make relay.status`
  ezt külön jelzi.
- **Van token, de nincs joga a `CIC_VAULT_KEY`-hez** — a futás az aláíró lépésnél
  hasal el Vault `403 permission denied`-del. Egy token lehet teljesen érvényes, és
  közben épp arra a kulcsra nincs jogosultsága.

A Vault jellemzően a hoszton fut. A konténer bridge hálózaton van, tehát a
`127.0.0.1` nem éri el; a szolgáltatás ezért deklarálja a
`host.docker.internal:host-gateway`-t — használd a
`VAULT_ADDR=https://host.docker.internal:<port>` formát.

## Amit az image magába zár

Ezek voltak a kézi összerakás buktatói; mindegyiket az image kezeli, nem az üzemeltető:

| Tünet | Ok | Mi kezeli |
|---|---|---|
| `error obtaining VCS status: exit status 128` | a Go VCS-stampingje elhasal, ha a build kontextusban nincs használható `.git` (CI checkout, RO mount) | `-buildvcs=false` a build stage-ben |
| `git clone … detected dubious ownership` | a klón célja más uid tulajdona, mint a folyamaté | `/etc/gitconfig` `safe.directory = *`-gal, `GIT_CONFIG_GLOBAL` beállítva. Az env-változós forma (`GIT_CONFIG_COUNT`/`KEY_0`/`VALUE_0`) itt **nem** működik |
| `docker exec: executable file not found in $PATH` | a pipeline `docker`-t hív, ami egy Go alap-image-ben nincs | docker **kliens** a `docker:28-cli`-ből másolva; a démon a hoszté, a mountolt socketen át |
| `mkdir /var/lib/cic-relay: permission denied` | az audit recordernek írható út kell | a könyvtár az image-ben létrejön, volume-ként kiajánlva |
| `cic.pipeline.start: build_dir is required` | nincs alapértelmezett build könyvtár | `CIC_SCHEMA_BUILD_DIR=/build` |
| `cic.pipeline.test: builder_container is required` | nincs alapértelmezett builder konténer | `CIC_BUILDER_CONTAINER` a compose szolgáltatásban |

## Megjegyzések

- A szolgáltatás a `relay` compose profil mögött van, tehát **nem indul el** a
  `docker compose up -d`-vel, és a meglévő build/tooling stacket nem érinti.
- Az image-ben nincs `curl`/`wget`, és nem deklarál `HEALTHCHECK`-et; a `/healthz`
  és `/readyz` végpontokat kívülről kell pollozni, ahogy a `make relay.up` teszi.
- A `CommitHash` / `SourceTreeHash` build argumentumok a **relay saját** forrását
  írják le. Ezek csak akkor kerülnek ProofTrace-be, ha a futás nem hordoz saját
  repót — lásd [source-provenance.md](source-provenance.md).
