# CIC Relay

A CIC-Relay egy **ProofTrace-alapú, auditálható végrehajtási platform**.
Minden végrehajtott workflow determinisztikus hash-láncot alkot,
amelynek integritása kriptográfiailag igazolható.

A bizalom nem feltételezés — igazolható állapot.

---

## Állapot és biztonsági helyzet

A CIC Relay jelenleg **referencia- és PoC-implementáció**. Nem hardened, és nem production-használatra készült. Az alábbi korlátok ismertek; a javításuk a fejlesztési ütemterv része, nem kész funkció:

- **A HTTP API-nak nincs TLS-e, és a hitelesítése korlátozott.** Ne tegye ki hálózatra. A `docker-compose.yml` alapértelmezetten csak a loopback interfészre köti (`CIC_RELAY_BIND`). Egyetlen megosztott operátori bearer token (`CIC_API_TOKEN`, legalább 16 karakter) védi a `/v1/schema/compile`, `/v1/schemas/pipeline` és `/v1/repo/ci` végpontot; beállított token nélkül ezek minden kérést elutasítanak. A `/set` **token nélkül is indít workflow-t**; a védett komponenseket (aláírás, repo klónozás és `make` futtatás) anonim hívó nem futtathatja. A `/`, `/v1/proof/verify`, `/healthz`, `/readyz`, `/metrics` nyilvános. Felhasználónkénti hitelesítés és szerepkörkezelés nincs ([`cmd/relay/api_auth.go`](cmd/relay/api_auth.go)).
- **Az aláírásfájl (tanúsítvány) nélküli vagy érvénytelen tanúsítványú modul nem töltődik be**: `prod`-ban és alapértelmezésben `dev`-ben is elutasított. Kizárólag `dev`-ben, a `CIC_ALLOW_UNSIGNED_MODULES=1` explicit operátori opt-innel tölthető be az **aláírásfájl nélküli** modul, capability nélkül; érvénytelen tanúsítványt az opt-in sem fogad el.
- **A modul tartalmát csak a release-burok hitelesíti.** Ha a modul burkot és aláírást hordoz, a betöltő ellenőrzi a WASM és a manifest feletti aláírást és az aláíró jogosultságát ([#162](https://github.com/CentralInfraCore/CIC_Relay/issues/162), az issue még nyitott); hibás burok minden módban elutasítás. **Burok nélküli, érvényes tanúsítványú modul továbbra is betöltődhet** (`transitional`), capability nélkül, és a tartalmát semmi nem hitelesíti; ha `cic-flow`-t importál, a nem `dev` trust mód elutasítja. A WASM tényleges `cic-flow`, `git` és `cic-eval` importjait a betöltő a manifesttel összeveti. A `cic-flow` és a `git` host függvények csak hitelesített (release-burok és CICSourceCA-provenance) modulnak érhetők el. A `git` hozzáférést a modul manifestje modulonként, repóra, műveletre, remote-ra és ref-re szűkítve adja meg, a Relay minden hívásnál ellenőrzi; a `git.push` vendégmodulok számára visszavonva. Részletek: [`docs/hu/security/module-loading.md`](docs/hu/security/module-loading.md), [`docs/hu/security/git-host-functions.md`](docs/hu/security/git-host-functions.md). A korábbi állapot (argumentum-injekció, modulonkénti jogosultság nélkül) biztonsági hiba volt: [GHSA-5489-jhgc-m947](https://github.com/CentralInfraCore/CIC_Relay/security/advisories/GHSA-5489-jhgc-m947), javítva a `main@38987c8`-ban.
- **A schema source assertion `metadata.sign` mezőjét nem ellenőrzi kriptográfiailag a Relay**, és `source_assertion` nélkül is `asserted=true` az eredmény.
- **A `CIC_TRUST_MODE` kötelező, nincs alapértelmezése** (üres vagy hiányzó érték indulási hiba). A `dev` mód a binárisba ágyazott fejlesztői CA-tanúsítványokban bízik; a compose fájl alapból `dev`-et ad át.
- **A ProofTrace aláírás nélkül is elindul**, letiltott rögzítéssel, ha nincs `VAULT_TOKEN`.
- **A compose a host Docker-socketjét csatolja**, ami a host daemonjának jogosultságát adja a konténernek.
- **Jóváhagyás-ellenőrzés (R7) és egyszeri felhasználás (R8) a Relayben nincs.** Az R6, R9 és R10 követelmény teljesülése nincs tételesen felülvizsgálva; a meglévő authorization- és interakciós rekordok nem tekintendők a teljesítésüknek.

A fenti tételeket 2026-12-05-én a `main@c823610` kódján ellenőriztük újra: kódolvasás, valamint a `cmd/relay` kapcsolódó tesztjei (190 sikeres teszt és alteszt, 2 kihagyott, ebből egy külső bemenetet igényel) és a `core/modules/schemacompile` tesztjei. Ez fejlesztői ellenőrzés, **nem biztonsági audit**, és nem teljes lista. A [`SECURITY.md`](SECURITY.md) írja le a hibabejelentés módját.

---

## Mérési státusz (2026-12-05)

A `main@c823610` commiton, 10-es verifier-verzióval, két publikált hálózati sémán négy bizonyítékcsomag (`CONFORMANT` és `DRIFT` eset) teljesíti a `full_acceptance = ACCEPTED` feltételt mind a 12 kötelező claimmel, önálló, hálózat nélküli verifierrel. Evidencia: [CI-futás](https://github.com/CentralInfraCore/CIC_Relay/actions/runs/47512320321), tesztek: [`cmd/relay/e2e_acceptance_test.go`](cmd/relay/e2e_acceptance_test.go), a rögzített baseline pinekkel és csomagokkal: [cic-factory](https://github.com/CentralInfraCore/cic-factory/tree/b5617c054f6da456aedfc67cd0c39fdd96b1772d/docs/poc-baseline-2026-12-05).

Határok: **szintetikus bizalmi környezet**, csonk (szimulált) OCI-válaszok, négy leképezett mező, aktív infrastruktúra-változtatás nincs. A mérés a pinelt komponensekre és az adott bemenetekre vonatkozik; egyik komponens általános helyességét sem igazolja. **Külső fél még nem reprodukálta**; a fejlesztők saját újrafuttatása nem független reprodukció. Production-alkalmasság nem következik belőle.

Ágak: ez a szakasz a `main` ágról szól. A `devel` ág 2026-06-08-i állapotú, 676 committal a `main` mögött. A mért commit nem release.

---

## Architektúra

```
cmd/relay        HTTP API (:8080), bootstrap, PKI asset betöltés
core/cabinet     Schema/Module/Workflow registry + WASM végrehajtó (wazero)
core/nexus       IaC loader, Git recorder, Vault crypto, sync, isolation, operator
```

A jelenlegi **futó runtime középpontja** a `cmd/relay` + `core/cabinet`.
A `core/nexus` komponensei közül a `recorder` és `crypto` aktívan be van kötve (ProofTrace aláírás).
Az `iac`, `operator`, `sync`, `isolation` részek implementáltak, de a fő futási útvonalba
még nincs minden bekötve — ezek az architektúra következő rétegei.

---

## Gyors start

```bash
# Infrastruktúra indítása (Docker-alapú builder)
make infra-init

# Tesztek
make test

# Golden tesztek (kanonikus formátum egyezés)
make verify

# Build
make build
```

### Fejlesztői Vault (opcionális, ProofTrace aláíráshoz)

```bash
make dev-vault                                        # lokális in-memory Vault
source $XDG_RUNTIME_DIR/cic-vault-dev.env            # env betöltése
make test                                             # tesztek Vault-tal
make dev-vault-stop                                   # leállítás
```

### E2E smoke tesztek

```bash
# Futó relay instance szükséges (pl. make build && ./output/<commit>/cic-relay)
RELAY_URL=http://localhost:8080 make test-api
```

---

## Dokumentáció

- [Roadmap](ai/ROADMAP.md) (utoljára 2026-07-14-én módosult; a fenti mérési státuszt nem tükrözi)
- [Mérföldkövek](docs/hu/roadmap/relay_milestones.md)
- [Biztonsági modell](docs/hu/security/secret_and_audit_model.md)
- [Biztonsági irányelv és bejelentés](SECURITY.md)
- [Rendszer kontextus (AI)](ai/SYSTEM_CONTEXT.md)