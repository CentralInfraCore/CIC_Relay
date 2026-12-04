# Aláírt O-1 baseline — kontrollált újraépítési terv

**Státusz: végrehajtva, 2026-12-04.** A tulajdonosi GO után az újraépítés megtörtént és a `main` ágra került; a hitelesített rekord: `cic-factory` `docs/o1s-rebuild/`. Az alábbi szöveg a jóváhagyásra benyújtott terv.

## Miért

Az `integration/o1` négy commitján (`12cfa2e`, `292125a`, `84d842c`, `e8aa888`) nincs aláírás-blokk. A meglévő szerződés (`verify-signatures`) a nem merge committól saját blokkot követel; utólagos elfogadás bemenete nincs. Az újraépítés iránya a tulajdonos 2026-12-04-i döntése szerint elfogadott.

## Lelet: csak négy új aláírás kell

A `cic-tree-manifest/v4` a fát, a szerzőt, a committert, az üzenetet és az aláíró nyilvános kulcsát köti; a **szülőket szándékosan nem**. Ezért a leszármazottak üzenete (az eredeti aláírás-blokkal), szerzője és committere bájtra megtartható, csak a szülősor változik.

Próbafutás (a négy commit üzenetébe helyőrző sor került a majdani blokk helyett):

| Mérés | Eredmény |
|---|---|
| érintett ág | 22 |
| újrajátszott commit | 74, ebből 7 merge |
| páronként azonos fa | 74 / 74 |
| aláírás-ellenőrzés az új commitokon | **csak a 4 helyőrzős bukik**; a többi eredeti aláírása érvényes |

Ez azt jelenti: a megtartott aláírás a tartalmat, a szerzőt, a committert és az üzenetet igazolja, a commit helyét a történetben nem — ezt eredetileg sem igazolta. Javaslat: az eredeti blokkok megtartása; mindent újra aláírni a meglévő bizonyítékot cserélné le a mai időpontú állításra.

## Eljárás

Tartós munkakönyvtárban, nem `/tmp` alatt.

1. A négy commit újrakészítése `git commit`-tal, az eredeti fával, az új szülővel; a hook írja a blokkot. Sorrend: `292125a`, majd `84d842c` (a gyermeke); `12cfa2e` és `e8aa888` független. Az üzenet az eredeti, `rebuilt-from: <régi azonosító>` sorral. A szerző mező és a szerzői dátum megmarad; a committer az aláíró, mai dátummal.
2. Commitonként: a fa egyezik a régivel; a blokk `cic-tree-manifest/v4`; a commit ellenőrzése GO.
3. A leszármazottak mechanikus újrajátszása (csak szülősor-csere).
4. Új ágak `o1s/<régi ágnév>` néven. **A régi ágak változatlanok maradnak; force push nincs.**

Aláírni a jelenlegi tanúsítvány lejárata (2026-12-31 13:22:59 UTC) előtt lehet vele.

## Elfogadási feltételek

- minden régi–új párra azonos fa, a megfeleltetési tábla rögzítve;
- `verify-signatures --range origin/main..<új ágfej>` GO minden új ágon, kivétel nélkül;
- a hét kötelező ellenőrzés, az `engine-cross-repo` kapuk, az `o1-cross-repo` és a `wp4-acceptance` zöld az új fejeken;
- a #241 tesztje (`TestEveryBindingOfAProtocol2AnswerIsChecked`) megvan az új ágán;
- az új forrásazonosítókra új bizonyíték készül és tartósan megőrződik. A régi bizonyíték a régi forrásállapotot igazolja, nem íródik át.

## PR-ek

Új PR az új ágakra: #236, #240, #241, #243, #248–#259 megfelelői, valamint a PR nélküli báziság. A #231–#233 tartalma az `integration/o1` része. A régi PR-ek lezárása a megfeleltetéssel kommentálva, tulajdonosi jóváhagyással.

## Pin- és bizonyíték-inventár

| Hely | Hivatkozás a régi azonosítókra | Teendő |
|---|---|---|
| `cic-factory` `main` | 73, 11 fájlban (A2 job evidence, riport, ref) | nem írandó át; külön megfeleltetési tábla |
| `cic-primitive-engine` `main` | 3, `docs/WP3-ACCEPTANCE.md` | megfeleltetés hozzáadása külön PR-ben |
| `CIC_Relay` lánc teteje | 10, három WP4 dokumentumban | a fa-azonosság miatt marad; utána külön commit |
| `wp4-acceptance` futások (`47299601992`, `47305445439`) | a régi fejeket igazolják | új futás az új fejen |
| A2 elfogadás (`7a90e92`) | régi azonosítóra szól | átvihető-e az azonos fájú új commitra: **tulajdonosi döntés** |
| Engine- és modul-pinek a workflow-kban | nem Relay-azonosítók | nem érintettek |

Vizsgálva: a helyi repók `main`, `devel`, `integration/o1` és `feature/wp4-acceptance` távoli ágainak követett fájljai. **Nem vizsgált:** más ágak (a `cic-factory` job-ágai), PR-kommentek, külső jegyzetek.

## Megőrzés (megtörtént)

Az eredeti ágak git bundle-je (`CIC_Relay`) és a modul-pin bundle-je, a próbafutás térképe, az inventár és a két szkript digest-listával, a tulajdonos gépén (`evidence/o1-preservation/`); a bundle-ök visszaolvasva. A modul-pinre `keep/o1-module-pin-6f59c5e` ág mutat.

## Eldöntendő a végrehajtás előtt

1. A `292125a` és `84d842c` szerző és committer mezője `Your Name`. Ki vállalja a szerzőséget? Javaslat: ha a tulajdonos vállalja, a szerző és committer ő, az üzenetben `original-author-field: Your Name` sorral.
2. Az eredeti aláírás-blokkok megtartása (javaslat: igen).
3. Az ágnév-séma (`o1s/…`).
4. Az A2 elfogadás átvitele.

Mellékes, külön döntés: a `main` korábbi történetében is vannak aláírás-blokk nélküli nem merge commitok, és az aláírás-ellenőrzést CI kapu nem futtatja. Ez a terv ezen nem változtat.

## Érintett ágak (régi fejek)

| Ág | Fej |
|---|---|
| `chore/engine-pin-wp3-acceptance` | `389d2f7` |
| `docs/wp4-evaluation-evidence-contract` | `83126df` |
| `feature/o1-wp00-vector-reproduction` | `e8aa888` |
| `feature/o1-wp02-relay-artifact-admission` | `87bb1e3` |
| `feature/o1-wp04-sign-send` | `2a645a9` |
| `feature/poc-a2-release-admission-go` | `7a90e92` |
| `feature/wp3d-protocol2-cross-repo` | `285b31b` |
| `feature/wp4-acceptance` | `c271eea` |
| `feature/wp4-binding-module` | `6c388ae` |
| `feature/wp4-evaluate-boundary` | `aa8c062` |
| `feature/wp4-evaluate-host` | `b48dc68` |
| `feature/wp4-evaluate-wiring` | `756ba4e` |
| `feature/wp4-evidence-store` | `b7788ee` |
| `feature/wp4-execution-identity` | `6e4ffc7` |
| `feature/wp4-initialize-lifecycle` | `9d55802` |
| `feature/wp4-memory-limit` | `7f41cae` |
| `feature/wp4-rejected-after-allow` | `eca442c` |
| `feature/wp4-request-map-bound-record` | `2462196` |
| `feature/wp4-verifier` | `671e8c2` |
| `feature/wp4-vertical-slice` | `e8fae5f` |
| `integration/o1` | `1a8f6f9` |
| `wp3-protocol2-gate` | `9365c1c` |

## Commitok

| Régi commit | Fa | Aláírás |
|---|---|---|
| `e8aa88862317` | `5d1f4d44c127` | **új aláírás** |
| `6b4bf3d1dc5a` | `5d1f4d44c127` | változatlan üzenet |
| `12cfa2ed96b2` | `749e45e1e974` | **új aláírás** |
| `28042aabd34d` | `29040935ab8a` | változatlan üzenet |
| `87bb1e364b4d` | `25c6ced15620` | változatlan üzenet |
| `6a8a931a9f3b` | `6eb3010e0c6d` | változatlan üzenet |
| `850f07dc4b68` | `9235be097e2d` | változatlan üzenet |
| `292125af83e3` | `7b5bb5c54fef` | **új aláírás** |
| `84d842c9d22f` | `ab37636ef149` | **új aláírás** |
| `1460b8dc8533` | `becc3434f05e` | változatlan üzenet |
| `2a645a9bd32a` | `6aad2519fd67` | változatlan üzenet |
| `82ee4684cfae` | `3167bfb25e9a` | változatlan üzenet |
| `67ec143b0f83` | `c051cd0bd25c` | változatlan üzenet |
| `500dd76fac1e` | `c169d92fcf01` | változatlan üzenet |
| `67d26679d8a9` | `1a5f35b4352e` | változatlan üzenet |
| `8b292b769247` | `1cbae5a5429d` | változatlan üzenet |
| `5b96ccafad8b` | `2d8bdd9c0f90` | változatlan üzenet |
| `957f6f493b5f` | `3348b9e49b12` | változatlan üzenet |
| `3f5e0fbda507` | `ce0287d42dbc` | változatlan üzenet |
| `8bc4179c983b` | `33ee96bae9f8` | változatlan üzenet |
| `c2ee101df5ce` | `ec41f5033222` | változatlan üzenet |
| `f023b1300d1b` | `ae5a072df2e0` | változatlan üzenet |
| `b540c271ace0` | `72a2ab5ec1ba` | változatlan üzenet |
| `156043c44efe` | `ced6caea81be` | változatlan üzenet |
| `bdf3cc20bc26` | `64bea4add01c` | változatlan üzenet |
| `07b467733b80` | `a0462864c877` | változatlan üzenet |
| `f5d7f5d3edda` | `aff994ce09a4` | változatlan üzenet |
| `d03c625daefb` | `be6507fb70a1` | változatlan üzenet |
| `c62804785006` | `d141a02fe000` | változatlan üzenet |
| `8532168d75c7` | `dc5fc76a1107` | változatlan üzenet |
| `247a472876f5` | `5ecc98a1db4d` | változatlan üzenet |
| `b6bc67ab39c1` | `db06ff5eb476` | változatlan üzenet |
| `b90a833d1157` | `859f6a237b6d` | változatlan üzenet |
| `61bdc03fdc51` | `b27ad8766c22` | változatlan üzenet |
| `d3313082cca9` | `9cd1b3e55663` | változatlan üzenet |
| `5f31103f5461` | `fd4e70809bb3` | változatlan üzenet |
| `f56dd71c3a82` | `6030449b05b3` | változatlan üzenet |
| `5bc10b0c3ea4` | `7affcbe33fe2` | változatlan üzenet |
| `74d8be7a5bdb` | `5cebaa4d3ec9` | változatlan üzenet |
| `3947d6add23a` | `9b1c49aa5aac` | változatlan üzenet |
| `8a1fb661054f` | `ba0762b1f266` | változatlan üzenet |
| `4067516f4f58` | `854fedd6bc08` | változatlan üzenet |
| `2db0cbb2898e` | `5233686093e9` | változatlan üzenet |
| `44ec7c607488` | `9177cea0da84` | változatlan üzenet |
| `285b31b9152d` | `f681cc7bdd65` | változatlan üzenet |
| `7a90e9221ff3` | `8fd6236a0595` | változatlan üzenet |
| `b65ee877842b` | `96dc4ef34d94` | változatlan üzenet |
| `9365c1c0dcde` | `ac057d4d87cc` | változatlan üzenet |
| `cdcaf9a331c1` | `60161bf290a4` | változatlan üzenet |
| `592bd2a43617` | `d4e4ba568e0f` | változatlan üzenet |
| `389d2f71f86c` | `6473b1ed71c8` | változatlan üzenet |
| `1a8f6f932b68` | `44a124e9e379` | változatlan üzenet |
| `4acc4e47bb1e` | `64882944e61f` | változatlan üzenet |
| `3e77132894e4` | `eaf521b7fb8d` | változatlan üzenet |
| `83126df2dc8d` | `ec7321e10689` | változatlan üzenet |
| `2462196f8ef5` | `ec7321e10689` | változatlan üzenet |
| `04346a53ae29` | `6d1de58943cc` | változatlan üzenet |
| `e8fae5f39d31` | `8bef6df13f1d` | változatlan üzenet |
| `6e4ffc79e064` | `412f6525fe53` | változatlan üzenet |
| `aa8c0628d6dd` | `e0e0d3458ced` | változatlan üzenet |
| `b48dc680702a` | `2c73060374f2` | változatlan üzenet |
| `756ba4ed1100` | `26399a903288` | változatlan üzenet |
| `9d558021663b` | `3f99962b4a6f` | változatlan üzenet |
| `9f96ada32717` | `35ac57963100` | változatlan üzenet |
| `896200366c98` | `e966277161e6` | változatlan üzenet |
| `d98c3b1458a5` | `c523f3cdc453` | változatlan üzenet |
| `6c388aebc94f` | `80fc40ce1663` | változatlan üzenet |
| `b7788ee16cf8` | `31749e97e8a1` | változatlan üzenet |
| `671e8c253f50` | `7e508a374160` | változatlan üzenet |
| `7f41cae41b60` | `6a6a077a92b9` | változatlan üzenet |
| `eca442c61838` | `1520ebea1b94` | változatlan üzenet |
| `becedab6d337` | `6c4e3e271acd` | változatlan üzenet |
| `c8bc3ac6b56e` | `4654959b4768` | változatlan üzenet |
| `c271eead5758` | `a873c96ddfcb` | változatlan üzenet |
