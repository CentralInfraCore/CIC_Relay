# WP4 — merge-sorrend és a `wp4-acceptance` bevezetése

**Státusz: végrehajtva (merge), 2026-12-04.** Az O-1 baseline és a WP4 lánc az újraépített ágakon a `main` ágra került; az alábbi sorrend a tényleges végrehajtás előtti terv, a commitazonosítók az újraépítés előttiek. A `#279` és `#267` egy egységben ment. A `wp4-acceptance` kötelezővé tétele a próba-PR utáni lépés.

## Kiindulás

- A lánc alja, `feature/wp4-request-map-bound-record` (`2462196`), 56 committal a `main` előtt és 8-cal mögötte jár; **nincs PR-ja**.
- Az `integration/o1` (#236) HOLD: négy commitja aláírás nélküli (`12cfa2e`, `292125a`, `84d842c`, `e8aa888`). Mind a négy a WP4 lánc őse, ezért a teljes `main..lánc` tartomány aláírás-ellenőrzése NO-GO. Ezt CI kapu nem vizsgálja; a HOLD tulajdonosi szabály.
- A `main` ruleset: törlés és force push tiltva, hét kötelező ellenőrzés, `strict` (naprakészség) nincs.
- Próba-merge: a `main` a lánc tetejébe és az `integration/o1`-be konfliktus nélkül beolvad.

## Pinek (merge-előfeltételként ellenőrzendők)

| Pin | Hol | Állapot |
|---|---|---|
| Engine `109d3e2` | `wp4-acceptance`, `engine-cross-repo-v2` | az Engine `main` ága tartalmazza |
| Engine `1501043` | `engine-cross-repo` (protokoll 1) | az Engine `main` ága tartalmazza |
| modul `6f59c5e` | `o1-cross-repo` | a `cic-module-oracle-cloud` **`integration/o1` ágának feje**, a `devel` ágon nincs: az ág addig nem törölhető, amíg a pin rá mutat |

## Sorrend

Minden lépés merge commit (squash és rebase az aláírásokat érvénytelenítené), a PR pontos fejére kötve, zöld kötelező ellenőrzésekkel.

| # | Lépés | Előfeltétel |
|---|---|---|
| 0 | az aláírt O-1 baseline létrehozása ([`o1-rebuild-plan.md`](o1-rebuild-plan.md)) | **a terv tulajdonosi jóváhagyása**; addig HOLD |
| 1 | `integration/o1` → `main` (#236); a #231–#235 tartalma benne van, lezárhatók | 0 |
| 2 | #243 (`integration/o1`-re épül, egy commit) | 1; nem előfeltétele a WP4-nek |
| 3 | #240 (`wp3-protocol2-gate`) átállítva `main`-re | 1 |
| 3a | #241 átállítva `main`-re (próba-merge a lánccal konfliktusmentes) | 3; nem előfeltétele a WP4-nek, de a tesztje a láncon nincs meg |
| 4 | új PR a `feature/wp4-request-map-bound-record` ágra (a #240 fölötti 6 commit) | 3 |
| 5 | #248 → #259 egyenként, mindegyik az előző merge-e után `main`-re átállítva | 4 (a WP4 normatív elfogadása a bizonyított hatókörben megvan) |
| 6 | `wp4-acceptance` kötelezővé tétele (lent) | 5 |

A #241 egy protokoll 2 válaszkötési ellenpróbát ad (`TestEveryBindingOfAProtocol2AnswerIsChecked`), amely a WP4 láncon **nincs meg**; nem zárható le tartalmi azonosságra hivatkozva. A lezárt #239 ágának egy commitja (`285b31b`) a lánccal ütközik; nem része a sorrendnek, a tartalmi pótlása nincs ellenőrizve.

A tábla a mai PR-számokat nevezi meg. A 0. lépés után minden commitazonosító megváltozik az érintett ágakon, a PR-ek új ágakra kerülnek; a sorrend ugyanez marad. A #241 tesztje az újraépítésben megmarad.

A modul-pin elérhetőségére a `cic-module-oracle-cloud` repóban a `keep/o1-module-pin-6f59c5e` ág mutat (2026-12-04). Törlés ellen ruleset nem védi.

## A `wp4-acceptance` kötelezővé tétele

A workflow ma csak a láncon létezik. Ha a ruleset a megjelenése előtt követelné meg, a workflow-t nem tartalmazó PR-ek nem lennének mergelhetők, köztük az 1–4. lépés PR-jei.

1. Az 5. lépés alatt a kapu nem kötelező, de a #259-et hozó merge előtt és után zöldnek kell lennie.
2. A merge utáni `main` push-futás zöld, az artifact elkészült.
3. Egy próba-PR a `main`-re: a `wp4-acceptance` ellenőrzés megjelenik és zöld.
4. A ruleset `required_status_checks` listájához hozzáadni: `{"context": "wp4-acceptance", "integration_id": 15368}`. A meglévő hét bejegyzés változatlan.
5. A korábban nyitott PR-ek az ellenőrzést csak új eseményre kapják meg: a `main` beolvasztása (aláírt merge commit) vagy új push.

Visszavonás csak ezt az egy bejegyzést érinti. Külső függés: a futás a publikus `cic-primitive-engine` pinelt commitját tölti le; ha az nem elérhető, a kapu pirosat ad, és minden `main` merge megáll.
