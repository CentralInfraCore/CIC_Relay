# Összetett lépésbemenet (composed step input)

Szerződés: `cic-factory` `docs/poc-origin/input-composition-contract-2026-12-04.md` (IC-1–IC-11) és
`ic-d3-number-precision-2026-12-04.md` (N-1–N-4).

## Állapot

| Rész | Állapot |
|---|---|
| nyelvtan, adatút, belépési szabály, összeállítás (`pkg/stepinput`) | kód és teszt; független referencia-vektorok (`testdata/make_vectors.py`) |
| végrehajtás (`core/cabinet`) és megőrzés (`cmd/relay`) | kód és teszt |
| verifier: újraösszeállítás, IC-8–IC-11 (`pkg/o1verify/composition.go`, verzió `6`) | kód és teszt, a független vektorokkal és egy a cabinet által készített futással |
| valódi Engine-nel és valódi modullal végig | **nincs mérve** |

Amíg a valódi Engine-nel és modullal végig nincs mérve, a képesség **scaffold**.

## Végrehajtás

```
reader@1.0.observe(input) -> observed
binder@1.0.bind({observation_b64=observed.result#b64, scope_id=input.scope_id}) -> bound
```

- Összeállítás nélküli workflow viselkedése nem változik.
- Összeállító workflow csak ProofTrace V2 rögzítéssel és futásobjektumot megőrző forrással indul.
- Az eredeti input a futás elején rögzül; minden olvasó saját másolatot kap.
- Az adatúton (a források, az összeállító lépések és az eredményüket tovább olvasó lépések) a modul nyers válasza
  `cic-poc-numeric/1` szerint, duplikált kulcs és hibás szöveg nélkül fogadható csak el.
- Ahol nincs nyers bájt (eredeti input, natív lépés), az érték **számot nem tartalmazhat**. Az eredeti input szövegének
  korábbi átírása (például hibás UTF-8 cseréje a HTTP-dekódoláskor) innen nem látható.
- Megőrzött objektumok: az összeállított bemenet, a hivatkozott lépéskimenetek és a hivatkozott eredeti input.
  Ha az evidencia nem tárolható, a futás hibás, az `evidenceRequired` beállítástól függetlenül.

## Ellenőrzés

`o1verify --evidence <objects> --accept-step-text sha256:…,…`: az operátor az adatút **minden** lépésének (források,
összeállítók, az eredményt tovább olvasók) szövegdigestjét pineli.

| Eset | Eredmény |
|---|---|
| minden sikeres kiértékelt lépés maga összeállító, az újraépített objektum digestje a lépés `input_digest`-je, a bemenet és a források megőrzöttek, a pinek megvannak | `step_input_composition` igazolt; a `members` tagonként `step` vagy `caller` eredetet ad |
| nincs kiértékelt lépés, vagy egy kiértékelt lépés nem összeállítást olvas (`EVALUATED_INPUT_NOT_COMPOSED`) | `NOT_ESTABLISHED`; egy a kiértékeléstől független igazolt összeállítás nem elég |
| hiányzó pin, hiányzó vagy módosított megőrzött objektum, hiányzó referencialépés, nem sikerült összeállító lépés | `NOT_ESTABLISHED`, névvel; az evidence-verdiktet nem változtatja |
| eltérő, többlet- vagy hiányzó tag, nem kanonikus vagy a profilon kívüli forrás, érvénytelen adatút, eltérő inputolvasások | az ellenőrzés **hibás** (`COMPOSITION_*`, `CALLER_INPUT_INCONSISTENT`) |

A pinek elfogadott **lépésszövegeket** igazolnak, nem egy teljes jóváhagyott workflow-gráfot (sorrend, előfordulás). A szigorítás a `full_acceptance` értékét érinti; az `acceptance` jelentése változatlan.

A `caller` tag a futás eredeti inputjához kötött; a hívó kilétét, jogosultságát és az érték külső eredetét nem
igazolja. Az eredeti számtokenekről a verifier nem állít semmit.

## Mérés a valódi Engine-nel és Oracle-modullal (2026-12-05, izolált környezet)

`cmd/relay` `TestComposedE2E_RealEngineAndOracleModule`: `cic-module-oracle-cloud` `a59e0fc`, `cic-primitive-engine`
`91c412d` (bináris `sha256:16089aba…9eef`), a valódi kötési modul; a szolgáltató csonk, kulcs, felhő és hálózat nélkül.

| Eset | Eredmény |
|---|---|
| egyező és eltérő szolgáltatói válasz | `CONFORMANT`, illetve `DRIFT`; `step_input_composition` és `observation_response_binding` igazolt, `acceptance` = `ACCEPTED`, `full_acceptance` = `NOT_ACCEPTED` (szándék, materializáció, séma-admisszió nyitott) |
| hiányzó pin a termelőn vagy az összeállítón | `STEP_TEXT_NOT_PINNED` |
| `2^53`-nál nagyobb szám a válaszban | a futás a kiértékelés előtt megáll: `COMPOSE_NUMERIC_PROFILE` |

**CI:** a `wp4-acceptance` kapu futtatja (`scripts/engine_vertical_slice.sh`), mindkét komponens pinelt commitról; ha az
Oracle-modul vagy az Engine hiányzik, a script hibával áll meg, kimaradt teszt is bukás. A két futás csomagját a
`o1verify` külön, hálózat nélküli folyamatban is megítéli, a lépésszöveg-pinekkel és nélkülük. A rendes Go futásban a
teszt kimarad. A hatókör valódi komponensek integrációja **csonk szolgáltatóval**, nem éles Oracle-infrastruktúra.

### A referencialépés (PoC-megoldás)

Sem az Oracle `observe` kérés sémája (zárt), sem a kötési modul nem fogadja a teljes workflow inputot, ezért az IC-11
referencialépését a **referenciamodul** adja (`cmd/cic-reference-module`, `pkg/refmodule`): egy `accept` művelet,
hosztimport, olvasás és tárolás nélkül, állandó válasszal. A meglévő modulok sémái nem lazultak.

**Nem hitelesíti a hívó bemenetének külső eredetét**; a kötést a hoszt lépésrekordja adja (`input_digest`), nem a modul
állítása. A referencialépés szövegének pinje ma nem követelmény: nem forrása összeállításnak.

**Későbbi általánosítás (nincs ütemezve):** az eredeti workflow inputot a hoszt rögzítse közvetlenül, az execution
contexthez kötve, külön modul futtatása nélkül. Ehhez artifact-formátum változás kell, ami most nincs.

## Nyitott

- Az adatúton kívüli lépések számvesztesége (`NUM-OPEN-1`).
- A megőrzött bemenetek és kimenetek titkosítása, hozzáférése és megőrzési ideje: valódi adat előtt rendezendő.
