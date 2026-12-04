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

## Nyitott

- Az adatúton kívüli lépések számvesztesége (`NUM-OPEN-1`).
- A megőrzött bemenetek és kimenetek titkosítása, hozzáférése és megőrzési ideje: valódi adat előtt rendezendő.
