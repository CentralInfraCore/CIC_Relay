# ORIGIN-1: a megfigyelés kötése a rögzített szolgáltatói válaszhoz

**Státusz: implemented** a Relayben (`pkg/hostsign`, `pkg/o1verify/origin.go`, verifier verzió `4`). **Nincs integrálva a valódi provider modullal:** a pinelt Oracle modul `devel` ága még nem a `cic-flow.send`-et használja (D5). Az elfogadási próba olvasó lépése kézzel írt vendég, a szolgáltató csonk.

## Host oldali megőrzés (D6)

- Az operátor a küldési policy műveletén kapcsolja be: `retain_response: true`. Csak `GET` metódusú, query-kulcs nélküli műveletre érvényes. A mező hiánya a policy korábbi digestjét nem változtatja meg.
- A host a lépés bizonyítékgyűjtőjébe teszi a kanonikus policy bájtjait, a realization context bájtjait és a nyers választörzset, mindet tartalom szerint címezve.
- Fail-closed: gyűjtő, context vagy hely hiányában semmi nem megy ki (`EVIDENCE_UNAVAILABLE`); ha a megérkezett válasz nem tartható meg, a vendég nem kapja meg (`EVIDENCE_NOT_KEPT`); ha a bizonyíték nem írható ki, a futás perzisztenciája meghiúsul. A két kód szerződéses kiegészítés a `cic-flow.send` válaszához, csak bekapcsolt megőrzésnél fordulhat elő.
- Méretkorlát: a policy `max_response_bytes` korlátja és a bizonyítékgyűjtő lépésenkénti korlátai.
- A vendég küldési rekordot nem állíthat elő; a rekord `response_body_sha256` mezőjét a host írja.

## Érzékeny adat

A megőrzött törzs érzékeny adatot tartalmazhat. Válaszfejléc és kérés nem kerül a tárba. Hozzáférés-védelem: a fájlrendszer jogosultságai a trace könyvtáron; **titkosítás nyugalomban, törlési és megőrzési rend nincs implementálva**, ezek az operátor feladatai. Redakció nincs, mert a digestet elrontaná. Az exportált csomag a törzset tartalmazza.

## Előfeltétel valódi szolgáltatói adat előtt (tulajdonosi döntés, 2026-12-04)

Az elfogadási hatókör **szintetikus** tesztadat. Valódi OCI-válasz megőrzése (`retain_response` valódi hozzáféréssel) előtt az operátornak biztosítania kell, és egyik sincs a Relayben implementálva:

- hozzáférés-védelem a trace könyvtáron és minden exportált csomagon;
- titkosított tárolás nyugalomban;
- megőrzési és törlési rend.

## A verifier lánca

Minden sikeres kiértékelt lépésre, a kötött rekord megfigyeléséből:

1. ugyanennek az artifactnak egy **korábbi**, sikeres és engedélyezett lépése rögzített engedélyezett `GET` küldést a kért objektumra; a **legutolsó** ilyen számít, `200` státusszal;
2. a küldési policy digestje az operátor pinjei közt van, a policy szerint a rekord útvonala a kért objektumé, query és kérés-törzs nélkül, a bound digest egyezik;
3. a küldő és a kiértékelő lépés ugyanazt a pinelt realization contextet nevezi meg; a rekord hostja és útvonala azon belül van; a context scope-ja a kért scope;
4. a nyers törzs a rekord digestje alatt megvan és annak felel meg; a törzs és a megfigyelés egyértelmű JSON (ismételt kulcs sehol);
5. a törzs `id` mezője a kért objektum, `compartmentId` mezője a kért scope;
6. a megfigyelés `state` tagja a törzs dokumentuma, a számokat írásmód szerint összehasonlítva.

Pinek a parancssorban: `o1verify --accept-send-policy <digest,…> --accept-realization-context <digest,…>`.

| `reason` | Jelentés |
|---|---|
| `NO_SEND_RECORD` | nincs megfelelő korábbi olvasás |
| `SEND_POLICY_NOT_PINNED`, `REALIZATION_NOT_PINNED` | hiányzó vagy eltérő operátori pin |
| `EVIDENCE_NOT_RETAINED`, `EVIDENCE_ALTERED` | hiányzó, illetve módosított bizonyíték |
| `TARGET_MISMATCH`, `SCOPE_MISMATCH` | a kérés vagy a válasz nem a kért objektumé, illetve scope-é |
| `AMBIGUOUS_DOCUMENT` | ismételt kulcs vagy nem olvasható dokumentum |
| `STATE_MISMATCH` | a megfigyelt állapot nem a rögzített válaszé (idegen végrehajtás válasza is ide esik) |

Az állítás nem módosítja az `evidence_verdict` és az `acceptance` értékét: egy igazolt kiértékelés mellett a megfigyelés eredete lehet igazolatlan, és akkor a `full_acceptance` elutasít.

Ezen felül a megfigyelés befogadása (`pkg/observation`) az ismételt kulcsot tartalmazó választ elutasítja, tehát az ilyen bemenet kiértékelésig sem jut el a kötési modulban.

## A valódi Oracle modul a küldési határon

Az `o1-cross-repo` kapu a pinelt modul commitolt wasm-ját (a Relay által fordított alakban) futtatja a küldési határon át: stub szolgáltató, stub aláíró, a modul saját `project.yaml`-ja mint grant, a pinelt provider sémák (`TestRealOracleModule_*`). Igazolja: a host a modul kérését elküldi és aláíratja, a pontos választ megőrzi, a bizonyíték ellenőrizhető; nem kötött objektumra nem megy ki kérés. Nem igazolja: a release admissziót ezen az úton (azt a producer-to-admission teszt fedi), a valódi szolgáltatót, és a megfigyelés kötését egy kiértékeléshez.

Két következmény a fogyasztóknak:

- a modul válasza `providerResult` (`{"status":…,"result":{…}}`): a kötési modul `observation_b64` bemenete a `result` tag, nem a lépés teljes kimenete;
- a szolgáltatói vagy host-oldali hiba (például `send denied: POLICY_TARGET`) a modul **domain hibája egy sikeres lépésben**: a lépés `SUCCEEDED` kimenetele nem azt mondja, hogy olvasás történt. Azt a válasz `status` mezője és a host küldési rekordja mondja meg; az ORIGIN-1 kötés a rekordra (engedett GET, 200) épül.

## Amit nem igazol

`effective_config`, `provider_metadata`, válaszfejléc-értékek (etag, request id) és időpontok: nem igazolt állítások maradnak. A kérés vendég által megadott fejlécei nincsenek a rekordban. A szolgáltató nem tanúsít semmit: a válasz hitelessége a Relay host rögzítésén és a TLS-kapcsolaton múlik. A `compartmentId` és `id` mezőnév a mai realization context és a VCN megfigyelés alakját követi.
