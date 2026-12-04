# Kiértékelés-újrafuttatás (replay) — külön munkacsomag

**Státusz: concept.** Nincs kódja, és nem előfeltétele a WP4 elfogadásának. Az irányt a tulajdonos 2026-12-04-én fogadta el.

## Két külön ellenőrzés

| Állítás | evidence verification (`o1verify`) | replay |
|---|---|---|
| a lánc kriptográfiailag helyes | igen | az evidence verification eredményére épül |
| a jogosultságok megfelelők | igen | ugyanúgy |
| az állítások egymáshoz kötöttek | igen | ugyanúgy |
| a pinelt kiértékelő ugyanezt a választ adja ugyanerre a kérésre | **nem** | igen, a megnevezett környezetben |
| az eredeti végrehajtás megtörtént | a rögzítő állítása | továbbra is a rögzítő állítása |
| az infrastruktúra-megfigyelés igaz | nem | nem |

Az evidence verification végrehajtás nélküli marad, és replay nélkül is teljes értékű eredményt ad.

## Követelmények

- **REPLAY-1.** Külön, kifejezetten indított művelet; az `o1verify` alapműködése semmit nem futtat.
- **REPLAY-2.** Csak az ellenőrző fél által engedélyezett, tőle kapott kiértékelő futtatható, amelynek digestjét a futtatás előtt a végrehajtott bájtokon ellenőrzi. A bizonyítékcsomag sem futtatható állományt, sem futtatási jogosultságot nem ad.
- **REPLAY-3.** Korlátozott környezet: nincs hálózat és titok; rögzített idő-, memória- és kimenetkorlát.
- **REPLAY-4.** Feltétele a sikeres evidence verification; a bemenet a tárolt, digesttel ellenőrzött kérés.
- **REPLAY-5.** Külön státusz, amely az `evidence_verdict` értékét nem írja át: egyezik, eltér, vagy nem futtatható (nincs engedélyezett bináris, környezeti hiba, korlát). A „nem futtatható” nem egyezés.
- **REPLAY-6.** Az eredmény megnevezi a bináris digestjét és a környezetet; történeti végrehajtásról és megfigyelési eredetről nem állít semmit.

## Eldöntendő a megvalósítás előtt

A válasz-egyezés definíciója (bájtazonosság vagy a szerződés mezői); a környezet kötelező elemei; a replay eredményének hitelesítése.

## Mit zár le

A [`wp4-acceptance.md`](wp4-acceptance.md) ismert korlátját: a következetesen átírt kiértékelő-választ a replay eltérésként mutatja ki. A kérést vagy a bemenetet következetesen átíró rögzítőt nem.
