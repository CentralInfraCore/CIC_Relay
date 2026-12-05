# A grammar release azonossága (`grammar_release_identity`, `o1verify` 10)

Döntés: PR-D1 (`cic-factory` `docs/poc-origin/input-origin-and-release-identity-2026-12-05.md` 4. szakasz): kötelező
claim, a `PrimitiveRelease` envelope 3 szerződés alapján, szintetikus aláíróval mérve; a ténylegesen használt
grammar-fájlok azonosságát kell ellenőrizni, nem csak a release rekord állításait.

## Állapot

| Rész | Állapot |
|---|---|
| envelope 3 rekord ellenőrzése (`registryrelease.VerifyPrimitive`), `grammarrelease.Check`, claim és CLI | kód és teszt, **szintetikus** rekord, grammar-fájlok, PKI és policy |
| a publikált `primitives/@v0.2.1` rekord | helyben egyszer mérve (2026-12-05): a Go a publikált `build_hash`-t számolja ki, mindkét aláírás ellenőrzése sikeres; bizalmi lánc nem volt vizsgálva (üres policy: elutasítás). Nem CI-teszt |
| teljes `o1verify` acceptance futási csomagon, `wp4-acceptance` | **mérve** a publikált grammar-fájlokkal és szintetikusan újraaláírt rekorddal ([`teljes_acceptance_meres.md`](teljes_acceptance_meres.md)) |
| valódi bizalmi környezet (Root CA elfogadás, valódi policy) | **HOLD** |

## Amit a claim állít

Hitelesített jegyzék és sikeres újraszámolás (`forms_materialization`) mellett, a jegyzék `grammar` nevére:

1. a verifierbe épített pin a név teljes fájllistája digestekkel, a teljes manifest digesttel (a névben lévő 8 hex jegy
   önmagában nem azonosít);
2. a bemenetként adott fájlok **pontosan** a pin fájljai, a pin bájtjaival;
3. a `PrimitiveRelease` rekordot a külön pinelt trust policy a verifier idején elfogadja;
4. a rekord `artifacts.files` listája a pin minden fájlját azonos digesttel tartalmazza;
5. a jegyzék `primitive_release` (`v` + rekord verzió), `primitive_source_commit` (40 hex), `primitive_build_hash`,
   `grammar_sha256`, `grammar_schema_sha256` tagja a rekordból következik, a rekord `provenance.grammar_*` tagjai egyeznek.

**Nem állítja:** hogy a linkelt Forms modul a grammar-fájlokat helyesen valósítja meg (a modul a fájlokat futáskor nem
olvassa, a névhez tartozó profilt hordozza); hogy a rekord `source_commit`-ja a pin commitja (a fájlbájtok egyezése a
követelmény, a szerződés 10. szakasza szerint); az aláírás idejét.

## A rekord olvasása

Az aláírás a rekord Python-féle kanonikus JSON-jára készül (`release.sign`, `release.build_hash`, `cic_countersign`
nélkül; rendezett kulcsok, szóköz nélkül, ASCII-n kívül `\uXXXX`). A fordító YAML 1.1-gyel olvas, a Relay 1.2 könyvtárral,
ezért csak a mindkettőben azonosan olvasott skalárok elfogadottak; anchor, alias, explicit tag, ismételt vagy nem string
kulcs és minden kétértelmű plain skalár: `MALFORMED_FILE`. Eltérő olvasat egyébként a `build_hash` eltérésén bukik.

A szerződés 11. szakaszának `reason` neveit ez a verifier nem használja: a registry-ellenőrzés követelményei és kódjai
érvényesek, két új kóddal (`SOURCE_COMMIT_INVALID`, `ARTIFACTS_INVALID`). A nem envelope 3 rekord `UNSUPPORTED_ENVELOPE`.

## Parancssor

`--primitive-release`, `--grammar-dir` (a pin útvonalai alatt), `--primitive-release-policy`,
`--primitive-release-policy-digest`. A könyvtárat a verifier nem járja be; útvonal a rekordból nem származik.

## Új `reason` értékek

`NO_PRIMITIVE_RELEASE`, `NO_PRIMITIVE_RELEASE_POLICY`, `GRAMMAR_PIN_UNKNOWN`, `GRAMMAR_FILES_MISMATCH`,
`PRIMITIVE_RELEASE_REFUSED`, `GRAMMAR_FILE_NOT_RELEASED`, `RELEASE_MEMBERS_MISMATCH`.
