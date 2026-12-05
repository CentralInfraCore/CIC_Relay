# Aláírt materializációs bemeneti jegyzék és Forms-újraszámolás (ORIGIN-2)

Döntés: `cic-factory` `docs/poc-origin/origin2-preparation-2026-12-05.md` 7. szakasz (O2-D1, O2-D2, O2-D3).

## Állapot

| Rész | Állapot |
|---|---|
| jegyzék, aláírás, jogosultság, újraszámolás, három claim (`o1verify` 8) | kód és teszt; a `wp4-acceptance` kapuban valódi Engine-nel és Oracle-modullal, **szintetikus** aláíróval és bundle-lel mérve |
| valódi aláíró és bizalmi policy | **nincs:** tulajdonosi HOLD; ezért a képesség scaffold |
| `ProviderCorrespondence` | `cic-materialization-manifest/2` nevezi meg ([`szolgaltatoi_megfeleltetes.md`](szolgaltatoi_megfeleltetes.md)); szintetikus release-szel mérve |
| a nyers workflow input eredete | nincs: `workflow_input_origin` kötelező, nem igazolt |

## A jegyzék: `cic-materialization-manifest/1` és `/2`

Zárt JSON dokumentum, kanonikus alakban (rendezett kulcsok, szóköz nélkül); a bájtoknak pontosan ennek kell lenniük.

| Tag | Tartalom |
|---|---|
| `version` | `cic-materialization-manifest/1` vagy `/2` |
| `authored_document_digest` | a szerzői dokumentum bájtjai |
| `schema` | `digest` (a teljes sémafájl), `name` (`namespace:kind`), `version` |
| `grammar` | grammar pin; a surface mindig `config_surface` |
| `access_keys`, `capabilities` | a Forms további bemenetei |
| `release` | `primitive_release`, `primitive_source_commit`, `primitive_build_hash`, `grammar_sha256`, `grammar_schema_sha256` |
| `forms` | `module`, `version`, `sum` (a `go.sum` tartalmi hash-e) |
| `correspondence_digest` | `/1`: `null`; `/2`: a megfeleltetés-fájl digestje. Más párosítás: `CORRESPONDENCE_VERSION` |

## Aláírás és jogosultság

- Az aláírt bájtok a meglévő `CICRELSIGv1` bemenet `artifact:sign` szerepben a jegyzék digestjére. Hordozója
  `cic-materialization-signature/1` (kanonikus JSON: `manifest_digest`, `role`, `signer_key_id`, `signer_alg`, `spki_b64`,
  `signature_b64`).
- Az operátor egy release admission trust bundle **pontos bájtjait** pineli (`--materialization-trust`,
  `--materialization-trust-digest`). A kulcsnak `artifact:sign` szerep **és** az authority-bejegyzésben kifejezett
  `"approves"` listában a jegyzék verziója kell (`cic-materialization-manifest/1`, `/2`). Az `artifact:sign` önmagában nem elég (`SIGNER_SCOPE`).
- A jogosultság kulcs szerinti; tanúsítványlánc nem épül. Visszavonás: új bundle, új pin.

## A Forms implementáció identitása

A verifier a saját folyamatának build-információjából olvassa a ténylegesen belefordított modul verzióját és tartalmi
hash-ét; `replace` esetén nincs identitás. A jegyzék `forms` tagjának ezzel egyeznie kell
(`FORMS_IMPLEMENTATION_MISMATCH`). A receipt `engine_identity` és `engine_version` mezője ez a modul. A hívónak nincs rá
kapcsolója.

## Claimek

| Claim | Feltétel minden sikeres kiértékelt lépésre |
|---|---|
| `intent_origin` | hitelesített jegyzék és dokumentum; a lépés receiptjének `input_digest` tagja a dokumentum kanonikus digestje |
| `expected_schema_release` | a kötési rekord sémabájtjai a jegyzék `schema.digest` értékét adják, azonosságuk a megnevezett |
| `forms_materialization` | az előző, és a receipt, az objektum-projekció és az element evidence bájtra azonos az újraszámolttal |

A jegyzék, az aláírás, a jogosultság, a dokumentum vagy a Forms identitás hibája mindhármat nyitva hagyja, az elutasítás
kódjával. Receipt-aláírás nincs.

## Referencia-vektorok

`pkg/materialization/testdata/make_materialization_vectors.py` a Forms és a Go nélkül írja a projekciót, a receiptet és az
element evidence-t; a teszt ezeket veti össze a Forms-újraszámolással. Lefedett: szerzői skalár mezők, felső szintű
séma-default, string kulcsos lista (fordított sorrendben írt elemek, elemen belüli default), explicit üres lista, skalár és
lista szerzői hiánya. Nincs lefedve független vektorral: több tagú vagy nem string kulcs, escape-elendő kulcs, item choice.

## Amit nem állít

- Hogy a jegyzéket a futás **előtt** írták alá: időbizonyíték nincs.
- Hogy a futás többi bemenete (erőforrás-azonosító, megfigyelt fajta, scope, registry commit, verifier-leírások) a
  szerzőtől származik: ez a `workflow_input_origin`.
- A release-tagok (`primitive_*`, `grammar_*`) igazát: ezek a szerző aláírt állításai.
