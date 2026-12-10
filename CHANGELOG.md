# Changelog

## 0.13.0 — 2026-12-10

### Added — байгууллагын цахим тамга (e-Seal) QR-тэй + тамганы бүртгэлийн бие

- `EidPades.sealPdf(pdf, certificate, options, seal)` — Go `pades.SealPDF` / TS `sealPdf`-тэй ижил: prepare → интеграторын
  `seal(dtbs, reservation)` → complete. `SealOptions.qr` бол дардсанд QR (`/verify/<docId>/<revIndex>`) зурагдаж callback
  `SealReservation(docId, revIndex)` авна — RP backend үүнийг CA `POST /seal/{orgEtsi}`-д илгээж нөөцөлнө (24 ц).
- `Completed.sealRegistration` / `Completed.toSealRegistration()` — CA `POST /seal/{orgEtsi}/registrations`-ийн бие (7
  хоногийн дотор), `placement`. SDK CA руу сүлжээгээр хандахгүй.
- Шалгалт: golden v13 seal кейс бүр `sealPdf`-ээр байт-ижил, бүртгэлийн биеийн талбар/JSON түлхүүр.

## 0.12.0 — 2026-12-08

### Added — hybrid-reference PDF (`/XRefStm`, Word г.м.) дээр гарын үсэг зурна

- Classic trailer-т `/XRefStm` бүхий хэсгийг ISO 32000-1 §7.5.8.4-ийн дагуу нийлүүлнэ: хүснэгтэд ашиглагдаж буй мөр
  эхэлж, хүснэгтэд free эсвэл байхгүй дугаарыг xref stream-ээс. Бодит Word-ийн хэлбэр (хоосон хүснэгт + `/XRefStm`,
  stream-ийн толинд `/Root /Info /ID`, `/Size` нэгээр бага) нээгдэж, гарын үсэгтэй үр дүн нь eID Mongolia-ийн
  шалгагчаар VALID. Өмнө нь буруу `/XRefStm`-ийг чимээгүй алгасаж, зөрчилд хүснэгтийг сонгодог байв.
- `prepare` нь шалгагчийн татгалзах hybrid файлыг гарын үсэг зурахаас өмнө `PDF_INVALID`-ээр татгалзана: ижил дугаар
  хүснэгт ба stream-д өөр мөрөөр (эсвэл хүснэгтэд free, stream-д ашиглагдаж буй); `/XRefStm` файлын гадна, xref stream
  биш эсвэл өөр хэсэгтэй давхцсан; stream-ийн толинд xref-ээс өөр түлхүүр эсвэл хүснэгтийнхээс өөр `/Prev`; `/Size`-аас
  давсан мөр; stream-ийн free мөр хуучин объектыг нуух.

### Changed — xref-ийн бүтцийн шалгалт шалгагчтай ижил

- Бүх PDF-д: 20 байт хүснэгтийн мөр, `/W` ба `/Index`, давхар мөр, мөрийн төрөл, нэг `/Size` дүрэм (бодит тоо
  татгалзана), шинэ free мөр хуучин объектыг нуух, `startxref` сүүлийн 1024 байтад, аль ч хэсгийн `/Encrypt`,
  объект 0-ийн free биш мөр, `1 N` subsection-ий free эхний мөр, үе 0 биш object stream агуулагч, шууд бус эсвэл
  буруу `/Length`-тэй xref stream → `PDF_INVALID`.
- Xref stream ба object stream-ийг зөвхөн шалгагчийн задлах нөхцөлөөр задална (ганц `FlateDecode`, Predictor 1 эсвэл
  10–15, Colors 1, BitsPerComponent 8). Шинэ public API үгүй.

## 0.11.1 — 2026-12-01

### Security — хуудасны мод нь давталттай PDF-ээр `prepare` / `suggestPlacement` гацахаа больсон

- `/Pages` модыг алхахад гүн (32) ба хуудасны тооноос (65 537) гадна зангилааны тоог хязгаарлана: нэг алхалт
  ≤ 1 + 33 × 65 537 = 2 162 722 зангилаа (үндэс ба `/Kids`-ийн элемент бүр, төрлөөс үл хамааран); хэтэрвэл `PDF_INVALID`.
  Өмнө нь өөрийгөө `/Kids`-д заасан, хоорондоо заасан эсвэл нэг дэд модыг олон удаа заасан хуудасны мод хэдхэн объектоос
  2^32-оос олон зангилаа үүсгэж, `prepare` (анхдагч хуудас, харагдах ба үл харагдах гарын үсгийн хуудас) ба
  `suggestPlacement` хэзээ ч буцдаггүй байв (апп гацна). Хуудас бүр гүн ≤ 32 тул хууль ёсны мод (нэг хүүхэдтэй `/Pages`
  боодолтой ч) энэ хязгаарт багтана. Дүрэм Go SDK-тэй ижил (`APPEARANCE_SPEC.md` §1).
- Хязгаар доторх модны үр дүн өөрчлөгдөөгүй: нэг `/Page` хоёр удаа заагдвал хоёр хуудас хэвээр.
- `/Kids`-д шууд (inline) `/Page` эсвэл `/Pages` толь байвал `PDF_INVALID` (ISO 32000-1 §7.7.3.2; шууд хуудас өөрийн
  дугааргүй тул гарын үсгийн widget-ийг нэмэхдээ түүнийг агуулсан `/Pages` зангилааг дарж бичих байв). Go SDK-тэй ижил.
- Verify хуудасны хайлт (`page` 0) нэг удаад бүх хуудсаар нийт ≤ 131 072 `/Annots` элемент уншина; хэтэрвэл `PDF_INVALID`.
- Object stream-ийн толгойд `[`, `]`, `{`, `}`, `<<`, `>>`, мөр эсвэл нэр токен байвал Go шиг 0 гэж уншаад үргэлжлүүлнэ
  (өмнө нь толгойн уншилт тэнд зогсож, дараагийн объектууд олдохгүй байв).
- Object stream-ийн толгойд давхардсан, сөрөг эсвэл ≥ 2 097 152 объектын дугаар, эсвэл xref-ийн заасан индексийн хос нь
  өөр объектын дугаартай бол `PDF_INVALID` (Go SDK-тэй ижил: Go-ийн уншигч дугаараар, энэ SDK индексээр хайдаг тул өөр
  объект уншигдах байсан).
- Шинэ xref stream-ийн мөр объектыг чөлөөтэй (type 0) эсвэл offset 0 гэж тэмдэглэвэл өмнөх revision-ийн бичлэгийг
  сэргээхгүй (объект null) — Go SDK-ийн уншигчтай ижил (өмнө нь хуучин объект «амилж» Go-оос өөр объект уншигддаг байв).

## 0.11.0 — 2026-12-01

### Added — байгууллагын тамганы харагдах дардас (e-Seal гэрчилгээ + `appearance`)

- `PrepareOptions.signerCert` нь e-Seal гэрчилгээ (CA биш; keyUsage-д nonRepudiation байгаа, digitalSignature алга;
  extendedKeyUsage алга эсвэл хоосон) бөгөөд `appearance` өгсөн бол `prepare` иргэний дардасны оронд **тамганы
  дардас** зурна (Go `APPEARANCE_SPEC.md` §6): QR, холбоос, үүрэг үгүй — байгууллагын нэр, «eID Mongolia-аар
  тамгалсан» / "Sealed with eID Mongolia", огноо (+08). Ижил widget, фонт, байрлал. docId шаардахгүй.
- Бусад бүх гэрчилгээнд иргэний дардас байт-ижил (өмнөх golden-ууд өөрчлөгдөөгүй). Шинэ public API үгүй.
- Golden = Go reference `v0.30.0` (golden v12: `seal-visible`, `seal-visible-en`, `seal-visible-third`).
- Анхаар: Go SDK v0.30.0 / TS SDK 0.48.0-аас өмнөх шалгагч харагдах тамганы дардастай PDF-ийн өмнөх гарын үсгүүдийг
  «өөрчлөгдсөн» гэж мэдээлнэ.

### Changed — QR-тэй тамгатай баримтад иргэн зурахад тамганы docId-г дахин ашиглана (Go SDK v0.31.0)

- `prepare` гарын үсэгтэй баримтын docId-г Go reference-ийн дарааллаар тогтооно: (1) verify хуудасны холбоос;
  (2) эс бөгөөс шалгагдсан e-Seal гарын үсгийн хамгийн эрт зурсан QR-тэй дардас; (3) эс бөгөөс `PrepareOptions.docId`.
  Гарын үсэгтэй баримтад санамсаргүй docId үүсгэхээ больсон.
- Баримтаас олдсон docId-тай зөрөх `docId` дамжуулбал `REQUEST_INVALID` (үл харагдах гарын үсэгт ч); уншигдахгүй
  тамганы дардас → `PDF_INVALID`.
- Golden = Go reference `pades-golden-v13` (v12-ийн бүх тохиолдол байт-ижил, 7 шинэ тохиолдол). Шинэ public API үгүй.

### Security — хортой PDF-ээр процесс унах, гацах замуудыг хаасан

- PDF-ээс уншсан offset, урт бүрийг (`startxref`, `/Prev`, `/XRefStm`, xref мөр, stream-ийн `/Length`, object stream-ийн
  `/First` ба гишүүний offset, ByteRange, PNG predictor-ийн параметр) ашиглахаас өмнө файлын хэмжээтэй 64 битээр
  харьцуулна. Өмнө нь хэт их эсвэл сөрөг утга Swift дээр процессыг унагаж, Kotlin дээр чимээгүй тайрагдаж байв.
- `/Length` өөрийгөө эсвэл харилцан лавласан үеийн төгсгөлгүй рекурс; давхардсан dictionary түлхүүр (сүүлийнх ялна,
  хожмын `null` өмнөхийг устгана); xref stream-ийн `/Index`-ийн хязгаар; классик xref хэсэг `start ≥ 0`,
  `start + count ≤ 2^21`; object stream-ийн хязгаарууд Go reference-тэй ижил.
- Уншигдахгүй annotation-тай хуудсыг verify хуудас гэж үзэхгүй. 2 ба түүнээс олон шүүлтүүртэй object stream, 128-аас олон
  xref хэсэгтэй файлыг татгалзана (Go reference-тэй ижил).
- Хадгалсан `prepare` төлөвийн ByteRange бэлтгэсэн PDF-ийн хэмжээнээс хэтэрвэл `complete` татгалзана.

## 0.10.1 — 2026-11-16

### Fix — CA гэрчилгээний OCSP руу шаардлагагүй үед хандахгүй (хариугүй responder `complete`-ийг гацаахаа больсон)

- LTV (DSS) цуглуулалтын дараалал гэрчилгээний үүргээр: гинжийн эхний гэрчилгээ (гарын үсэг зурагч / TSA) өмнөх шигээ
  OCSP-ээ эхэлж бүтэн timeout-оор, дараа нь CRL. CA гэрчилгээ CRL-ээ эхэлж авна; хүчинтэй CRL байвал OCSP хүсэлт
  огт явуулахгүй, үгүй үед л OCSP. Холболт хүлээж аваад хариулдаггүй `http://ocsp.esign.gov.mn` гарын үсгийг 2 × 10 с
  саатуулдаг байв. Fail-closed, «revoked» (OCSP эсвэл CRL) шууд алдаа.
- DSS-ийн агуулга өөрчлөгдөнө: CA гэрчилгээ зөвхөн CRL өгнө (OCSP-гүй). Golden = Go reference `pades-golden-v11`.
- Дуудагчийн `Task` цуцлалт одоо `CancellationError`-оор дамжина (өмнө нь «OCSP/CRL байхгүй» алдаа).

## 0.10.0 — 2026-10-24

### Removed (BREAKING) — харагдах гарын үсгийн зураг / байгууллагын тамганы зураг

- 0.9.0-д нэмэгдсэн `appearance.signatureImage` / `stampImage`, `PdfImage`, `Completed.images` (бүртгэлийн `images`,
  409 `IMAGE_MISMATCH`), alpha/zlib FDICT шалгалт, зурагтай байрлал (220×110 / 240×147.5) бүрэн хасагдав. Харагдах
  тамга нь өмнөх QR тамга руу буцна — гаралт 0.8.0-тай байт-ижил. Зургийн талбар ашиглаж байсан код compile хийгдэхгүй:
  тэдгээрийг устгана уу.
- Golden = Go reference `pades-golden-v9` (v10-ийн зурагтай 5 кейс хасагдсан; үлдсэн бүх кейс v9-тэй байт-ижил).

## 0.9.0 — 2026-10-23

### Added — харагдах гарын үсэгт гарын үсгийн / байгууллагын тамганы зураг (`appearance.signatureImage` / `stampImage`)

- `PdfImage {width, height, color, alpha (zlib), sha256}` — CA-ийн RP хариуны `pdfImage` (гарын үсгийн зураг:
  `GET /v3/person/etsi/{etsi}/signature-image`; тамга: `representations[].stampImage.pdfImage`). Зураг дүрслэлийн `/AP /N`
  form дотор зурагдана; `width = height = 0` → анхдагч хэмжээ 220×64 / 220×110 / 240×147.5. `stampImage` зөвхөн
  `claimedRole`-той. Буруу оролт (alpha-ийн zlib FDICT, DICTID 1 ч) → `REQUEST_INVALID`. `Completed.images` → бүртгэлийн
  `images`; CA одоогийн хадгалсан зурагтай таарахгүй бол 409 `IMAGE_MISMATCH`. Golden = Go reference v0.16.0
  (`pades-golden-v10`).

## 0.8.0 — 2026-10-21

### Added — `PrepareOptions.verifyPagePosition` ("last" | "first")

- `"first"` — баталгаажуулалтын (QR) хуудас баримтын 1-р хуудас болно; анхдагч `"last"` өмнөхтэй байт-ижил; бусад утга
  `REQUEST_INVALID`. `appearance.page`, `suggestPlacement`, `placement.page` оролтын PDF-ийн хуудсаар тоологдоно
  (`PAGE_SPEC.md` §8a, `PLACEMENT_SPEC.md` §1b). Golden = Go reference `pades-golden-v9` (+8 `vpfirst-*` кейс).

## 0.7.1 — 2026-10-21

### Fix — verify хуудасны docId-ийг бодит object generation-оор уншина (golden v8)

- Өмнөх eID гарын үсгийн verify хуудасны Link (`/URI https://ca.eidmongolia.mn/verify/<docId>`) generation ≠ 0 объект
  бол docId олдохгүй байсан (`page: 0` / дараагийн гарын үсэг `REQUEST_INVALID`). Одоо xref-ийн generation-оор —
  Go reference ба Kotlin-той байт-ижил (`PLACEMENT_SPEC.md` §1a «Object generations»).
- Golden = Go reference `pades-golden-v8` (+3 `*-gen1` кейс).

## 0.7.0 — 2026-10-21

### Go reference v0.14.0 (golden v7): `appearance.exact` + `suggestPlacement`

- `SignatureAppearance.exact` (анхдагч false): тамга яг page/x/y/width/height-д зурагдана, хэзээ ч шилжихгүй — иргэн
  урьдчилан харах дээр чирсэн байрлал. `placement.status` = requested | overlap (агуулга дээр) | unscanned; moved үгүй.
  Хуудаснаас гарвал `REQUEST_INVALID`. `exact = false` өмнөхтэй байт-ижил.
- `EidPades.suggestPlacement(pdf, appearance)` → `PlacementSuggestion` (page, x, y, width, height, status, pageWidth,
  pageHeight, pageCount, pages) — prepare-ийн байрлалыг гарын үсэг, сертификат, сүлжээгүйгээр (`PLACEMENT_SPEC.md` §6b).
- Golden = Go reference `pades-golden-v7` (+5 `exact-*` кейс, `expect.suggestion`).

## 0.6.0 — 2026-10-20

### Docs — README нь 0.5.0-ийн API-тай нийцэв

- Жишээ: `verifyPage`-тэй хамт `fileName` (эс бөгөөс `REQUEST_INVALID`).
- Шинэ хэсэг: харагдах гарын үсэг, тамганы байрлал (`placement.status`), `page` 0 = eID verify биш сүүлийн хуудас,
  `registration` (`priorCmsSha256`, 409 `PRIOR_MISMATCH`), бүтцийн хязгаар, цуцлагдсан гэрчилгээ → `retryable = false`.

### Бүртгэлийн medium/claimedRole шалгалт, HTTP нийт timeout

- `registration(medium:sessionId:onBehalfOf:)`: `medium` заавал биш — орхивол `sessionId` байвал phone, эс бөгөөс token (CA-ийн хос). phone + sessionId-гүй
  эсвэл token + sessionId → `REQUEST_INVALID`. Go / TS / .NET SDK-тай ижил.
- `Completed.claimedRole` нэмэгдсэн; claimedRole-той prepare-ийн бүртгэлд `onBehalfOf` хоосон бол `REQUEST_INVALID`
  (CA руу явахгүй).
- `URLSessionPadesTransport`: `timeoutIntervalForResource = 10` (Go `http.Client.Timeout`-тэй ижил).

## 0.5.0 — 2026-10-19 — Go reference v0.12.0 (golden v6): appearance page 0 нь eID verify хуудсыг алгасна

- `appearance.page` 0 / байхгүй = оролтын **eID verify хуудас биш** сүүлийн хуудас: өмнөх гарын үсгүүдийн нэмсэн verify
  хуудсууд (энэ баримтын `https://ca.eidmongolia.mn/verify/<docId>` Link-тэй хуудас) алгасагдана — хоёр дахь гарын
  үсгийн тэмдэг verify хуудсан дээр буухаа больсон. Тодорхой дугаар (1…N) хэвээр.
- Golden = Go reference `pades-golden-v6` (+5 кейс).

## 0.4.0 — 2026-10-19 — Go reference v0.11.0 (golden v5): харагдах тэмдгийн байршил (PLACEMENT_SPEC)

- Харагдах тэмдэг хуудасны агуулгатай давхцахгүй: `appearance.x/y` нь хүссэн байрлал; хуудсыг (текст, зураас, зураг,
  form XObject, annotation) скан хийж, давхцвал тогтсон дарааллаар (дээшээ 12 pt алхмаар, дараа нь эсрэг багана) эхний
  чөлөөтэй байрлал руу зөөнө. Үр дүн `placement` = `{ page, x, y, width, height, status }`, `status` ∈ `requested`
  (хүссэн газраа) · `moved` (зөөгдсөн) · `overlap` (чөлөөтэй газаргүй — хүссэн газраа агуулга дээр) · `unscanned`
  (хуудсыг скан хийж чадсангүй — хүссэн газраа). `overlap` / `unscanned` үед хэрэглэгчид мэдэгдэнэ; гарын үсэг хүчинтэй.
- Golden = Go reference `pades-golden-v5` (`placement/vectors.json` 29 vector, golden v5-ийн 6 шинэ тохиолдол).

## 0.3.0 — 2026-10-19 — Go reference v0.8.0 (golden v4): цуцлалтын нотолгоо, бүтцийн шалгалт, CA гинж, self-check, бүртгэл (BREAKING)

- `complete`: OCSP CertID = энэ гэрчилгээ + олгогч, CRL нь олгогчийнх (нэр, AKI = SKI, гарын үсэг), «good» нотолгоо
  шинэлэг (24 ц / ±5 мин). **Олгогчийн гарын үсэгтэй «revoked» (OCSP эсвэл CRL) → `LTV_UNAVAILABLE`,
  `certificateRevoked = true`, `retryable = false`** (өмнө нь revoked OCSP алгасагдаж цэвэр CRL-ээр амжилттай дуусдаг байв).
- `prepare` / `complete`: задлахаас өмнө давхарлалт > 256, ObjStm мөчлөг, `/Extends` > 64, `/Size` > 2^21 → `PDF_INVALID`
  (`complete` — `STATE_INVALID`); `/Encrypt <<` (шууд толь) → `PDF_ENCRYPTED`.
- Гинж: олгогч бүр CA (basicConstraints cA) ба keyCertSign; TSA гинжид pathLen ба EKU.
- `complete` гаралтаа шалгана (шинэ гарын үсэг = бэлдсэн, revision-оо хамарна, тоо = revIndex, /DSS) → эс бөгөөс
  `SELF_VALIDATION_FAILED`.
- Шинэ: `Completed.fileName`, `Completed.registration(...)` → `Registration` (CA `POST /pdf/signatures`-ийн бие, Go
  `pades.Registration`-тэй ижил). `priorCmsSha256` ба `priorRevisionSha256`-ийг зэрэг илгээхгүй (CA 400).
- Golden: Go `v0.8.0` (`golden/` + `golden/validate/` v4 оролт).

## 0.2.0 — 2026-10-15 — Go reference golden v3: харагдах гарын үсэг, priorRevisionSha256

- `PrepareOptions.appearance` (`SignatureAppearance`: page, x, y, width, height, lang): сонгосон хуудсанд харагдах
  widget (/F 4, /Annots-д нэмнэ), /AP /N форм XObject нь verify хуудасны фонт ба өөрийн QR
  (`https://ca.eidmongolia.mn/verify/<docId>/<revIndex>`); /Rotate-ийг content cm-ээр. Алга = үл харагдах, golden v2-той
  байт ижил. Go `core/appearance.go`-ийн 1:1 порт (APPEARANCE_SPEC.md).
- `Completed.priorRevisionSha256`: өмнөх гарын үсэг бүрийн `sha256(doc[0 : ByteRange төгсгөл])`, `priorCmsSha256`-тай
  ижил дарааллаар.
- Golden = Go reference `pades-golden-v3` (17 кейс, 5 нь харагдах).

## 0.1.0 — 2026-10-14

- Анхны нийтлэл: `GeregeEIDPades` (profile `pades-client/1`) — client-side PAdES `prepare` / `complete`,
  баталгаажуулалтын (QR) хуудас, RFC 3161 + OCSP/CRL + DSS. Golden vector = Go reference `pades-golden-v2`.
