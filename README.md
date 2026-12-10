Монгол · [English](README.en.md) · [中文](README.zh-CN.md)

# eID Mongolia — PAdES SDK (Swift)

`GeregeEIDPades` — eID Mongolia-ийн **client-side PAdES** (PDF гарын үсэг) Swift сан. PDF хэзээ ч eID сервер рүү
явахгүй: апп PDF-ийг локалд бэлдэж (`prepare`), зөвхөн 32 байт DTBS-ийг иргэний утас эсвэл USB токеноор гарын
үсэглүүлээд, гарын үсгийг PDF-д суулгана (`complete`: RFC 3161 цагийн тамга + OCSP/CRL + DSS → PAdES B-LT).

- iOS 14+ / macOS 13+ (Mac App Store sandbox-д ажиллана)
- Гуравдагч хамааралгүй — CryptoKit, Security.framework, системийн zlib
- Профайл `pades-client/1` — Go reference ([`eid-mongolia-sdk-go`](https://github.com/gerege-systems/eid-mongolia-sdk-go)
  `pades`)-тэй **байт-ижил** гаралт (golden vector-оор CI-д шалгагдана)
- Android хувилбар: [`eid-mongolia-sdk-android`](https://github.com/gerege-systems/eid-mongolia-sdk-android) — API 1:1

## Суулгах (Swift Package Manager)

```swift
// Package.swift
dependencies: [
    .package(url: "https://github.com/gerege-systems/eid-mongolia-sdk-swift.git", from: "0.13.0")
],
targets: [
    .target(name: "App", dependencies: [
        .product(name: "GeregeEIDPades", package: "eid-mongolia-sdk-swift")
    ])
]
```

Хувилбар: хамгийн сүүлийн tag-ийг ашиглана ([releases](https://github.com/gerege-systems/eid-mongolia-sdk-swift/tags)).

Xcode: **File → Add Package Dependencies…** → `https://github.com/gerege-systems/eid-mongolia-sdk-swift.git`.

## Хэрэглээ

```swift
import GeregeEIDPades

// 1) Сүлжээгүй: PDF-ийг бэлдэж DTBS гаргана
// verifyPage: true бол fileName заавал (эс бөгөөс REQUEST_INVALID); эхний eID гарын үсгийг CA зөвхөн хуудастай бүртгэнэ
let prepared = try EidPades.prepare(pdf: pdf, options: .init(signerCert: signCertDER, verifyPage: true,
                                                             fileName: "Гэрээ №1.pdf"))
// prepared.state-ийг хадгалж болно; prepared.dtbs-ийг (32 байт) утас/токеноор гарын үсэглүүлнэ

// 2) TSA + OCSP/CRL + DSS
let done = try await EidPades.complete(state: prepared.state, signature: sig)
// done.pdf, done.cms, done.docId, done.outSha256, done.inSha256, done.hasPage, done.pageSha256,
// done.revIndex, done.sigRevSha256, done.priorCmsSha256, done.priorRevisionSha256, done.signerCert, done.fileName,
// done.claimedRole
let body = try JSONEncoder().encode(done.registration(medium: .phone, sessionId: sessionID))
// medium-ийг орхивол sessionId-аас: байвал .phone, үгүй бол .token (CA-ийн хос). .phone + sessionId-гүй,
// .token + sessionId, эсвэл claimedRole-той prepare + onBehalfOf-гүй → REQUEST_INVALID (CA руу явахгүй).
// → RP backend нь body-г eID-д ЯГ ХЭВЭЭР бүртгэнэ (POST /pdf/signatures)
```

- `prepare`: урьдчилсан шалгуур (шифрлэлт, DocMDP P=1, өмнөх гарын үсэг, ≤ 16), эхний eID гарын үсэгт
  `verifyPage: true` бол баталгаажуулалтын (QR) хуудас (`lang`: `mn` анхдагч / `en`; NotoSans subset фонт, OFL —
  `Sources/GeregeEIDPades/Resources/fonts/OFL.txt`), гарын үсгийн revision, signedAttrs (+ `claimedRole`) → DTBS.
  `verifyPagePosition: "first"` (0.8.0+) — хуудас баримтын 1-р хуудас болно (анхдагч `"last"`); `appearance.page`,
  `suggestPlacement`, `placement.page` оролтын PDF-ийн хуудсаар тоологдоно (`PAGE_SPEC.md` §8a, `PLACEMENT_SPEC.md` §1b).
- `complete`: иргэний гарын үсгийг DTBS дээр шалгана (RSA PKCS#1 v1.5, ECDSA) → RFC 3161 → CMS → embed →
  OCSP/CRL → DSS revision.
- **Харагдах гарын үсэг** (сонголттой, Go `APPEARANCE_SPEC.md`): `PrepareOptions.appearance = .init(page: 0, x: 36, y: 36,
  width: 220, height: 64)` — pt, хуудасны харагдах (`/Rotate`-ийн дараах) зүүн доод булангаас; `page` 0 = оролтын eID
  verify хуудас **биш** сүүлийн хуудас (өмнөх гарын үсгүүдийн verify хуудсыг алгасна; `PLACEMENT_SPEC.md` §1a),
  1… тодорхой дугаар хэвээр. Өндөр ≥ 45 pt; хуудаснаас гарах, бичвэр багтахгүй бол `REQUEST_INVALID`. nil = үл харагдах.
- **Тамганы байрлал** (Go `PLACEMENT_SPEC.md`): `x/y` нь хүссэн байрлал — хуудасны агуулгатай (4 pt зайтай) давхцвал
  эхний чөлөөт байрлал руу шилжинэ (толин багана ижил өндөрт → хүссэн баганаар 12 pt-ээр дээш → толин баганаар дээш).
  `prepared.placement` (`page`, `x`, `y`, `width`, `height` — pt; `status`: `.requested` | `.moved` | `.overlap` — чөлөөт
  газар алга, хүссэн байрлалд | `.unscanned` — хуудсыг хязгаарт уншиж чадсангүй, хүссэн байрлалд). `.overlap` /
  `.unscanned`-ийг хэрэглэгчид мэдэгдэх нь зүйтэй — гарын үсэг аль ч тохиолдолд хүчинтэй.
- **Иргэн өөрөө байрлуулах** (`PLACEMENT_SPEC.md` §6a/§6b): `EidPades.suggestPlacement(pdf:appearance:)` — гарын үсэг,
  сертификат, сүлжээгүйгээр `prepare`-ийн байрлалын алгоритмыг ажиллуулна → `PlacementSuggestion` (`page`, `x`, `y`,
  `width`, `height`, `status` = ижил оролтод `prepared.placement`; `pageWidth`, `pageHeight`, `pageCount`, `pages[]`
  (хуудас бүрийн харагдах хэмжээ, pt; уншигдахгүй бол 0×0)). UI урьдчилан харахад анхдагч байрлалыг үзүүлж, иргэн
  чирсэн байрлалыг `SignatureAppearance(…, exact: true)`-аар өгнө: тамга яг тэнд зурагдана, хэзээ ч шилжихгүй
  (`status`: `.requested` эсвэл агуулга дээр бол `.overlap`, `.unscanned`; `.moved` хэзээ ч үгүй); хуудаснаас гарвал
  `REQUEST_INVALID`. Дэлгэцийн (зүүн дээд, `s` px/pt) ↔ appearance: `left = x·s`, `top = (pageHeight − y − height)·s`;
  буцаад `x = left/s`, `y = pageHeight − top/s − height`. `exact: false` (анхдагч) өмнөхтэй байт-ижил.
- `registration(medium:sessionId:onBehalfOf:)` — өмнөх гарын үсгүүдийг зөвхөн `priorCmsSha256`-аар (хоёр жагсаалтыг
  зэрэг илгээвэл CA 400). 409 `PRIOR_MISMATCH` бол `priorSignatures`-ийн тохирохыг `priorRevisionSha256` руу шилжүүлж
  дахин илгээнэ (CA угсарсан, горим A). revIndex 1 хуудасгүй, `fileName`-гүй, `medium` ↔ `sessionId` зөрчилтэй (phone-д sessionId заавал, token-д
  алга; `medium` орхивол sessionId-аас), эсвэл `claimedRole`-той prepare-д `onBehalfOf` (NTRMN-…) хоосон бол `REQUEST_INVALID`.
- **Байгууллагын цахим тамга (e-Seal), QR-тэй** (Go `pades.SealPDF`, TS `sealPdf({qr:true})`, `docs/PADES_CLIENT_SIDE.md`
  §4.5): `EidPades.sealPdf(pdf:certificate:options:seal:)` — prepare → `seal(dtbs, reservation)` → complete. SDK CA руу
  хандахгүй: `seal` callback-ийг интегратор өгнө, түүний RP backend CA `POST /seal/{orgEtsi}`-ээр тамгалуулж гарын үсгийг
  буцаана. `SealOptions.qr = true` бол дардсанд QR (`/verify/<docId>/<revIndex>`, APPEARANCE_SPEC §6.5) зурагдаж callback
  `SealReservation(docId, revIndex)` авна — backend үүнийг тамгалах хүсэлттэй хамт илгээж байрлалыг нөөцөлнө (24 ц), дараа нь
  `done.sealRegistration`-ийг (`JSONEncoder`) `POST /seal/{orgEtsi}/registrations` руу 7 хоногийн дотор заавал илгээнэ.
  QR зөвхөн verify хуудасгүй баримтад; `qr` + `invisible` эсвэл docId-гүй гарын үсэгтэй баримт → `REQUEST_INVALID`; e-Seal биш
  гэрчилгээ → `SIGNER_INVALID`. Автомат дардас (220×64 pt, баруун доод) багтахгүй бол үл харагдах тамга, нөөцгүй
  (`reservation` nil). `Completed.toSealRegistration()` — тамганы бүртгэлийн бие (`docID, revIndex, cms, fileName?,
  inSha256, sigRevSha256, outSha256, priorCmsSha256?`; medium/sessionID/onBehalfOf/signerEtsi/pageSha256 БАЙХГҮЙ).
- Бүтцийн шалгалт (Go `PRECHECKS.md` #2a/#2b): давхарлалт > 256, ObjStm мөчлөг, `/Extends` > 64, `/Size` > 2^21 →
  `PDF_INVALID` (`complete`-д — `STATE_INVALID`).
- `CompleteOptions.transport` — өөрийн HTTP (proxy, sandbox); анхдагч нь URLSession (10 с нийт deadline, redirect-гүй, ≤ 4 MiB).
- Алдаа: `EidPadesError.code` — бүх SDK-д ижил тогтвортой код (`PDF_INVALID`, `PDF_ENCRYPTED`, `PDF_LOCKED`,
  `PDF_FOREIGN_SIGNATURE`, `SIGNATURE_INVALID`, `TSA_UNAVAILABLE`, `LTV_UNAVAILABLE`, `STATE_INVALID`, …).
  `retryable` — TSA/LTV түр алдаа (ижил state-ээр дахин); `certificateRevoked` — гинжийн гэрчилгээ олгогчийн гарын
  үсэгтэй OCSP/CRL-ээр цуцлагдсан (`LTV_UNAVAILABLE`, эцсийн — `retryable = false`).
- Бүрэн validator энэ санд байхгүй — шалгалтыг backend-д Go SDK-ээр хийнэ.

Интеграцийн баримт: <https://developer.eidmongolia.mn>.

## Conformance

`Tests/GeregeEIDPadesTests/golden/` — Go reference-ийн golden vector (оролтын PDF, **зөвхөн тестийн** PKI гэрчилгээ,
тогтмол TSA/OCSP/CRL хариу); хувийн түлхүүр хасагдсан. Эх tag нь `golden/SOURCE`-д.

```sh
scripts/sync-pades-golden.sh --check   # vendored = Go репогийн tag
swift test
```

## Эх сурвалж ба хувь нэмэр

Энэ репо нь eID Mongolia-ийн дотоод репоны **толин хуулбар** (`sync from ca <sha>` commit-ууд). Алдаа, санал бол
GitHub Issues-д бичнэ үү; PR-ийг дотоод репод шилжүүлж оруулна.

## License

MIT — [LICENSE](LICENSE). Фонт: SIL Open Font License 1.1 (`Sources/GeregeEIDPades/Resources/fonts/OFL.txt`).

English: [README.en.md](README.en.md) · 中文: [README.zh-CN.md](README.zh-CN.md)
