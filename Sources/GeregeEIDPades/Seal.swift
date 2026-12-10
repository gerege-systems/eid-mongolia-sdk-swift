import Foundation

// Organisation e-Seal writer (Go `pades.SealPDF` / `pades.SealRegistration`, TS `sealPdf` / `sealRegistration`,
// docs/PADES_CLIENT_SIDE.md §4.5, APPEARANCE_SPEC.md §6). Offline: the SDK never calls the CA. The integrator's `seal`
// callback gets the DTBS to its RP backend, which calls CA `POST /seal/{orgEtsi}` (with the reservation when given) and
// returns the signature; the backend later posts `Completed.sealRegistration` to `POST /seal/{orgEtsi}/registrations`.
extension EidPades {
    /// Automatic seal stamp size and margin, pt (Go `SealStampWidth/Height/Margin`, APPEARANCE_SPEC.md §6.4).
    public static let sealStampWidth: Double = 220
    public static let sealStampHeight: Double = 64
    public static let sealStampMargin: Double = 36

    /// `sealPdf` options (Go `pades.SealOptions`). No verification page is added (a seal registration creates a document
    /// without one — CA V158). By default the stamp is VISIBLE: the organisation seal stamp on the last page that is not
    /// an eID verify page, bottom-right, moved to free space when it overlaps content (PLACEMENT_SPEC.md).
    public struct SealOptions: Sendable {
        /// /Reason (≤ 127 UTF-16 units).
        public var reason: String?
        /// /Name; nil → the certificate CN (organisation name).
        public var signerName: String?
        /// /M; nil → now.
        public var signingTime: Date?
        /// Issuer chain DER (05, 03, 02); nil → from the embedded eID chain.
        public var chain: [Data]?
        /// TSA / OCSP / CRL (as `complete`). The RFC 3161 timestamp is mandatory: TSA down → TSA_UNAVAILABLE.
        public var complete: CompleteOptions
        /// Stamp position (same values as a citizen visible signature); invalid → REQUEST_INVALID. nil → automatic
        /// (APPEARANCE_SPEC.md §6.4): bottom-right of the last (non-verify) page, ≤ `sealStampWidth` × `sealStampHeight`,
        /// not exact; when the automatic stamp does not fit, an invisible seal (`Completed.placement` nil). Ignored with
        /// `invisible`.
        public var appearance: SignatureAppearance?
        /// No stamp.
        public var invisible: Bool
        /// Draw the seal stamp WITH the QR (APPEARANCE_SPEC.md §6.5, golden v13): QR = `/verify/<docId>/<revIndex>`. The
        /// `seal` callback then receives a `SealReservation` and the RP backend MUST reserve it at seal time (CA
        /// `POST /seal/{orgEtsi}` with docID/revIndex — the reservation protects that position for 24 h), and MUST post
        /// `Completed.sealRegistration` within 7 days — the QR promises a registered document. Only for a document without
        /// a verification page. With `invisible` → REQUEST_INVALID. When the automatic stamp does not fit the page (the QR
        /// stamp needs ≥ 45 pt height) the seal falls back to invisible and nothing is reserved. false (default) = the
        /// QR-less stamp (§6.2), byte-identical to golden v12.
        public var qr: Bool
        /// Document UUID (lower case; APPEARANCE_SPEC.md §6.6): unsigned document → this, else random; signed document →
        /// the docId of its verify page / QR seal stamp (a different one → REQUEST_INVALID), else this — empty then gives
        /// `Completed.docId` "" and no `sealRegistration` (with `qr` → REQUEST_INVALID).
        public var docId: String?
        /// Name in the CA registry (/verify; optional, NFC, ≤ 120 characters, else REQUEST_INVALID). Not written to the PDF.
        public var fileName: String?

        public init(reason: String? = nil, signerName: String? = nil, signingTime: Date? = nil, chain: [Data]? = nil,
                    complete: CompleteOptions = CompleteOptions(), appearance: SignatureAppearance? = nil,
                    invisible: Bool = false, qr: Bool = false, docId: String? = nil, fileName: String? = nil) {
            self.reason = reason
            self.signerName = signerName
            self.signingTime = signingTime
            self.chain = chain
            self.complete = complete
            self.appearance = appearance
            self.invisible = invisible
            self.qr = qr
            self.docId = docId
            self.fileName = fileName
        }
    }

    /// The position a QR seal stamp promises (Go `SealForDocument(docID, revIndex)`, TS `sealForDocument`): the RP backend
    /// sends it with the DTBS to CA `POST /seal/{orgEtsi}` so the CA reserves `/verify/<docId>/<revIndex>` (24 h) and
    /// later checks the registration against it (409 SEAL_DOC_MISMATCH).
    public struct SealReservation: Sendable, Equatable {
        public let docId: String
        public let revIndex: Int
    }

    /// Signs the 32-byte DTBS (SHA-256) with the organisation's e-Seal key via the RP backend (CA `POST /seal/{orgEtsi}`)
    /// and returns the signature (RSA PKCS#1 v1.5, ECDSA r‖s or DER). `reservation` non-nil = a QR stamp was drawn: the
    /// backend must reserve it with the seal request; nil = a plain seal request.
    public typealias SealSigner = @Sendable (_ dtbs: Data, _ reservation: SealReservation?) async throws -> Data

    /// Seals `pdf` with an organisation e-Seal (Go `pades.SealPDF`, TS `sealPdf`): prepare → `seal(dtbs, reservation)`
    /// → complete (TSA + OCSP/CRL + DSS + self-check) → PAdES-BASELINE-LT. The PDF never leaves the device — only the
    /// DTBS. `certificate` = the organisation's e-Seal certificate DER (CA `GET /seal/certificate/{orgEtsi}`); a signature
    /// from another key fails as SIGNATURE_INVALID. The result carries `placement` and, when it has a docId,
    /// `sealRegistration` (the `POST /seal/{orgEtsi}/registrations` body — mandatory with `qr`, within 7 days).
    ///
    /// Errors: `EidPadesError` (SIGNER_INVALID — not an e-Seal certificate; REQUEST_INVALID — qr+invisible, qr without a
    /// docId, bad fileName; prepare/complete codes), or whatever `seal` throws, unchanged.
    public static func sealPdf(pdf: Data, certificate: Data, options o: SealOptions = SealOptions(),
                               seal: SealSigner) async throws -> Completed {
        if o.qr && o.invisible {
            throw EidPadesError(code: .requestInvalid, message: "qr and invisible cannot be combined")
        }
        var fileName: String?
        if let f = o.fileName, !f.isEmpty {
            guard let name = cleanFileName(f) else {
                throw EidPadesError(code: .requestInvalid, message: "fileName ≤ 120 characters")
            }
            fileName = name
        }
        guard X509Cert.isSealCertificate(der: [UInt8](certificate)) else {
            throw EidPadesError(code: .signerInvalid, message: "not an e-Seal certificate (keyUsage must be nonRepudiation only)")
        }
        var po = PrepareOptions(signerCert: certificate, chain: o.chain, signerName: o.signerName, reason: o.reason,
                                signingTime: o.signingTime, docId: o.docId, fileName: fileName)
        po.sealQR = o.qr
        var auto = false
        if !o.invisible {
            po.appearance = o.appearance ?? defaultSealAppearance(pdf)
            auto = o.appearance == nil && po.appearance != nil
        }
        let p: Prepared
        do {
            p = try prepare(pdf: pdf, options: po)
        } catch let e as EidPadesError where auto && (e.code == .requestInvalid || e.code == .pdfTooLarge) {
            // The automatic stamp does not fit the page (text, box) or its fonts push the output over the size limit —
            // the caller asked for nothing, so the invisible seal is the fallback (APPEARANCE_SPEC.md §6.4).
            po.appearance = nil
            p = try prepare(pdf: pdf, options: po)
        }
        if o.qr && p.docId.isEmpty {
            // A signed input with no verify page and no marked seal stamp, and no docId given (§6.6 step 4).
            throw EidPadesError(code: .requestInvalid, message: "a QR seal needs a docId (SealOptions.docId)")
        }
        var reservation: SealReservation?
        if o.qr && po.appearance != nil {
            let st: State
            do { st = try State.decode([UInt8](p.state)) } catch {
                throw EidPadesError(code: .stateInvalid, message: "state: \(error)")
            }
            reservation = SealReservation(docId: p.docId, revIndex: st.revIndex)
        }
        let signature = try await seal(p.dtbs, reservation)
        var res = try await complete(state: p.state, signature: signature, options: o.complete)
        res.placement = p.placement
        if !res.docId.isEmpty { res.sealRegistration = try res.toSealRegistration() }
        return res
    }

    /// Go `defaultSealAppearance` (APPEARANCE_SPEC.md §6.4): the page is resolved ONCE (suggestPlacement page 0) and
    /// passed explicitly; bottom-right corner fitted to that page's visible size. nil → invisible seal.
    static func defaultSealAppearance(_ pdf: Data) -> SignatureAppearance? {
        guard let s = try? suggestPlacement(pdf: pdf, appearance: SignatureAppearance(x: 0, y: 0, width: 1, height: 1)) else {
            return nil
        }
        let gap = 4.0
        let w = min(sealStampWidth, s.pageWidth - 2 * gap), h = min(sealStampHeight, s.pageHeight - 2 * gap)
        guard w > 0, h > 0 else { return nil }
        return SignatureAppearance(page: s.page, x: s.pageWidth - w - min(sealStampMargin, (s.pageWidth - w) / 2),
                                   y: min(sealStampMargin, (s.pageHeight - h) / 2), width: w, height: h)
    }

    /// Body of CA `POST /seal/{orgEtsi}/registrations` (CA `dto.SealRegisterRequest`, Go `eid.SealRegistration`, TS
    /// `PadesSealRegistration`) — encode with `JSONEncoder` and post it from the RP backend as is. Unlike `Registration`
    /// it has NO medium, sessionID, onBehalfOf, signerEtsi or pageSha256 (the CA rejects unknown fields with 400).
    public struct SealRegistration: Encodable, Sendable, Equatable {
        public var docID: String
        public var revIndex: Int
        /// CMS DER, standard base64.
        public var cms: String
        /// Optional (omitted when nil).
        public var fileName: String?
        public var inSha256: String
        public var sigRevSha256: String
        public var outSha256: String
        /// Prior signatures by CMS hash (default); omitted when empty.
        public var priorCmsSha256: [String]?
        /// Prior CA-assembled (mode A) signatures by revision hash. nil by default; on 409 `PRIOR_MISMATCH` move the
        /// matching `priorSignatures` entries from `priorCmsSha256` to here (Go `RegisterSealedPDF` does it itself).
        public var priorRevisionSha256: [String]?
        /// SDK-only (never encoded): every prior signature's CMS and revision hash, document order.
        public var priorSignatures: [PriorSignature] = []

        enum CodingKeys: String, CodingKey {
            case docID, revIndex, cms, fileName, inSha256, sigRevSha256, outSha256, priorCmsSha256, priorRevisionSha256
        }
    }
}

extension EidPades.Completed {
    /// The CA seal registration body for this e-Seal signature (Go `pades.SealRegistration`); `sealPdf` already sets
    /// `sealRegistration`. Same hash definitions as `registration`; the CA matches SHA-256(signedAttrs) of the CMS against
    /// the sealed digest (`Prepared.dtbs`).
    /// - Throws: `REQUEST_INVALID` — empty docId, or the signer is not an e-Seal certificate (citizen → `registration`).
    public func toSealRegistration() throws -> EidPades.SealRegistration {
        guard !docId.isEmpty else {
            throw EidPadesError(code: .requestInvalid, message: "docId empty — pass SealOptions.docId for a signed document")
        }
        guard X509Cert.isSealCertificate(der: [UInt8](signerCert)) else {
            throw EidPadesError(code: .requestInvalid, message: "signer is not an e-Seal — use registration() for a citizen signature")
        }
        var r = EidPades.SealRegistration(docID: docId, revIndex: revIndex, cms: cms.base64EncodedString(),
                                          fileName: fileName?.nilIfEmpty, inSha256: inSha256, sigRevSha256: sigRevSha256,
                                          outSha256: outSha256)
        if !priorCmsSha256.isEmpty {
            r.priorCmsSha256 = priorCmsSha256
            if priorRevisionSha256.count == priorCmsSha256.count {
                r.priorSignatures = zip(priorCmsSha256, priorRevisionSha256).map {
                    EidPades.PriorSignature(cmsSha256: $0, revisionSha256: $1)
                }
            }
        }
        return r
    }
}
