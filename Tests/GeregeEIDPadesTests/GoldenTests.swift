// Conformance: the Go reference golden vectors (golden/, vendored by scripts/sync-pades-golden.sh) through the
// native Swift prepare/complete — dtbs, digest, prepared PDF, CMS and the FULL output bytes (sha256) must match.
// complete runs offline: HTTP from golden/http (key "METHOD URL sha256(body)[:8]"), clock = manifest.now,
// TSA nonce = Go seededReader (SHA-256 chain over "golden-nonce:<case>"), citizen signature = expect.signature.
import CryptoKit
import Foundation
import XCTest
@testable import GeregeEIDPades

final class GoldenTests: XCTestCase {
    struct Manifest: Decodable {
        var profile: String
        var signingTime: Date
        var now: Date
        var http: [String: String]
        var cases: [Case]
    }

    struct Case: Decodable {
        struct Appearance: Decodable {
            var page: Int?
            var x: Double
            var y: Double
            var width: Double
            var height: Double
            var lang: String?
            var exact: Bool?
        }
        struct Prep: Decodable {
            var appearance: Appearance?
            var docId: String?
            var verifyPage: Bool?
            var verifyPagePosition: String?
            var fileName: String?
            var lang: String?
            var reason: String?
            var claimedRole: String?
        }
        struct Expect: Decodable {
            var error: String?
            var signature: String?
            var signedAttrs: String?
            var inputSha256: String?
            var docId: String?
            var digest: String?
            var dtbs: String?
            var preparedSha256: String?
            var byteRange: [Int]?
            var outSha256: String?
            var revIndex: Int?
            var hasPage: Bool?
            var pageSha256: String?
            var cmsSha256: String?
            var sigRevSha256: String?
            var priorCmsSha256: [String]?
            var placement: Placement?
            /// PLACEMENT_SPEC.md §6b (golden v7): `suggestPlacement(input, appearance)` on every visible case.
            var suggestion: Suggestion?
            var suggestionError: String?
        }
        /// Go `pades.Suggestion`.
        struct Suggestion: Decodable {
            struct Size: Decodable { var width, height: Double }
            var page: Int
            var x, y, width, height: Double
            var status: String
            var pageWidth, pageHeight: Double
            var pageCount: Int
            var pages: [Size]
        }
        /// Go `pades.Placement` (PLACEMENT_SPEC.md) — every visible case has one.
        struct Placement: Decodable {
            var page: Int
            var x, y, width, height: Double
            var status: String
        }
        var name: String
        var input: String
        /// golden v12: "seal" = pki/seal.pem (e-Seal certificate → seal stamp, APPEARANCE_SPEC.md §6); absent = citizen.
        var signer: String?
        /// golden v13: the e-Seal stamp WITH the QR (APPEARANCE_SPEC.md §6.5) — the internal `PrepareOptions.sealQR`.
        var sealQr: Bool?
        var prepare: Prep
        var expect: Expect
    }

    static let dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("golden")

    func file(_ rel: String) throws -> [UInt8] { [UInt8](try Data(contentsOf: Self.dir.appendingPathComponent(rel))) }

    func certDER(_ name: String) throws -> Data {
        let pem = String(decoding: try file("pki/\(name).pem"), as: UTF8.self)
        guard let r = pem.range(of: "-----BEGIN CERTIFICATE-----"), let e = pem.range(of: "-----END CERTIFICATE-----"),
              let d = Data(base64Encoded: pem[r.upperBound..<e.lowerBound].split(whereSeparator: \.isNewline).joined()) else {
            throw XCTSkip("pki/\(name).pem")
        }
        return d
    }

    func manifest() throws -> Manifest {
        guard FileManager.default.fileExists(atPath: Self.dir.appendingPathComponent("manifest.json").path) else {
            throw XCTSkip("golden/ not vendored — scripts/sync-pades-golden.sh <ref>")
        }
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return try d.decode(Manifest.self, from: Data(try file("manifest.json")))
    }

    /// Replays golden/http.
    struct Replay: EidPadesTransport {
        let m: [String: String]
        let dir: URL
        func send(method: String, url: URL, contentType: String?, body: Data?) async throws -> Data {
            let h = Array(SHA256.hash(data: body ?? Data())).prefix(8).map { String(format: "%02x", $0) }.joined()
            let key = "\(method) \(url.absoluteString) \(h)"
            guard let f = m[key] else { throw DERError("no fixture for \(key)") }
            return try Data(contentsOf: dir.appendingPathComponent(f))
        }
    }

    /// Go golden_test seededReader: the first 8 bytes of SHA-256(seed ‖ 0x00).
    static func nonce(_ caseName: String) -> [UInt8] {
        Array(Array(SHA256.hash(data: Array("golden-nonce:\(caseName)".utf8) + [0])).prefix(8))
    }

    static func unhex(_ s: String) -> Data {
        var out = Data()
        var it = s.makeIterator()
        while let a = it.next(), let b = it.next() { out.append(UInt8(String([a, b]), radix: 16)!) }
        return out
    }

    func testVersion() throws {
        XCTAssertEqual(EidPades.version, try manifest().profile)
    }

    func testGoldenVectors() async throws {
        let m = try manifest()
        let chain = [try certDER("04"), try certDER("03"), try certDER("02")]
        let root = try certDER("root")
        let citizen = try certDER("citizen")
        let sealCert = try certDER("seal")
        var outputs: [String: Data] = [:]
        var full = 0, skipped: [String] = [], sealed: [String] = [], sealPdfChecked = 0
        for c in m.cases {
            let signerCert = c.signer == "seal" ? sealCert : citizen
            let input: Data
            if c.input.hasPrefix("case:") {
                guard let prev = outputs[String(c.input.dropFirst(5))] else { skipped.append(c.name); continue }
                input = prev
            } else {
                input = Data(try file(c.input))
            }
            if let want = c.expect.inputSha256 { XCTAssertEqual(Crypto.hex(Crypto.sha256([UInt8](input))), want, c.name) }
            var o = EidPades.PrepareOptions(
                signerCert: signerCert, chain: chain, reason: c.prepare.reason, claimedRole: c.prepare.claimedRole,
                signingTime: m.signingTime, docId: c.prepare.docId, verifyPage: c.prepare.verifyPage ?? false,
                fileName: c.prepare.fileName, lang: c.prepare.lang,
                appearance: c.prepare.appearance.map {
                    EidPades.SignatureAppearance(page: $0.page ?? 0, x: $0.x, y: $0.y, width: $0.width, height: $0.height,
                                                 lang: $0.lang, exact: $0.exact ?? false)
                }, verifyPagePosition: c.prepare.verifyPagePosition)
            o.sealQR = c.sealQr ?? false
            // suggestPlacement (PLACEMENT_SPEC §6b) field-for-field, before prepare (Go golden_test order).
            var suggestion: EidPades.PlacementSuggestion?
            if let a = o.appearance {
                do {
                    let s = try EidPades.suggestPlacement(pdf: input, appearance: a)
                    suggestion = s
                    XCTAssertNil(c.expect.suggestionError, "\(c.name): suggestPlacement succeeded, Go failed")
                    if let want = c.expect.suggestion {
                        XCTAssertEqual(s.page, want.page, "\(c.name) suggestion page")
                        XCTAssertEqual([s.x, s.y, s.width, s.height, s.pageWidth, s.pageHeight],
                                       [want.x, want.y, want.width, want.height, want.pageWidth, want.pageHeight], "\(c.name) suggestion")
                        XCTAssertEqual(s.status.rawValue, want.status, "\(c.name) suggestion status")
                        XCTAssertEqual(s.pageCount, want.pageCount, "\(c.name) suggestion pageCount")
                        XCTAssertEqual(s.pages.map { [$0.width, $0.height] }, want.pages.map { [$0.width, $0.height] }, "\(c.name) suggestion pages")
                    } else {
                        XCTFail("\(c.name): visible case without expect.suggestion")
                    }
                } catch let e as EidPadesError {
                    XCTAssertEqual(e.code.rawValue, c.expect.suggestionError, "\(c.name) suggestPlacement: \(e.message)")
                }
            }
            let p: EidPades.Prepared
            do {
                p = try EidPades.prepare(pdf: input, options: o)
            } catch let e as EidPadesError {
                XCTAssertEqual(e.code.rawValue, c.expect.error, "\(c.name): \(e.message)")
                continue
            }
            XCTAssertNil(c.expect.error, "\(c.name): prepare succeeded, Go failed with \(c.expect.error ?? "")")
            XCTAssertEqual(Crypto.hex([UInt8](p.digest)), c.expect.digest, "\(c.name) digest")
            XCTAssertEqual(Crypto.hex([UInt8](p.dtbs)), c.expect.dtbs, "\(c.name) dtbs")
            XCTAssertEqual(p.docId, c.expect.docId ?? "", "\(c.name) docId")
            let st = try State.decode([UInt8](p.state))
            if let want = c.expect.signedAttrs { XCTAssertEqual(Crypto.hex(st.signedAttrs), want, "\(c.name) signedAttrs") }
            XCTAssertEqual(st.preparedSha256, c.expect.preparedSha256, "\(c.name) prepared PDF")
            XCTAssertEqual(st.byteRange, c.expect.byteRange, "\(c.name) byteRange")
            XCTAssertEqual(p.placement.map { [Double($0.page), $0.x, $0.y, $0.width, $0.height] },
                           c.expect.placement.map { [Double($0.page), $0.x, $0.y, $0.width, $0.height] }, "\(c.name) placement")
            XCTAssertEqual(p.placement?.status.rawValue, c.expect.placement?.status, "\(c.name) placement status")
            // suggestion ⊇ placement, except page0-two-verify (unsigned input: suggestPlacement has no docId, §6b).
            if let s = suggestion, c.name != "page0-two-verify" {
                XCTAssertEqual(p.placement, EidPades.Placement(page: s.page, x: s.x, y: s.y, width: s.width, height: s.height,
                                                               status: s.status), "\(c.name) suggestion ≠ placement")
            }
            if o.appearance != nil { XCTAssertNotNil(suggestion, "\(c.name): prepare ok, suggestPlacement failed") }
            guard let sigHex = c.expect.signature else { throw XCTSkip("manifest without expect.signature") }

            var co = EidPades.CompleteOptions(tsaUrl: "http://tsa.pki.test/", roots: [root],
                                              transport: Replay(m: m.http, dir: Self.dir))
            let now = m.now
            co.now = { now }
            co.sleep = { _ in }
            let n = Self.nonce(c.name)
            co.nonce = { n }
            do {
                let done = try await EidPades.complete(state: p.state, signature: Self.unhex(sigHex), options: co)
                XCTAssertNil(c.expect.error, c.name)
                XCTAssertEqual(Crypto.hex(Crypto.sha256([UInt8](done.cms))), c.expect.cmsSha256, "\(c.name) CMS")
                XCTAssertEqual(done.outSha256, c.expect.outSha256, "\(c.name) output")
                XCTAssertEqual(Crypto.hex(Crypto.sha256([UInt8](done.pdf))), done.outSha256)
                XCTAssertEqual(done.hasPage, c.expect.hasPage ?? false, c.name)
                XCTAssertEqual(done.pageSha256, c.expect.pageSha256, c.name)
                XCTAssertEqual(done.docId, c.expect.docId ?? "", c.name)
                XCTAssertEqual(st.revIndex, c.expect.revIndex, c.name)
                XCTAssertEqual(done.revIndex, c.expect.revIndex, c.name)
                XCTAssertEqual(done.sigRevSha256, c.expect.sigRevSha256, "\(c.name) sigRev")
                XCTAssertEqual(done.priorCmsSha256, c.expect.priorCmsSha256 ?? [], "\(c.name) priorCms")
                // Prior signatures' revisions = each earlier case's own sigRevSha256 (CA mode A `sig_rev_sha256`), in
                // document order along the `case:` chain (golden v5 `quartz-pdf13-visible-third` has two).
                func revisions(_ input: String) -> [String] {
                    guard input.hasPrefix("case:"), let prev = m.cases.first(where: { $0.name == String(input.dropFirst(5)) }) else { return [] }
                    return revisions(prev.input) + [prev.expect.sigRevSha256 ?? ""]
                }
                XCTAssertEqual(done.priorRevisionSha256, revisions(c.input), "\(c.name) priorRevision")
                XCTAssertEqual(done.signerCert, signerCert, c.name)
                try checkRegistration(done, c)
                if c.signer == "seal" {
                    try await checkSealPdf(input, c, certificate: signerCert, chain: chain, signingTime: m.signingTime,
                                           complete: co, want: done)
                    sealPdfChecked += 1
                } else {
                    XCTAssertThrowsError(try done.toSealRegistration(), "\(c.name): citizen signature has no seal body")
                }
                outputs[c.name] = done.pdf
                full += 1
                if c.signer == "seal" { sealed.append(c.name) }
            } catch let e as EidPadesError {
                XCTAssertEqual(e.code.rawValue, c.expect.error, "\(c.name): \(e.message)")
            }
        }
        print("golden: \(full) full prepare+complete byte-identical (visible: \(m.cases.filter { $0.prepare.appearance != nil }.count)); skipped: \(skipped)")
        XCTAssertGreaterThanOrEqual(m.cases.filter { $0.prepare.appearance != nil }.count, 11)
        XCTAssertEqual(m.cases.filter { $0.prepare.appearance != nil && $0.expect.error == nil }.count,
                       m.cases.filter { $0.expect.placement != nil }.count)
        XCTAssertEqual(m.cases.filter { $0.prepare.appearance != nil }.count,
                       m.cases.filter { $0.expect.suggestion != nil || $0.expect.suggestionError != nil }.count)
        XCTAssertGreaterThanOrEqual(m.cases.filter { $0.prepare.appearance?.exact == true }.count, 5)
        XCTAssertEqual(full, m.cases.filter { $0.expect.error == nil }.count, "every non-error case must complete byte-identically")
        XCTAssertTrue(skipped.isEmpty)
        // golden v12/v13 (APPEARANCE_SPEC.md §6): the QR-less and the QR seal-stamp cases completed byte-identically.
        XCTAssertEqual(sealed, ["seal-visible", "seal-visible-en", "seal-visible-third", "seal-qr-visible", "seal-qr-visible-en",
                                "seal-qr-rotated90", "citizen-then-seal-qr", "seal-qr-then-seal-qr"])
        XCTAssertEqual(sealPdfChecked, sealed.count, "public sealPdf replayed every seal case")

        // Visible on a signed document without a verify page (no docId): the citizen stamp needs the verify URL →
        // REQUEST_INVALID; the seal stamp has no URL → prepared (Go visibleSpec).
        let noPage = try XCTUnwrap(outputs["quartz-pdf13-nopage"], "quartz-pdf13-nopage output")
        let vis = EidPades.SignatureAppearance(x: 36, y: 36, width: 220, height: 64)
        XCTAssertThrowsError(try EidPades.prepare(pdf: noPage, options: EidPades.PrepareOptions(
            signerCert: citizen, chain: chain, signingTime: m.signingTime, appearance: vis)), "citizen visible without docId") { e in
            XCTAssertEqual((e as? EidPadesError)?.code, .requestInvalid)
        }
        let sp = try EidPades.prepare(pdf: noPage, options: EidPades.PrepareOptions(
            signerCert: sealCert, chain: chain, signingTime: m.signingTime, appearance: vis))
        XCTAssertEqual(sp.docId, "", "seal visible without docId")
        XCTAssertNotNil(sp.placement, "seal visible without docId")
        // sealPdf: a QR seal on a signed document with no verify page / QR stamp and no docId → REQUEST_INVALID, nothing
        // sealed; qr + invisible and a citizen certificate are rejected before prepare.
        let bad: [(Data, EidPades.SealOptions, EidPadesError.Code)] = [
            (sealCert, EidPades.SealOptions(signingTime: m.signingTime, chain: chain, appearance: vis, qr: true), .requestInvalid),
            (sealCert, EidPades.SealOptions(invisible: true, qr: true), .requestInvalid),
            (citizen, EidPades.SealOptions(chain: chain), .signerInvalid),
        ]
        for (cert, opts, wantCode) in bad {
            do {
                _ = try await EidPades.sealPdf(pdf: noPage, certificate: cert, options: opts) { _, _ in
                    XCTFail("seal callback must not run")
                    return Data()
                }
                XCTFail("sealPdf must fail")
            } catch let e as EidPadesError {
                XCTAssertEqual(e.code, wantCode, e.message)
            }
        }
        try checkDocIDRule(outputs, citizen: citizen, chain: chain, signingTime: m.signingTime)
    }

    /// APPEARANCE_SPEC.md §6.6 (Go TestResolveDocID / TestDocIDFromStamps*) on the golden outputs: the docId of a QR seal
    /// stamp is reused, also for an invisible signature; a different docId → REQUEST_INVALID; a QR-less seal yields none;
    /// a wrong marker rev, a non-e-Seal source, a borrowed `/V` (2 widgets) → no candidate; an unreadable /AP of the
    /// single-widget candidate → PDF_INVALID.
    func checkDocIDRule(_ outputs: [String: Data], citizen: Data, chain: [Data], signingTime: Date) throws {
        let sealQR = [UInt8](try XCTUnwrap(outputs["seal-qr-visible"]))
        let sealV12 = [UInt8](try XCTUnwrap(outputs["seal-visible"]))
        let docA = "8c9d0e1f-2a3b-4c4d-8e5f-6a7b8c9d0e1f"
        func prep(_ doc: [UInt8], docId: String? = nil, visible: Bool = false) throws -> EidPades.Prepared {
            try EidPades.prepare(pdf: Data(doc), options: EidPades.PrepareOptions(
                signerCert: citizen, chain: chain, signingTime: signingTime, docId: docId,
                appearance: visible ? EidPades.SignatureAppearance(x: 340, y: 36, width: 220, height: 64) : nil))
        }
        func code(_ f: () throws -> Any) -> EidPadesError.Code? {
            do { _ = try f(); return nil } catch { return (error as? EidPadesError)?.code }
        }
        XCTAssertEqual(try prep(sealQR).docId, docA, "invisible after a QR seal reuses its docId")
        XCTAssertEqual(try prep(sealQR, docId: docA).docId, docA)
        XCTAssertEqual(code { try prep(sealQR, docId: "00000000-0000-4000-8000-000000000000") }, .requestInvalid)
        XCTAssertEqual(try prep(sealV12).docId, "", "QR-less seal: nothing found, no random docId")
        XCTAssertEqual(code { try prep(sealV12, visible: true) }, .requestInvalid, "citizen QR needs a docId")

        let r = try PdfReader(sealQR)
        let sig = try XCTUnwrap(Prechecks.signatureObjects(r).first).id
        XCTAssertEqual(try Prechecks.docIDFromStamps(sealQR, seals: [sig: 1]), docA)
        XCTAssertNil(try Prechecks.docIDFromStamps(sealQR, seals: [:]), "no e-Seal source (citizen-only)")
        XCTAssertNil(try Prechecks.docIDFromStamps(sealQR, seals: [sig: 2]), "marker rev ≠ position")
        XCTAssertNil(try Prechecks.docIDFromStamps(sealQR, seals: [sig + 1000: 1]), "not the signature")

        // The widget (own /FT /Sig, /V → sig) and an incremental update helper (classic xref section, /Prev chain).
        let widget = try XCTUnwrap(r.xref.keys.sorted().first { id in
            guard case .dict(let d)? = try? r.object(r.registeredRef(id)), case .ref(let v) = d["V"] else { return false }
            return v.id == sig
        })
        func append(_ objs: [(Int, String)], extraXref: [(Int, Int)] = []) throws -> [UInt8] {
            guard case .ref(let root) = r.trailer["Root"] else { throw XCTSkip("Root") }
            var out = sealQR + Array("\n".utf8)
            var rows: [(Int, Int)] = extraXref
            for (id, body) in objs {
                rows.append((id, out.count))
                out += Array("\(id) 0 obj\n\(body)\nendobj\n".utf8)
            }
            let xref = out.count
            var t = "xref\n"
            for (id, off) in rows.sorted(by: { $0.0 < $1.0 }) {
                t += "\(id) 1\n" + String(format: "%010d 00000 n \n", off)
            }
            let size = max(r.maxObjectID, rows.map { $0.0 }.max() ?? 0) + 1
            t += "trailer\n<< /Size \(size) /Root \(root.id) \(root.gen) R /Prev \(r.startXref) >>\nstartxref\n\(xref)\n%%EOF\n"
            return out + Array(t.utf8)
        }
        let next = r.maxObjectID + 1
        let borrowed = try append([(next, "<< /FT /Sig /V \(sig) 0 R >>")])
        XCTAssertNil(try Prechecks.docIDFromStamps(borrowed, seals: [sig: 1]), "two widgets for one signature")
        XCTAssertEqual(try prep(borrowed).docId, "", "borrowed /V: no docId hint")
        // The widget redefined with /AP pointing at an object whose xref offset is not an object → PDF_INVALID.
        let broken = try append([(widget, "<< /FT /Sig /V \(sig) 0 R /AP \(next) 0 R >>")], extraXref: [(next, 1)])
        XCTAssertThrowsError(try Prechecks.docIDFromStamps(broken, seals: [sig: 1]))
        XCTAssertEqual(code { try prep(broken) }, .pdfInvalid)

        // The stamp stream's /Length as Go reads it (`Key("Length").Int64()`): missing, real, non-integer or negative →
        // 0 bytes → no candidate (not an error); larger than the data → the bytes there are.
        guard case .dict(let wd) = try r.object(r.registeredRef(widget)), case .dict(let ap) = try r.resolve(wd["AP"]),
              case .ref(let form) = ap["N"] else { return XCTFail("widget /AP /N") }
        let marker = "/EIDVerify <</URL (https://ca.eidmongolia.mn/verify/\(docA)/1)>> BDC\nEMC\n"
        func stamp(_ length: String) throws -> String? {
            let d = try append([(form.id, "<< /Type /XObject /Subtype /Form /BBox [0 0 1 1] \(length) >>\nstream\n\(marker)endstream")])
            return try Prechecks.docIDFromStamps(d, seals: [sig: 1])
        }
        XCTAssertEqual(try stamp("/Length \(marker.utf8.count)"), docA)
        XCTAssertEqual(try stamp("/Length 999999"), docA, "longer than the data")
        for l in ["", "/Length 99.0", "/Length -5", "/Length (x)", "/Length 9223372036854775807", "/Length 4294967299"] {
            let want: String? = l.hasSuffix("807") || l.hasSuffix("299") ? docA : nil
            XCTAssertEqual(try stamp(l), want, l)
        }

        // complete's prior-signature collection on a signed document: the real signature, and a hostile appended
        // ByteRange near Int.max neither traps nor counts.
        XCTAssertEqual(Prechecks.priorSignatures(sealQR, excluding: []).count, 1)
        let hostile = try append([(next, "<< /Type /Sig /ByteRange [0 10 20 9223372036854775807] /Contents <3000> >>")])
        XCTAssertEqual(Prechecks.priorSignatures(hostile, excluding: []).count, 1)
    }

    /// `Completed.registration` = Go `pades.Registration`: fileName from prepare, pageSha256 only for revIndex 1, prior
    /// signatures only as priorCmsSha256 (never also as priorRevisionSha256 — the CA answers 400), signerEtsi.
    /// The public e-Seal writer (`sealPdf`, Go `SealPDF` / TS `sealPdf`) on the same golden case: the callback gets the
    /// golden DTBS and, for a QR stamp, the reservation {docId, revIndex}; the output is byte-identical to the golden
    /// prepare+complete (`want`), and `sealRegistration` is the `POST /seal/{orgEtsi}/registrations` body.
    func checkSealPdf(_ input: Data, _ c: Case, certificate: Data, chain: [Data], signingTime: Date,
                      complete: EidPades.CompleteOptions, want: EidPades.Completed) async throws {
        let qr = c.sealQr ?? false
        let a = try XCTUnwrap(c.prepare.appearance, c.name)
        let o = EidPades.SealOptions(
            reason: c.prepare.reason, signingTime: signingTime, chain: chain, complete: complete,
            appearance: EidPades.SignatureAppearance(page: a.page ?? 0, x: a.x, y: a.y, width: a.width, height: a.height,
                                                     lang: a.lang ?? c.prepare.lang, exact: a.exact ?? false),
            qr: qr, docId: c.prepare.docId)
        let sig = Self.unhex(try XCTUnwrap(c.expect.signature))
        let wantDTBS = c.expect.dtbs
        let wantReservation = qr ? EidPades.SealReservation(docId: c.expect.docId ?? "", revIndex: c.expect.revIndex ?? 0) : nil
        let name = c.name
        let done = try await EidPades.sealPdf(pdf: input, certificate: certificate, options: o) { dtbs, reservation in
            XCTAssertEqual(Crypto.hex([UInt8](dtbs)), wantDTBS, "\(name) sealPdf dtbs")
            XCTAssertEqual(reservation, wantReservation, "\(name) reservation")
            return sig
        }
        XCTAssertEqual(done.outSha256, c.expect.outSha256, "\(name) sealPdf output")
        XCTAssertEqual(done.pdf, want.pdf, name)
        XCTAssertEqual(done.placement.map { [Double($0.page), $0.x, $0.y, $0.width, $0.height] },
                       c.expect.placement.map { [Double($0.page), $0.x, $0.y, $0.width, $0.height] }, "\(name) sealPdf placement")
        let r = try XCTUnwrap(done.sealRegistration, name)
        XCTAssertEqual(r, try want.toSealRegistration(), name)
        XCTAssertEqual(r.docID, c.expect.docId, name)
        XCTAssertEqual(r.revIndex, c.expect.revIndex, name)
        XCTAssertEqual(r.cms, want.cms.base64EncodedString(), name)
        XCTAssertEqual([r.inSha256, r.sigRevSha256, r.outSha256],
                       [c.expect.inputSha256, c.expect.sigRevSha256, c.expect.outSha256].map { $0 ?? "" }, name)
        XCTAssertNil(r.fileName, name)
        XCTAssertEqual(r.priorCmsSha256, (c.expect.priorCmsSha256 ?? []).isEmpty ? nil : c.expect.priorCmsSha256, name)
        XCTAssertNil(r.priorRevisionSha256, name)
        XCTAssertEqual(r.priorSignatures.map(\.revisionSha256), want.priorRevisionSha256, name)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(r)) as? [String: Any])
        // CA dto.SealRegisterRequest: no medium, sessionID, onBehalfOf, signerEtsi, pageSha256.
        XCTAssertEqual(Set(json.keys), Set(["docID", "revIndex", "cms", "inSha256", "sigRevSha256", "outSha256"]
                                           + (r.revIndex > 1 ? ["priorCmsSha256"] : [])), name)
        XCTAssertThrowsError(try want.registration(medium: .token)) // seal golden cases: no verify page / fileName
    }

    func checkRegistration(_ done: EidPades.Completed, _ c: Case) throws {
        XCTAssertEqual(done.fileName, c.prepare.fileName.flatMap(EidPades.cleanFileName), c.name)
        guard done.fileName != nil, done.revIndex > 1 || done.hasPage else {
            XCTAssertThrowsError(try done.registration(medium: .token), c.name)
            return
        }
        let sid = "00000000-0000-4000-8000-000000000001"
        let obo = done.claimedRole == nil ? nil : "NTRMN-1234567"
        XCTAssertEqual(done.claimedRole, c.prepare.claimedRole?.nilIfEmptyForTest, c.name)
        // medium inferred from sessionId (CA pairing); inconsistent pairs fail fast.
        XCTAssertEqual(try done.registration(onBehalfOf: obo).medium, .token, c.name)
        XCTAssertEqual(try done.registration(sessionId: sid, onBehalfOf: obo).medium, .phone, c.name)
        XCTAssertThrowsError(try done.registration(medium: .phone, onBehalfOf: obo), c.name)
        XCTAssertThrowsError(try done.registration(medium: .token, sessionId: sid, onBehalfOf: obo), c.name)
        if done.claimedRole != nil {
            XCTAssertThrowsError(try done.registration(sessionId: sid), c.name) { e in
                XCTAssertEqual((e as? EidPadesError)?.code, .requestInvalid)
            }
        }
        let r = try done.registration(medium: .phone, sessionId: sid, onBehalfOf: obo)
        XCTAssertEqual(r.docID, done.docId, c.name)
        XCTAssertEqual(r.revIndex, done.revIndex, c.name)
        XCTAssertEqual(r.fileName, done.fileName, c.name)
        XCTAssertEqual(r.cms, done.cms.base64EncodedString(), c.name)
        XCTAssertEqual(r.pageSha256, done.revIndex == 1 ? done.pageSha256 : nil, c.name)
        XCTAssertEqual(r.priorCmsSha256, done.priorCmsSha256.isEmpty ? nil : done.priorCmsSha256, c.name)
        XCTAssertNil(r.priorRevisionSha256, c.name)
        XCTAssertEqual(r.priorSignatures.map(\.revisionSha256), done.priorRevisionSha256, c.name)
        XCTAssertEqual(r.signerEtsi, "PNOMN-00000000000", c.name)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: JSONEncoder().encode(r)) as? [String: Any])
        XCTAssertEqual(Set(json.keys), Set(["docID", "revIndex", "medium", "sessionID", "cms", "fileName", "inSha256",
                                            "sigRevSha256", "outSha256", "signerEtsi"]
                                           + (done.revIndex == 1 ? ["pageSha256"] : ["priorCmsSha256"])
                                           + (obo == nil ? [] : ["onBehalfOf"])), c.name)
        XCTAssertEqual(json["medium"] as? String, "phone")
    }
}

private extension String {
    var nilIfEmptyForTest: String? { isEmpty ? nil : self }
}
