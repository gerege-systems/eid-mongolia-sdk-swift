// APPEARANCE_SPEC.md §6.1: the signer certificate alone selects the seal stamp (Go eid.IsSealCertificate). Same vectors
// as Android SealStampTest. Byte identity of the seal stamp itself: GoldenTests (seal-visible, -en, -third).
import Foundation
import XCTest
@testable import GeregeEIDPades

final class SealStampTests: XCTestCase {
    static let dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("golden")

    static let kpEmailProtection = "1.3.6.1.5.5.7.3.4"
    static let kpClientAuth = "1.3.6.1.5.5.7.3.2"

    /// Structural certificate (the rule reads only the DER; no signature is checked): v3 tbs with `exts` as [3].
    static func cert(_ exts: [[UInt8]]?) -> [UInt8] {
        let empty = DERW.tlv(0x30, [])
        var tbs: [[UInt8]] = [DERW.tlv(0xA0, DERW.int(2)), DERW.int(1), DERW.algID(OID.sha256WithRSA, nullParams: true),
                              empty, empty, empty, empty]
        if let exts { tbs.append(DERW.tlv(0xA3, DERW.seq(exts))) }
        return DERW.seq(DERW.seq(tbs), DERW.algID(OID.sha256WithRSA, nullParams: true), DERW.tlv(0x03, [0x00]))
    }

    static func ext(_ oid: String, _ value: [UInt8], critical: Bool = false) -> [UInt8] {
        let parts: [[UInt8]] = critical ? [DERW.oid(oid), DERW.bool(true), DERW.octet(value)] : [DERW.oid(oid), DERW.octet(value)]
        return DERW.seq(parts)
    }

    /// keyUsage BIT STRING: unused-bits octet + bit bytes (bit 0 = 0x80 of the first byte).
    static func ku(_ bitString: [UInt8]) -> [UInt8] { ext(OID.keyUsage, DERW.tlv(0x03, bitString), critical: true) }
    static let kuNonRepudiation = ku([0x06, 0x40])
    static func eku(_ purposes: [String]) -> [UInt8] { ext(OID.extKeyUsage, DERW.seq(purposes.map(DERW.oid))) }
    static func bc(_ body: [[UInt8]]) -> [UInt8] { ext(OID.basicConstraints, DERW.seq(body), critical: true) }

    func seal(_ exts: [[UInt8]]?) -> Bool { X509Cert.isSealCertificate(der: Self.cert(exts)) }

    func testVariantRule() {
        XCTAssertTrue(seal([Self.kuNonRepudiation]), "nonRepudiation only, no EKU")
        XCTAssertTrue(seal([Self.kuNonRepudiation, Self.eku([])]), "empty EKU SEQUENCE = no purpose")
        XCTAssertFalse(seal([Self.kuNonRepudiation, Self.eku([Self.kpEmailProtection])]), "any EKU purpose")
        XCTAssertFalse(seal([Self.kuNonRepudiation, Self.eku([Self.kpClientAuth, Self.kpEmailProtection])]), "EKU purposes")
        XCTAssertFalse(seal([Self.kuNonRepudiation, Self.bc([DERW.bool(true)])]), "CA")
        XCTAssertTrue(seal([Self.kuNonRepudiation, Self.bc([])]), "basicConstraints without cA")
        XCTAssertTrue(seal([Self.kuNonRepudiation, Self.bc([DERW.bool(false)])]), "explicit cA FALSE")
        XCTAssertFalse(seal([Self.ku([0x06, 0xC0])]), "digitalSignature set")
        XCTAssertFalse(seal([Self.ku([0x07, 0x80])]), "digitalSignature only")
        XCTAssertTrue(seal([Self.ku([0x05, 0x60])]), "other low bits ignored (keyEncipherment)")
        XCTAssertTrue(seal([Self.ku([0x07, 0x40, 0x80])]), "bit 8 (decipherOnly) ignored")
        XCTAssertTrue(seal([Self.ku([0x00, 0x40, 0xFF, 0xFF])]), "bits ≥ 9 never read")
        XCTAssertFalse(seal([Self.ku([0x00])]), "empty keyUsage")
        XCTAssertFalse(seal([]), "no keyUsage")
        XCTAssertFalse(seal(nil), "no extensions")
    }

    func testMalformedIsNotSeal() {
        XCTAssertFalse(X509Cert.isSealCertificate(der: []))
        XCTAssertFalse(X509Cert.isSealCertificate(der: [0x30, 0x05, 0x00]))
        XCTAssertFalse(X509Cert.isSealCertificate(der: Self.cert([Self.kuNonRepudiation]) + [0x00]), "trailing byte")
        XCTAssertFalse(seal([Self.kuNonRepudiation, Self.kuNonRepudiation]), "duplicate keyUsage")
        XCTAssertFalse(seal([Self.kuNonRepudiation, Self.eku([]), Self.eku([])]), "duplicate EKU")
        XCTAssertFalse(seal([Self.ku([0x08, 0x40])]), "unused bits > 7")
        XCTAssertFalse(seal([Self.kuNonRepudiation, Self.ext(OID.basicConstraints, DERW.seq([[0x01, 0x01, 0x01]]))]),
                       "non-DER BOOLEAN")
        XCTAssertFalse(seal([Self.kuNonRepudiation, Self.ext(OID.extKeyUsage, DERW.int(1))]), "EKU not a SEQUENCE")
        XCTAssertFalse(seal([Self.ext(OID.keyUsage, DERW.tlv(0x03, [0x06, 0x40]) + [0x00])]), "trailing byte in extnValue")
    }

    /// The golden PKI: seal.pem is an e-Seal certificate; the citizen SIGN certificate, a CA and the TSA are not.
    func testGoldenCertificates() throws {
        func der(_ name: String) throws -> [UInt8] {
            let pem = String(decoding: try Data(contentsOf: Self.dir.appendingPathComponent("pki/\(name).pem")), as: UTF8.self)
            guard let r = pem.range(of: "-----BEGIN CERTIFICATE-----"), let e = pem.range(of: "-----END CERTIFICATE-----"),
                  let d = Data(base64Encoded: pem[r.upperBound..<e.lowerBound].split(whereSeparator: \.isNewline).joined()) else {
                throw XCTSkip("pki/\(name).pem")
            }
            return [UInt8](d)
        }
        XCTAssertTrue(X509Cert.isSealCertificate(der: try der("seal")))
        for n in ["citizen", "tsa", "04", "03", "02", "root"] {
            XCTAssertFalse(X509Cert.isSealCertificate(der: try der(n)), n)
        }
    }

    /// §6.2: no QR / /EIDVerify / role line; text at x = pad; label «…тамгалсан» / "Sealed with eID Mongolia".
    func testSealContent() throws {
        let p = Appearance.Params(w: 22000, h: 6400, rotate: 0, name: "TEST ONLY Golden Org LLC", role: "Захирал",
                                  lang: "en", date: "2026-01-01 08:00 (+08)", url: "", seal: true)
        let c = try Appearance.content(p)
        XCTAssertFalse(c.contains("EIDVerify"))
        XCTAssertFalse(c.contains(" cm\n"), "no QR / rotation matrix at /Rotate 0")
        let text = c.split(separator: "\n").filter { $0.hasPrefix("BT ") }
        XCTAssertEqual(text.map { $0.split(separator: " ")[1...3].joined(separator: " ") },
                       ["/F2 11 Tf", "/F1 9 Tf", "/F1 9 Tf"], "name, label, date — no role line")
        XCTAssertTrue(text.allSatisfy { $0.split(separator: " ")[4] == "4" }, "text at x = pad")
        XCTAssertThrowsError(try Appearance.content(Appearance.Params(w: 22000, h: 2000, rotate: 0, name: "X", role: "",
                                                                       lang: "mn", date: "d", url: "", seal: true)),
                             "text does not fit")
    }
}
