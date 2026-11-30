// Hostile-PDF regressions for the reader shared by prepare/complete (Java SDK 74dfe6c, Go 2026-11-04 ObjStm and
// 2026-11-26 reader DoS work). Same cases as Android ParserHardeningTest.
import Foundation
import XCTest
@testable import GeregeEIDPades

final class ParserHardeningTests: XCTestCase {
    /// A PDF from object bodies with a classic xref; `bogus` ids get an xref offset (1) that is not an object.
    static func pdf(_ objs: [(Int, String)], bogus: [Int] = [], prefix: String = "") -> [UInt8] {
        var out = Array("%PDF-1.7\n\(prefix)".utf8)
        var rows: [(Int, Int)] = bogus.map { ($0, 1) }
        for (id, body) in objs {
            rows.append((id, out.count))
            out += Array("\(id) 0 obj\n\(body)\nendobj\n".utf8)
        }
        let xref = out.count
        var t = "xref\n0 1\n0000000000 65535 f \n"
        for (id, off) in rows.sorted(by: { $0.0 < $1.0 }) { t += "\(id) 1\n" + String(format: "%010d 00000 n \n", off) }
        let size = (rows.map { $0.0 }.max() ?? 0) + 1
        t += "trailer\n<< /Size \(size) /Root 1 0 R >>\nstartxref\n\(xref)\n%%EOF\n"
        return out + Array(t.utf8)
    }

    // MARK: - PdfReader / PdfLexer

    /// `/Length` referring to its own object (or a mutual pair) recursed until the stack overflowed; now the reader
    /// falls back to scanning for endstream.
    func testLengthSelfReference() throws {
        let doc = Self.pdf([(1, "<< /Type /Catalog >>"), (3, "<< /Length 3 0 R >>\nstream\nabc\nendstream"),
                            (4, "<< /Length 5 0 R >>\nstream\nxyz\nendstream"), (5, "<< /Length 4 0 R >>\nstream\nuvw\nendstream")])
        let r = try PdfReader(doc)
        for (id, want) in [(3, "abc"), (4, "xyz"), (5, "uvw")] {
            guard case .stream(_, let range) = try r.object(PdfRef(id: id, gen: 0)) else { return XCTFail("\(id) not a stream") }
            XCTAssertEqual(String(decoding: doc[range], as: UTF8.self), want, "\(id)")
        }
    }

    /// The last duplicate key wins and a later null removes an earlier value (Go map; Java PdfLexer).
    func testDuplicateKeys() throws {
        func dict(_ s: String) throws -> PdfDict {
            var lx = PdfLexer(Array(s.utf8))
            return try XCTUnwrap(try lx.parseObject().dict)
        }
        XCTAssertTrue(try dict("<< /Filter /FlateDecode /Filter null >>")["Filter"].isNull)
        XCTAssertEqual(try dict("<< /A 1 /A 2 >>")["A"].intValue, 2)
        XCTAssertEqual(try dict("<< /A null /A /X >>")["A"].nameValue, "X")
    }

    /// Hostile xref stream /Index (negative, near Int64.max, ids ≥ 2^21) must neither trap nor register ids.
    func testXrefStreamIndexBounds() throws {
        for index in ["[-5 3]", "[9223372036854775800 2]", "[2097151 3]", "[0 -1]"] {
            let head = Array("%PDF-1.7\n".utf8)
            let obj = Array("1 0 obj\n<< /Type /XRef /W [1 1 0] /Index \(index) /Size 3 >>\nstream\n".utf8)
                + [1, 9, 1, 9, 1, 9] + Array("\nendstream\nendobj\n".utf8)
            let doc = head + obj + Array("startxref\n\(head.count)\n%%EOF\n".utf8)
            let r = try PdfReader(doc)
            XCTAssertTrue(r.xref.keys.allSatisfy { $0 >= 0 && $0 < 1 << 21 }, index)
        }
    }

    /// PRECHECKS #8: a ByteRange near Int.max is rejected before any sum (no overflow trap).
    func testByteRangeOverflow() throws {
        let doc = Self.pdf([(1, "<< /Type /Catalog >>")])
        let r = try PdfReader(doc)
        let max = Int64.max
        for br in ["[0 10 \(max) \(max)]", "[0 \(max) 20 1]", "[0 10 20 \(max)]"] {
            var lx = PdfLexer(Array("<< /ByteRange \(br) /Contents <00> >>".utf8))
            let d = try XCTUnwrap(try lx.parseObject().dict)
            XCTAssertNil(PriorSignature(d, reader: r, doc: doc), br)
        }
        XCTAssertNil(PriorSignature.contentsDER(doc, [0, Int.max, 1, 1]))
        // complete's prior-signature collection (selfCheck, priorSignatures) bounds before the sum.
        XCTAssertNil(PriorSignature.revisionEnd([0, 10, 20, Int.max], count: 100))
        XCTAssertNil(PriorSignature.revisionEnd([0, 10, Int.max, Int.max], count: 100))
        XCTAssertNil(PriorSignature.revisionEnd([0, 10, 60, 50], count: 100))
        XCTAssertNil(PriorSignature.revisionEnd([0, 10, 20, -1], count: 100))
        XCTAssertEqual(PriorSignature.revisionEnd([0, 10, 60, 40], count: 100), 100)
    }

    /// Stream /Length is an attacker int64: `start + length` trapped on Int64.max (also while opening an xref stream);
    /// a /Length above 2^32 must not be truncated (Android read 4294967299 as 3). Both fall back to the endstream scan.
    func testStreamLengthOverflow() throws {
        let doc = Self.pdf([(1, "<< /Type /Catalog >>"),
                            (3, "<< /Length 9223372036854775807 >>\nstream\nabc\nendstream"),
                            (4, "<< /Length 4294967299 >>\nstream\nabc endstream\nendstream"),
                            (5, "<< /Length -3 >>\nstream\nxyz\nendstream")])
        let r = try PdfReader(doc)
        for (id, want) in [(3, "abc"), (4, "abc "), (5, "xyz")] {
            guard case .stream(_, let range) = try r.object(PdfRef(id: id, gen: 0)) else { return XCTFail("\(id) not a stream") }
            XCTAssertEqual(String(decoding: doc[range], as: UTF8.self), want, "\(id)")
        }
        // The xref stream itself with /Length Int64.max.
        let head = Array("%PDF-1.7\n".utf8)
        let xs = head + Array("1 0 obj\n<< /Type /XRef /W [1 1 0] /Size 2 /Length 9223372036854775807 >>\nstream\n".utf8)
            + [1, 9, 1, 9] + Array("\nendstream\nendobj\nstartxref\n\(head.count)\n%%EOF\n".utf8)
        XCTAssertNotNil(try? PdfReader(xs))
    }

    /// Classic xref subsection: start ≥ 0 and start + count ≤ 2^21 (Android identical).
    func testXrefSubsectionBound() {
        func doc(_ sub: String, rows: Int) -> [UInt8] {
            Array(("%PDF-1.7\nxref\n\(sub)\n" + String(repeating: "0000000000 00000 f \n", count: rows)
                   + "trailer\n<< /Size 1 >>\nstartxref\n9\n%%EOF\n").utf8)
        }
        XCTAssertNotNil(try? PdfReader(doc("2097149 3", rows: 3)), "ends at 2^21")
        XCTAssertNil(try? PdfReader(doc("2097150 3", rows: 3)), "past 2^21")
        XCTAssertNil(try? PdfReader(doc("-1 1", rows: 1)), "negative start")
        XCTAssertNil(try? PdfReader(doc("9223372036854775807 1", rows: 1)), "near Int64.max")
    }

    /// File offsets from the trailer and the xref (/XRefStm, /Prev, startxref, xref entries) outside the file are a
    /// normal error or ignored — never an out-of-range index (a negative /XRefStm reached the lexer and trapped).
    func testFileOffsetsOutsideTheFile() throws {
        func classic(trailer: String, startxref: String? = nil, entry: String = "0000000009 00000 n ") -> [UInt8] {
            let body = "%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"
            let x = body.utf8.count
            return Array((body + "xref\n0 1\n0000000000 65535 f \n1 1\n0000000009 00000 n \n2 1\n\(entry)\n"
                          + "trailer\n<< /Size 3 /Root 1 0 R \(trailer) >>\nstartxref\n\(startxref ?? String(x))\n%%EOF\n").utf8)
        }
        var lx = PdfLexer(Array("1 0 obj".utf8), at: -1)
        XCTAssertNil(lx.word(), "a negative position is end of data")
        XCTAssertNil(PdfLexer(Array("abc".utf8), at: 99).peekWord(at: -5))
        XCTAssertNotNil(try? PdfReader(classic(trailer: "")), "control")
        XCTAssertNotNil(try? PdfReader(classic(trailer: "/XRefStm -1")), "negative /XRefStm ignored")
        XCTAssertNotNil(try? PdfReader(classic(trailer: "/XRefStm 999999")), "/XRefStm past the end ignored")
        XCTAssertNotNil(try? PdfReader(classic(trailer: "/XRefStm 9223372036854775807")), "/XRefStm Int64.max ignored")
        for prev in ["-5", "999999", "4294967301", "9223372036854775807"] {
            XCTAssertNil(try? PdfReader(classic(trailer: "/Prev \(prev)")), "/Prev \(prev)")
        }
        for sx in ["-5", "999999", "9223372036854775807"] {
            XCTAssertNil(try? PdfReader(classic(trailer: "", startxref: sx)), "startxref \(sx)")
        }
        let past = try PdfReader(classic(trailer: "", entry: "0000099999 00000 n "))
        XCTAssertThrowsError(try past.object(PdfRef(id: 2, gen: 0)), "xref offset beyond EOF")
        let negative = try PdfReader(classic(trailer: "", entry: "-000000010 00000 n "))
        XCTAssertTrue(try negative.object(PdfRef(id: 2, gen: 0)).isNull, "negative xref offset not registered")
    }

    /// An object stream (id 3, unfiltered) holding object 5, registered by an xref stream (W [1 2 1]).
    static func objStmDoc(_ dict: String, _ data: String, w: String = "[1 2 1]") -> [UInt8] {
        var out = Array("%PDF-1.7\n".utf8)
        let o3 = out.count
        out += Array("3 0 obj\n<< /Type /ObjStm \(dict) >>\nstream\n\(data)\nendstream\nendobj\n".utf8)
        let x = out.count
        out += Array("6 0 obj\n<< /Type /XRef /W \(w) /Index [3 1 5 1] /Size 7 >>\nstream\n".utf8)
        out += [1, UInt8(o3 >> 8), UInt8(o3 & 0xFF), 0, 2, 0, 3, 0]
        out += Array("\nendstream\nendobj\nstartxref\n\(x)\n%%EOF\n".utf8)
        return out
    }

    /// Object-stream /First and member offsets are bounded before the sum; like Go, a non-integer offset is 0 and an
    /// unusable one fails only that member.
    func testObjStmFirstAndMemberOffsets() throws {
        func member(_ dict: String, _ data: String) throws -> PdfObject {
            try PdfReader(Self.objStmDoc(dict, data)).object(PdfRef(id: 5, gen: 0))
        }
        XCTAssertEqual(try member("/N 1 /First 4", "5 0 [1]").array?.count, 1, "control")
        XCTAssertThrowsError(try member("/N 1 /First 9223372036854775807", "5 0 [1]"), "/First Int64.max")
        XCTAssertThrowsError(try member("/N 1 /First -4", "5 0 [1]"), "negative /First")
        XCTAssertThrowsError(try member("/N 1 /First 4", "5 99999999999 [1]"), "member offset beyond the stream")
        XCTAssertThrowsError(try member("/N 1 /First 4", "5 9223372036854775807 [1]"), "member offset Int64.max")
        XCTAssertEqual(try member("/N 1 /First 4", "5 x [1]").array?.count, 1, "non-integer offset = 0 (Go)")
        XCTAssertEqual(try member("/N 3 /First 4", "5 0 [1]").array?.count, 1, "/N larger than the header")
        XCTAssertThrowsError(try PdfReader(Self.objStmDoc("/N 1 /First 4", "5 0 [1]", w: "[1 4294967298 1]")), "/W > 8")
    }

    /// PNG predictor parameters are bounded before multiplying (an overflow trapped) — FlateDecode of [2 1 2 3].
    func testPredictorBounds() throws {
        let z: [UInt8] = [120, 156, 99, 98, 100, 98, 6, 0, 0, 22, 0, 9]
        func decode(_ parms: String) throws -> [UInt8] {
            let doc = Array("%PDF-1.7\n1 0 obj\n<< /Length 12 /Filter /FlateDecode /DecodeParms << /Predictor 12 \(parms) >> >>\nstream\n".utf8)
                + z + Array("\nendstream\nendobj\n".utf8)
            let reader = try PdfReader(doc + Array("xref\n0 2\n0000000000 65535 f \n0000000009 00000 n \ntrailer\n<< /Size 2 >>\nstartxref\n\(doc.count)\n%%EOF\n".utf8))
            return try reader.decodedStream(reader.object(PdfRef(id: 1, gen: 0)))
        }
        XCTAssertEqual(try decode("/Columns 3"), [1, 2, 3], "control")
        XCTAssertThrowsError(try decode("/Columns 9223372036854775807"))
        XCTAssertThrowsError(try decode("/Columns 3 /Colors 1099511627776"))
        XCTAssertThrowsError(try decode("/Columns 3 /BitsPerComponent 4294967304"))
        XCTAssertEqual(try decode("/Columns 67108864"), [], "no complete row: nothing allocated")
    }

    /// Go `isVerifyPage` reads /Annots under one recover(): an unreadable annotation → false for the whole page.
    func testIsVerifyPageUnreadableAnnotation() throws {
        let uri = "https://ca.eidmongolia.mn/verify/8c9d0e1f-2a3b-4c4d-8e5f-6a7b8c9d0e1f"
        let doc = Self.pdf([(1, "<< /Type /Catalog >>")], bogus: [5])
        let r = try PdfReader(doc)
        func page(_ annots: String) throws -> PdfDict {
            var lx = PdfLexer(Array("<< /Type /Page /Annots [\(annots)] >>".utf8))
            return try XCTUnwrap(try lx.parseObject().dict)
        }
        let link = "<< /Subtype /Link /A << /S /URI /URI (\(uri)) >> >>"
        XCTAssertTrue(Appearance.isVerifyPage(r, try page(link), verifyURI: uri))
        XCTAssertTrue(Appearance.isVerifyPage(r, try page("<< /Subtype /Text >> 7 0 R " + link), verifyURI: uri),
                      "non-links and missing objects are skipped")
        XCTAssertFalse(Appearance.isVerifyPage(r, try page("5 0 R " + link), verifyURI: uri), "unreadable → false")
    }

    // MARK: - Structure (PRECHECKS #2a / #2b)

    static let deep = String(repeating: "[", count: 300) + String(repeating: "]", count: 300)

    func structure(_ s: String) -> Bool { (try? Structure.check(Array(s.utf8))) != nil }

    func objStm(_ dict: String, _ data: String, prefix: String = "") -> String {
        "%PDF-1.7\n\(prefix)1 0 obj\n<< /Type /ObjStm \(dict) >>\nstream\n\(data)\nendstream\nendobj\n"
    }

    /// Go 2026-11-04 (1): `/Encrypt <<` in the raw bytes (a comment) switched every object-stream check off.
    func testEncryptCommentNoLongerSkipsObjStm() {
        XCTAssertTrue(structure(objStm("/N 1 /First 4", "5 0 [1]", prefix: "% /Encrypt <<\n")), "control")
        XCTAssertFalse(structure(objStm("/N 1 /First 4", "5 0 " + Self.deep, prefix: "% /Encrypt <<\n")))
    }

    /// Go 2026-11-04 (2): /Filter read like the reader — the last duplicate wins, null = raw, 2+ filters or a
    /// reference inside the array fail closed.
    func testFilterLikeTheReader() {
        XCTAssertFalse(structure(objStm("/N 1 /First 4 /Filter /FlateDecode /Filter null", "5 0 " + Self.deep)))
        XCTAssertFalse(structure(objStm("/N 1 /First 4 /Filter [/FlateDecode /FlateDecode]", "x")))
        XCTAssertFalse(structure(objStm("/N 1 /First 4 /Filter [6 0 R]", "x")))
        XCTAssertTrue(structure(objStm("/N 1 /First 4 /Filter /FlateDecode", "x")), "undecodable data is the reader's problem")
    }

    /// Go 2026-11-04 (714ef03): a non-integer header offset = 0 (the reader's arithmetic), a negative position fails.
    func testObjStmOffsetArithmetic() {
        XCTAssertFalse(structure(objStm("/N 1 /First 4", "5 x " + Self.deep)), "non-integer offset → /First")
        XCTAssertFalse(structure(objStm("/N 1 /First 4", "5 -9 [1]")), "negative position")
        XCTAssertFalse(structure(objStm("/N 1 /First 9223372036854775807", "5 1 [1]")), "int64 wrap → negative")
        XCTAssertTrue(structure(objStm("/N 1 /First 4", "5 0 [1]")), "control")
    }

    /// Go 2026-11-26 (PR #76): /Prev chain ≤ 128 sections, xref stream /W and /Index bounds, object-stream lookup work.
    func testXrefAndWorkLimits() {
        let trailers = String(repeating: "trailer\n<< /Size 1 >>\n", count: 129)
        XCTAssertFalse(structure("%PDF-1.7\n" + trailers))
        XCTAssertTrue(structure("%PDF-1.7\n" + String(repeating: "trailer\n<< /Size 1 >>\n", count: 128)), "control")
        func xrefStm(_ dict: String) -> String {
            "%PDF-1.7\n1 0 obj\n<< /Type /XRef \(dict) >>\nstream\nx\nendstream\nendobj\n"
        }
        XCTAssertFalse(structure(xrefStm("/W [0 0 0] /Size 1")), "row length 0")
        XCTAssertFalse(structure(xrefStm("/W [1 9 0] /Size 1")), "/W element > 8")
        XCTAssertFalse(structure(xrefStm("/W [1 1 0] /Index [0 3000000]")), "/Index count > 2^21")
        XCTAssertFalse(structure(xrefStm("/W [1 1 0] /Index [-1 2]")), "negative /Index start")
        XCTAssertFalse(structure(xrefStm("/W [1 1 0] /Size 1 /Filter [/FlateDecode /FlateDecode]")), "2+ filters")
        XCTAssertTrue(structure(xrefStm("/W [1 1 0] /Index [0 3] /Size 3")), "control")
        let pairs = String(repeating: "1 0 ", count: 40_000)
        XCTAssertFalse(structure(objStm("/N 40000 /First \(pairs.utf8.count)", pairs + "[1]")), "lookup work > 2^30")
    }
}
