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
            // An id at or above /Size 3 is refused (CA validator /Size rule); otherwise nothing wraps or registers.
            guard let r = try? PdfReader(doc) else { continue }
            XCTAssertTrue(r.xref.keys.allSatisfy { $0 >= 0 && $0 < 3 }, index)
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
            + [0, 0, 1, 9] + Array("\nendstream\nendobj\nstartxref\n\(head.count)\n%%EOF\n".utf8)
        // Opens or fails with a normal error (object 0 free, object 1 = the stream) — never a trap.
        _ = try? PdfReader(xs)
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
        // docs/specs/hybrid-xref.md R1: the CA validator rejects these, so they are refused before signing.
        XCTAssertNil(try? PdfReader(classic(trailer: "/XRefStm -1")), "negative /XRefStm")
        XCTAssertNil(try? PdfReader(classic(trailer: "/XRefStm 999999")), "/XRefStm past the end")
        XCTAssertNil(try? PdfReader(classic(trailer: "/XRefStm 9223372036854775807")), "/XRefStm Int64.max")
        for prev in ["-5", "999999", "4294967301", "9223372036854775807"] {
            XCTAssertNil(try? PdfReader(classic(trailer: "/Prev \(prev)")), "/Prev \(prev)")
        }
        for sx in ["-5", "999999", "9223372036854775807"] {
            XCTAssertNil(try? PdfReader(classic(trailer: "", startxref: sx)), "startxref \(sx)")
        }
        // The CA validator rejects a table row past the end of the file or not 10 digits (refused before signing).
        XCTAssertNil(try? PdfReader(classic(trailer: "", entry: "0000099999 00000 n ")), "xref offset beyond EOF")
        XCTAssertNil(try? PdfReader(classic(trailer: "", entry: "-000000010 00000 n ")), "negative xref offset")
    }

    /// An object stream (id 3, unfiltered) holding object 5 at header pair `index`, registered by an xref stream (W [1 2 1]).
    static func objStmDoc(_ dict: String, _ data: String, w: String = "[1 2 1]", index: UInt8 = 0) -> [UInt8] {
        var out = Array("%PDF-1.7\n".utf8)
        let o3 = out.count
        out += Array("3 0 obj\n<< /Type /ObjStm \(dict) >>\nstream\n\(data)\nendstream\nendobj\n".utf8)
        let x = out.count
        out += Array("6 0 obj\n<< /Type /XRef /W \(w) /Index [3 1 5 1] /Size 7 /Length 8 >>\nstream\n".utf8)
        out += [1, UInt8(o3 >> 8), UInt8(o3 & 0xFF), 0, 2, 0, 3, index]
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

    /// Go `readToken` in the object-stream header: a delimiter, string or name token reads as 0 and the scan goes on (it
    /// stopped the scan here); a token Go's lexer panics on ends the header there.
    func testObjStmHeaderDelimiterTokens() throws {
        func member(_ data: String, first: Int, index: UInt8) throws -> PdfObject {
            try PdfReader(Self.objStmDoc("/N 2 /First \(first)", data, index: index)).object(PdfRef(id: 5, gen: 0))
        }
        XCTAssertEqual(try member("1 0 5 0 [1]", first: 8, index: 1).array?.count, 1, "control")
        XCTAssertEqual(try member("[ ] 5 0 [1]", first: 8, index: 1).array?.count, 1, "[ ] = 0 0")
        XCTAssertEqual(try member("<< >> 5 0 [1]", first: 10, index: 1).array?.count, 1, "<< >>")
        XCTAssertEqual(try member("(a) /N 5 0 [1]", first: 11, index: 1).array?.count, 1, "string, name")
        XCTAssertEqual(try member("<0A> { 5 0 [1]", first: 11, index: 1).array?.count, 1, "hex string, {")
        XCTAssertEqual(try member("5 0 ) 0 [1]", first: 8, index: 0).array?.count, 1, "lone ) after the member")
        XCTAssertThrowsError(try member(") 0 5 0 [1]", first: 8, index: 1), "lone ) before the member")
        XCTAssertThrowsError(try member("(a 5 0 [1]", first: 7, index: 1), "unterminated string")
        XCTAssertThrowsError(try member("<0G> 0 5 0 [1]", first: 11, index: 1), "malformed hex string")
    }

    // MARK: - /Pages tree walk (Go core.walkPages, APPEARANCE_SPEC §1)

    /// Catalog (1) + the given objects from 2 on (2 = the /Pages root).
    static func pageTree(_ objs: [String]) -> [UInt8] {
        pdf([(1, "<< /Type /Catalog /Pages 2 0 R >>")] + objs.enumerated().map { ($0.offset + 2, $0.element) })
    }

    /// /Pages nodes 2…levels+1, node k listing node k+1 twice; the last lists `leaf` twice.
    static func chain(_ levels: Int, _ leaf: String) -> [UInt8] {
        pageTree((2...levels + 1).map { "<< /Type /Pages /Kids [\($0 + 1) 0 R \($0 + 1) 0 R] /Count 2 >>" } + [leaf])
    }

    func assertTreeBound(_ name: String, _ f: () throws -> Any?) {
        XCTAssertThrowsError(try f(), name) { e in
            XCTAssertTrue(e is PdfError && "\(e)".contains("/Pages tree"), "\(name): \(e)")
        }
    }

    /// Runs `body` on another thread and fails after `seconds` — a walk regressing to unbounded fails here instead of
    /// hanging until the CI job timeout.
    func withinTimeLimit(_ name: String, _ seconds: TimeInterval = 300, _ body: @escaping () throws -> Void) {
        let done = expectation(description: name)
        let failure = ErrorBox()
        DispatchQueue.global().async {
            do { try body() } catch { failure.set(error) }
            done.fulfill()
        }
        wait(for: [done], timeout: seconds)
        if let error = failure.get() { XCTFail("\(name): \(error)") }
    }

    /// The background body's error, handed to the test thread under a lock (no unsynchronised shared variable).
    final class ErrorBox: @unchecked Sendable {
        private let lock = NSLock()
        private var error: Error?
        func set(_ e: Error) { lock.lock(); error = e; lock.unlock() }
        func get() -> Error? { lock.lock(); defer { lock.unlock() }; return error }
    }

    /// A node listed as its own kid, a two-node cycle or a subtree listed many times expanded to 2^32+ nodes (the
    /// walk never returned); every walker now stops after 1 + 33 × 65 537 nodes with a PDF error, having entered exactly
    /// that many. Same cases as Go pagetree_test.go.
    func testPageTreeWalkBounded() throws {
        withinTimeLimit("bounded walks") {
            let selfKid = Self.pageTree(["<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>"])
            let cycle = Self.pageTree(["<< /Type /Pages /Kids [3 0 R 3 0 R] /Count 2 >>", "<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>"])
            let wideDAG = Self.chain(40, "<< /Type /Pages /Kids [] /Count 0 >>")
            for (name, doc) in [("self-kid", selfKid), ("cycle", cycle), ("wide-dag", wideDAG)] {
                self.assertTreeBound(name) { try Appearance.pageCount(doc) }
            }
            self.assertTreeBound("defaultStampPage") { try Appearance.defaultStampPage(selfKid, verifyURI: "") }
            self.assertTreeBound("suggest") {
                try Appearance.suggest(selfKid, verifyURI: "", page: 1, x: 1000, y: 1000, w: 10000, h: 5000, exact: false)
            }
            let inc = try PdfIncremental(selfKid)
            self.assertTreeBound("nthPage") { try Appearance.nthPage(inc.reader, inc.root["Pages"], 1) }
            var budget = Appearance.PageTreeBudget()
            self.assertTreeBound("firstPage") {
                try PadesSignature.firstPage(inc.reader, inc.root["Pages"], owner: nil, depth: 0, budget: &budget)
            }
            XCTAssertEqual(budget.visits, Appearance.PageTreeBudget.maxNodes + 1, "nodes entered")
        }
    }

    /// maxNodes exactly entered passes; one node more fails. 33 nodes × 65 536 empty kids: 1 + 33 + 33 × 65 536.
    func testPageTreeNodeBoundary() throws {
        XCTAssertEqual(Appearance.PageTreeBudget.maxNodes, 1 + 33 * 65_537)
        withinTimeLimit("node boundary") {
            let refs = { (id: Int, n: Int) in Array(repeating: "\(id) 0 R", count: n).joined(separator: " ") }
            let mid = "<< /Type /Pages /Kids [\(refs(4, 1 << 16))] >>", empty = "<< /Type /Pages /Kids [] >>"
            XCTAssertEqual(try Appearance.pageCount(Self.pageTree(["<< /Type /Pages /Kids [\(refs(3, 33))] >>", mid, empty])), 0,
                           "exactly maxNodes")
            self.assertTreeBound("maxNodes + 1") {
                try Appearance.pageCount(Self.pageTree(["<< /Type /Pages /Kids [\(refs(3, 33)) 4 0 R] >>", mid, empty]))
            }
        }
    }

    /// The verify-page scan reads at most maxVerifyScanAnnots /Annots entries in one operation (Go maxVerifyScanAnnots).
    /// Exactly met passes; one entry more is a PDF error.
    func testVerifyScanBound() throws {
        let uri = "https://ca.eidmongolia.mn/verify/8c9d0e1f-2a3b-4c4d-8e5f-6a7b8c9d0e1f"
        func doc(_ firstAnnots: Int) -> [UInt8] {
            // 2 Pages, 3 page 1, 4…16 pages 2…14, 17 = 10 000 entries, 18 = page 1's entries, 19 text, 20 link.
            let refs = { (id: Int, n: Int) in Array(repeating: "\(id) 0 R", count: n).joined(separator: " ") }
            var objs = ["<< /Type /Pages /Kids [" + (3...16).map { "\($0) 0 R" }.joined(separator: " ") + "] /Count 14 >>",
                        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots 18 0 R >>"]
            objs += (4...16).map { _ in "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots 17 0 R >>" }
            objs += ["[\(refs(19, Appearance.maxVerifyAnnots - 1)) 20 0 R]", "[\(refs(19, firstAnnots - 1)) 20 0 R]",
                     "<< /Type /Annot /Subtype /Text >>", "<< /Type /Annot /Subtype /Link /A << /S /URI /URI (\(uri)) >> >>"]
            return Self.pageTree(objs)
        }
        let first = Appearance.maxVerifyScanAnnots - 13 * Appearance.maxVerifyAnnots
        let d = try Appearance.defaultStampPage(doc(first), verifyURI: uri)
        XCTAssertEqual(d.page, 14)
        XCTAssertEqual(d.n, 14)
        XCTAssertThrowsError(try Appearance.defaultStampPage(doc(first + 1), verifyURI: uri)) { e in
            XCTAssertTrue(e is PdfError && "\(e)".contains("annotations"), "\(e)")
        }
    }

    /// Like Go (and Kotlin), a direct (inline) /Page or /Pages kid reached by a walk is a PDF error (ISO 32000-1
    /// §7.7.3.2); other direct kids are skipped.
    func testPageTreeInlineKidsRejected() throws {
        for (name, doc) in [
            ("inline /Pages kid", Self.pageTree(["<< /Type /Pages /Kids [<< /Type /Pages /Kids [3 0 R] >>] /Count 1 >>",
                                                 "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"])),
            ("inline /Page kid", Self.pageTree(["<< /Type /Pages /Kids [<< /Type /Page /MediaBox [0 0 612 792] >> 3 0 R] /Count 2 >>",
                                                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"])),
        ] {
            func inline(_ what: String, _ f: () throws -> Any?) {
                XCTAssertThrowsError(try f(), "\(name) \(what)") { e in
                    XCTAssertTrue(e is PdfError && "\(e)".contains("inline"), "\(name) \(what): \(e)")
                }
            }
            inline("pageCount") { try Appearance.pageCount(doc) }
            inline("defaultStampPage") { try Appearance.defaultStampPage(doc, verifyURI: "") }
            inline("suggest") { try Appearance.suggest(doc, verifyURI: "", page: 1, x: 1000, y: 1000, w: 10000, h: 5000, exact: false) }
            let inc = try PdfIncremental(doc)
            inline("nthPage") { try Appearance.nthPage(inc.reader, inc.root["Pages"], 1) }
            var budget = Appearance.PageTreeBudget()
            inline("firstPage") {
                try PadesSignature.firstPage(inc.reader, inc.root["Pages"], owner: inc.reader.trailer["Root"].refValue,
                                             depth: 0, budget: &budget)
            }
        }
        let other = Self.pageTree(["<< /Type /Pages /Kids [null 7 << /Foo 1 >> 3 0 R] /Count 1 >>",
                                   "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"])
        XCTAssertEqual(try Appearance.pageCount(other), 1, "other direct kids are skipped")
    }

    /// A normal 2 000-page tree (20 × 100) is read whole, in order.
    func testPageTreeBalanced() throws {
        let mid = 20, per = 100
        var objs = ["<< /Type /Pages /Kids [" + (0..<mid).map { "\(3 + $0) 0 R" }.joined(separator: " ") + "] /Count \(mid * per) >>"]
        for i in 0..<mid {
            let kids = (0..<per).map { "\(3 + mid + i * per + $0) 0 R" }.joined(separator: " ")
            objs.append("<< /Type /Pages /Parent 2 0 R /Kids [\(kids)] /Count \(per) >>")
        }
        for i in 0..<mid * per {
            objs.append("<< /Type /Page /Parent \(3 + i / per) 0 R /MediaBox [0 0 \(600 + i % 7) 792] >>")
        }
        let doc = Self.pageTree(objs)
        XCTAssertEqual(try Appearance.pageCount(doc), mid * per)
        let d = try Appearance.defaultStampPage(doc, verifyURI: "")
        XCTAssertEqual(d.page, mid * per)
        XCTAssertEqual(d.n, mid * per)
        let s = try Appearance.suggest(doc, verifyURI: "", page: 0, x: 1000, y: 1000, w: 10000, h: 5000, exact: false)
        XCTAssertEqual(s.page, mid * per)
        XCTAssertEqual(s.sizes.count, mid * per)
        for (i, size) in s.sizes.enumerated() {
            XCTAssertEqual(size?.w, (600 + i % 7) * 100, "page \(i + 1)")
            XCTAssertEqual(size?.h, 79200, "page \(i + 1)")
        }
        let inc = try PdfIncremental(doc)
        for k in [1, 100, 101, 1234, mid * per] {
            XCTAssertEqual(try Appearance.nthPage(inc.reader, inc.root["Pages"], k)?.ref.id, 2 + mid + k, "nthPage \(k)")
        }
        XCTAssertNil(try Appearance.nthPage(inc.reader, inc.root["Pages"], mid * per + 1))
        var budget = Appearance.PageTreeBudget()
        XCTAssertEqual(try PadesSignature.firstPage(inc.reader, inc.root["Pages"], owner: nil, depth: 0, budget: &budget)?.ref.id, 3 + mid)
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

    /// Go `validate.objStmIDsPDF`: obj 1 Catalog, obj 4 an unfiltered ObjStm (/N n, data = header + bodies, /First =
    /// header length), obj 2 the xref stream (objects 0…5); `members` maps an object number (3 or 5) to its xref index.
    static func objStmIDsPDF(_ n: Int, _ header: String, _ members: [Int: Int]) -> [UInt8] {
        var b = Array("%PDF-1.5\n%\(String(repeating: "x", count: 300))\n".utf8)
        let off1 = b.count
        b += Array("1 0 obj\n<< /Type /Catalog >>\nendobj\n".utf8)
        let off4 = b.count
        let data = header + "<<>> <<>>"
        b += Array("4 0 obj\n<< /Type /ObjStm /N \(n) /First \(header.utf8.count) /Length \(data.utf8.count) >>\nstream\n\(data)\nendstream\nendobj\n".utf8)
        let off2 = b.count
        func row(_ t: UInt8, _ f2: Int, _ f3: UInt8) -> [UInt8] { [t, UInt8(f2 >> 8), UInt8(f2 & 0xFF), f3] }
        var rows = [row(0, 0, 0xFF), row(1, off1, 0), row(1, off2, 0), row(0, 0, 0), row(1, off4, 0), row(0, 0, 0)]
        for (num, idx) in members { rows[num] = row(2, 4, UInt8(idx)) }
        b += Array("2 0 obj\n<< /Type /XRef /Size 6 /W [1 2 1] /Index [0 6] /Root 1 0 R /Length 24 >>\nstream\n".utf8)
        b += rows.flatMap { $0 }
        b += Array("\nendstream\nendobj\nstartxref\n\(off2)\n%%EOF\n".utf8)
        return b
    }

    /// Go `TestCheckStructureObjStmIDs`, same cases: a header that makes Go's first-id-match reader and this index reader
    /// read different objects fails the structure check; consistent headers pass.
    func testObjStmHeaderIDs() {
        let both = [3: 0, 5: 1]
        let cases: [(String, Int, String, [Int: Int], Bool)] = [
            ("consistent", 2, "3 0 5 5 ", both, false),
            ("non-integer id (reads as 0) not referenced", 2, "[ 0 5 5 ", [5: 1], false),
            ("string, hex string and name tokens read as 0", 3, "(a) <0A> /N 0 5 5 ", [5: 2], false),
            ("malformed hex string ends the header", 2, "<0G> 0 5 5 ", [5: 1], true),
            ("/N 1: only the first pair is read", 1, "3 0 3 5 ", [3: 0], false),
            ("duplicate id", 2, "3 0 3 5 ", [3: 1], true),
            ("duplicate id after the member", 3, "3 0 5 5 3 0 ", both, true),
            ("id disagrees with the xref index", 2, "5 0 3 5 ", both, true),
            ("id 2^32 + 3", 2, "4294967299 0 5 5 ", both, true),
            ("id ≥ 2^21", 2, "2097152 0 5 5 ", [5: 1], true),
            ("negative id", 2, "-3 0 5 5 ", [5: 1], true),
            ("id beyond Int64", 2, "99999999999999999999 0 5 5 ", [5: 1], true),
            ("xref index beyond the header", 1, "3 0 5 5 ", both, true),
            ("xref index beyond /N", 1, "3 0 ", [3: 0, 5: 1], true),
            ("pair ended by a token the library rejects", 2, "3 0 5 ) ", both, true),
        ]
        for (name, n, header, members, bad) in cases {
            let ok = (try? Structure.check(Self.objStmIDsPDF(n, header, members))) != nil
            XCTAssertEqual(ok, !bad, name)
        }
    }

    /// Two xref streams: the older (6) registers object 5 = (old); the newer (7, /Prev → 6) has one row for 5.
    static func xrefStreamsDoc(_ newer: (UInt8, Int)) -> [UInt8] {
        func row(_ t: UInt8, _ f2: Int, _ f3: UInt8) -> [UInt8] { [t, UInt8(f2 >> 8), UInt8(f2 & 0xFF), f3] }
        var b = Array("%PDF-1.5\n".utf8)
        let o1 = b.count
        b += Array("1 0 obj\n<< /Type /Catalog >>\nendobj\n".utf8)
        let o5 = b.count
        b += Array("5 0 obj\n(old)\nendobj\n".utf8)
        let oA = b.count
        let rowsA = row(0, 0, 255) + row(1, o1, 0) + row(0, 0, 0) + row(0, 0, 0) + row(0, 0, 0) + row(1, o5, 0) + row(1, oA, 0)
        b += Array("6 0 obj\n<< /Type /XRef /Size 7 /W [1 2 1] /Index [0 7] /Root 1 0 R /Length \(rowsA.count) >>\nstream\n".utf8)
            + rowsA + Array("\nendstream\nendobj\n".utf8)
        let oB = b.count
        let rowsB = row(newer.0, newer.1, 0) + row(1, oB, 0)
        b += Array("7 0 obj\n<< /Type /XRef /Size 8 /W [1 2 1] /Index [5 1 7 1] /Root 1 0 R /Prev \(oA) /Length \(rowsB.count) >>\nstream\n".utf8)
            + rowsB + Array("\nendstream\nendobj\nstartxref\n\(oB)\n%%EOF\n".utf8)
        return b
    }

    /// Go reader: a newer xref-stream row that marks an object free (type 0) or at offset 0 hides the older entry (the
    /// object reads as null). An unknown row type is refused (CA validator rejects it, docs/specs/hybrid-xref.md R1).
    /// Kotlin identical.
    func testNewerFreeXrefStreamEntryHidesOlder() throws {
        func object5(_ newer: (UInt8, Int)) throws -> PdfObject { try PdfReader(Self.xrefStreamsDoc(newer)).object(PdfRef(id: 5, gen: 0)) }
        XCTAssertTrue(try object5((0, 0)).isNull, "type 0 (free)")
        XCTAssertTrue(try object5((1, 0)).isNull, "type 1 at offset 0")
        XCTAssertNil(try? PdfReader(Self.xrefStreamsDoc((3, 0))), "unknown type refused")
    }

    /// (Now: a newer classic table's free entry hides the older entry — the CA validator's `section()`.)
    func testClassicFreeEntryHidesOlder() throws {
        var b = Array("%PDF-1.4\n".utf8)
        let o1 = b.count
        b += Array("1 0 obj\n<< /Type /Catalog >>\nendobj\n".utf8)
        let o2 = b.count
        b += Array("2 0 obj\n(old)\nendobj\n".utf8)
        let xa = b.count
        b += Array(("xref\n0 3\n0000000000 65535 f \n" + String(format: "%010d 00000 n \n%010d 00000 n \n", o1, o2)
                    + "trailer\n<< /Size 3 /Root 1 0 R >>\n").utf8)
        let xb = b.count
        b += Array("xref\n2 1\n0000000000 00001 f \ntrailer\n<< /Size 3 /Root 1 0 R /Prev \(xa) >>\nstartxref\n\(xb)\n%%EOF\n".utf8)
        XCTAssertTrue(try PdfReader(b).object(PdfRef(id: 2, gen: 0)).isNull, "free entry hides the older one")
    }

    /// Shared hybrid-xref fixtures (`server/internal/validate/testdata/hybrid-xref/README.md`, Android identical): the
    /// reader opens exactly what the CA validator accepts at the xref level, so nothing it rejects is signable.
    /// Found by walking up from this file: CA repo `server/internal/validate/testdata/hybrid-xref`, public mirror
    /// `testdata/hybrid-xref` (scripts/publish-sdk-mirrors.sh copies it).
    func testHybridXrefFixtures() throws {
        var up = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        var found: URL?
        while found == nil && up.path != "/" {
            for rel in ["server/internal/validate/testdata/hybrid-xref", "testdata/hybrid-xref"] {
                let d = up.appendingPathComponent(rel)
                if found == nil && FileManager.default.fileExists(atPath: d.appendingPathComponent("README.md").path) { found = d }
            }
            up.deleteLastPathComponent()
        }
        let dir = try XCTUnwrap(found, "hybrid-xref fixtures not found")
        func load(_ name: String) throws -> [UInt8] { Array(try Data(contentsOf: dir.appendingPathComponent(name))) }
        for name in ["01-hybrid-base.pdf", "02-hybrid-signed-mobile.pdf", "04-hybrid-same-entry.pdf", "07-hybrid-later-modifies.pdf"] {
            let r = try PdfReader(try load(name))
            if name != "07-hybrid-later-modifies.pdf" {
                guard case .compressed(stream: 6, index: 0)? = r.xref[5] else { return XCTFail("\(name): 5 = \(String(describing: r.xref[5]))") }
            }
        }
        for name in ["03-hybrid-conflict.pdf", "05-hybrid-xrefstm-out-of-range.pdf", "06-hybrid-xrefstm-not-xref.pdf",
                     "08-hybrid-later-xrefstm-into-signed.pdf", "09-hybrid-stream-free-hides-older.pdf",
                     "10-hybrid-stm-beyond-size.pdf", "11-hybrid-stm-prev.pdf", "12-hybrid-stm-root.pdf",
                     "13-hybrid-xrefstm-alias.pdf", "14-hybrid-stm-container-beyond-size.pdf",
                     "15-hybrid-stm-gen-overflow.pdf", "16-hybrid-stm-duplicate-row.pdf",
                     "17-hybrid-table-duplicate-row.pdf", "18-plain-inuse-beyond-size.pdf",
                     "19-hybrid-same-section-free.pdf", "20-hybrid-stm-size-above-trailer.pdf",
                     "22-plain-startxref-outside-1024.pdf", "23-plain-junk-after-eof.pdf",
                     "25-plain-obj0-in-use.pdf", "26-hybrid-stm-obj0-type1.pdf", "27-plain-subsection-1-free.pdf",
                     "29-hybrid-stm-indirect-length.pdf", "30-plain-size-real.pdf",
                     "31-hybrid-stm-predictor-colors2-bpc16.pdf"] {
            XCTAssertNil(try? PdfReader(try load(name)), name)
        }
        // 28: ObjStm 6 has generation 1 — the file opens, object 5 inside it is not readable (containers are gen 0).
        XCTAssertThrowsError(try PdfReader(try load("28-hybrid-objstm-gen1.pdf")).object(PdfRef(id: 5, gen: 0)), "28")
        XCTAssertFalse(try PdfReader(try load("24-plain-valid.pdf")).encrypted, "24 control")
        // 21: /Encrypt only in the older section — the reader opens it, the signer refuses (validator: any section).
        XCTAssertTrue(try PdfReader(try load("21-plain-encrypt-older-section.pdf")).encrypted, "21 encrypted")
        XCTAssertThrowsError(try PdfIncremental(try load("21-plain-encrypt-older-section.pdf")), "21 not signable")
    }
}
