import Foundation
import zlib

/// Reads the cross-reference structure of a PDF (classic tables, xref streams, hybrid files, object streams)
/// and resolves indirect objects. Equivalent to the subset of digitorus/pdf the CA's PAdES writer uses.
final class PdfReader {
    enum XrefEntry: Equatable {
        case offset(Int, gen: Int)
        case compressed(stream: Int, index: Int)
    }

    let bytes: [UInt8]
    /// Header version, e.g. "1.3".
    let version: String
    /// Latest trailer (for an xref stream: its dictionary).
    let trailer: PdfDict
    /// `startxref` of the file — the new revision's /Prev.
    let startXref: Int
    /// The latest xref section is a stream (the new revision writes the same kind).
    let xrefIsStream: Bool
    /// Some xref section's trailer has /Encrypt (not only the latest — the CA validator rejects any; Android identical).
    let encrypted: Bool
    private(set) var xref: [Int: XrefEntry] = [:]
    private var cache: [PdfRef: PdfObject] = [:]
    /// Objects being parsed right now — re-entry guard (`object`): `3 0 obj <</Length 3 0 R>>` recursed without end.
    private var loading = Set<PdfRef>()
    static let maxLoading = 64
    private var objStmCache: [Int: (first: Int, offsets: [(Int, Int)], data: [UInt8])] = [:]

    var maxObjectID: Int { xref.keys.max() ?? 0 }

    /// Object `id` with the generation its xref entry records (0 for an object-stream member or an unknown id).
    func registeredRef(_ id: Int) -> PdfRef {
        if case .offset(_, let g)? = xref[id] { return PdfRef(id: id, gen: g) }
        return PdfRef(id: id, gen: 0)
    }

    init(_ data: [UInt8]) throws {
        bytes = data
        version = Self.headerVersion(data)
        guard let sx = Self.findStartXref(data) else { throw PdfError("startxref not found") }
        startXref = sx
        var seen = Set<Int>()
        var offset: Int? = sx
        var first: (PdfDict, Bool)?
        var entries: [Int: XrefEntry] = [:]
        var encrypted = false
        // A free row (table f / n at offset 0, stream type 0 / type 1 at offset 0) occupies its id — older sections
        // cannot fill it and the object reads as null (the CA validator's `section()`; Android identical).
        var hidden = Set<Int>()
        var stmFreeAbove = Set<Int>()  // ids a newer hybrid stream marked free (R4: an older in-use row is ambiguous)
        // R1: a section and an /XRefStm stream never share a start (after whitespace) — the validator's `starts`.
        var starts = Set<Int>()
        func claim(_ at: Int) throws {
            guard starts.insert(at).inserted else { throw PdfError("xref section reused") }
        }
        while let off = offset {
            // The CA validator: at most 128 sections, no loop, inside the file.
            guard !seen.contains(off), seen.count < 128, off >= 0, off < data.count else {
                throw PdfError("bad xref offset")
            }
            seen.insert(off)
            try claim(Self.gapEnd(data, off))
            let (dict, isStream, sectionEntries, sectionHidden) = try Self.readSection(data, at: off)
            if first == nil { first = (dict, isStream) }
            if !dict["Encrypt"].isNull { encrypted = true }
            // Hybrid file (ISO 32000-1 §7.5.8.4, docs/specs/hybrid-xref.md — the CA validator's rules, Android identical):
            // the stream fills ids the table does not list. Anything the validator rejects is refused here before
            // signing: a bad /XRefStm or stream dictionary (R1), an id in use in both with different rows or listed free
            // by the table and in use by the stream (R2), a stream free row hiding an older section's object (R4).
            var merged = sectionEntries
            var stmFree = Set<Int>()
            if !isStream, !dict["XRefStm"].isNull {
                guard case .int(let stmOff) = dict["XRefStm"], stmOff > 0, stmOff < Int64(data.count),
                      !seen.contains(Int(stmOff)) else { throw PdfError("bad /XRefStm") }
                seen.insert(Int(stmOff))
                try claim(Self.gapEnd(data, Int(stmOff)))
                let (sd, stm, extra, extraFree) = try Self.readSection(data, at: Int(stmOff))
                guard stm else { throw PdfError("/XRefStm is not an xref stream") }
                // R1: xref-stream keys; /Prev /Root /Info /ID only equal to the table trailer's (Word copies them),
                // /Size at most the trailer's.
                let allowed: Set<String> = ["Type", "Size", "W", "Index", "Length", "Filter", "DecodeParms", "Prev", "Root", "Info", "ID"]
                guard sd.entries.keys.allSatisfy(allowed.contains),
                      ["Prev", "Root", "Info", "ID"].allSatisfy({ sd[$0].isNull || Self.same(sd[$0], dict[$0]) }),
                      case .int(let ss) = sd["Size"], case .int(let ts) = dict["Size"], ss <= ts else {
                    throw PdfError("/XRefStm stream dictionary")
                }
                for (k, v) in extra {
                    if let t = merged[k] {
                        if t != v { throw PdfError("/XRefStm conflicts with the xref table") }
                    } else if sectionHidden.contains(k) {
                        throw PdfError("/XRefStm in use where the same table lists it free")
                    } else {
                        merged[k] = v
                    }
                }
                stmFree = extraFree.filter { merged[$0] == nil && !sectionHidden.contains($0) }
            }
            if merged.keys.contains(where: stmFreeAbove.contains) {
                throw PdfError("/XRefStm free row hides an older object")
            }
            for (k, v) in merged where entries[k] == nil && !hidden.contains(k) { entries[k] = v }
            hidden.formUnion(sectionHidden)
            for k in stmFree where entries[k] == nil && !hidden.contains(k) { stmFreeAbove.insert(k) }
            hidden.formUnion(stmFree)
            if dict["Prev"].isNull {
                offset = nil
            } else {
                guard case .int(let prev) = dict["Prev"], prev >= 0, prev < Int64(data.count) else { throw PdfError("bad /Prev") }
                offset = Int(prev)
            }
        }
        guard let (tr, isStream) = first else { throw PdfError("no xref") }
        // The CA validator's /Size rule for every file (docs/specs/hybrid-xref.md R1): the newest trailer has a direct
        // integer /Size, every in-use id is 1…/Size-1 and every object-stream container is below /Size — otherwise refuse
        // to sign (nextID would grow past /Size and the validator rejects the file).
        guard case .int(let size) = tr["Size"] else { throw PdfError("trailer /Size") }  // an integer, not a real
        for (id, e) in entries {
            var bad = id == 0 || Int64(id) >= size
            if case .compressed(let stm, _) = e, Int64(stm) >= size { bad = true }
            if bad { throw PdfError("xref entry beyond /Size") }
        }
        trailer = tr
        xrefIsStream = isStream
        self.encrypted = encrypted
        xref = entries
    }

    // MARK: - Structure

    static func headerVersion(_ b: [UInt8]) -> String {
        let marker = Array("%PDF-".utf8)
        let limit = min(b.count, 1024)
        guard limit >= marker.count, let at = b[0..<limit].firstRange(of: marker) else { return "" }
        var i = at.upperBound
        var s = ""
        while i < limit, (b[i] >= 0x30 && b[i] <= 0x39) || b[i] == 0x2E { s.append(Character(Unicode.Scalar(b[i]))); i += 1 }
        return s
    }

    /// The CA validator's `openView` tail (docs/specs/hybrid-xref.md R7, Android identical): the LAST `startxref` that
    /// starts in the final 1024 bytes (ISO 32000-1 Annex H: %%EOF within the last 1024 bytes), then gap, 1…18 digits
    /// (≤ file length), gap, `%%EOF`, and only TAB LF FF CR SP to the end.
    static func findStartXref(_ b: [UInt8]) -> Int? {
        let key = Array("startxref".utf8)
        let from = max(0, b.count - 1024)
        var i = b.count - key.count
        while i >= from, Array(b[i..<(i + key.count)]) != key { i -= 1 }
        guard i >= from, keyword(b, i, "startxref"), let (n, p1) = uint(b, gapEnd(b, i + key.count)), n <= b.count else {
            return nil
        }
        let p = gapEnd(b, p1)
        guard p + 5 <= b.count, Array(b[p..<(p + 5)]) == Array("%%EOF".utf8), gapEnd(b, p + 5) == b.count else { return nil }
        return n
    }

    /// One xref section (table + trailer, or xref stream) at `off`: its trailer / stream dictionary, whether it is a
    /// stream, its in-use entries, and the ids it lists free (table `f` / `n` at offset 0, stream type 0 / type 1 at
    /// offset 0) — a free row occupies its id like the CA validator's `section()` (older sections cannot fill it).
    /// Byte-for-byte the validator's checks (docs/specs/hybrid-xref.md R1, Android identical): only TAB LF FF CR SP before
    /// the section (no comment, no NUL); 20-byte table rows, offset ≤ file length, gen ≤ 65535; an id listed twice;
    /// xref stream /W 3 integers 0…7, /Index integer pairs, row counts within the data, no trailing data, row types 0/1/2.
    private static func readSection(_ b: [UInt8], at off: Int) throws -> (PdfDict, Bool, [Int: XrefEntry], Set<Int>) {
        let start = gapEnd(b, off)
        guard start < b.count, b[start] == 0x78 || (b[start] >= 0x30 && b[start] <= 0x39) else {
            throw PdfError("bad xref section start")
        }
        var out: [Int: XrefEntry] = [:]
        var free = Set<Int>()
        func set(_ id: Int, _ e: XrefEntry?) throws {
            guard id < maxObjectNumber else { throw PdfError("xref id beyond 2^23") }
            guard out[id] == nil, !free.contains(id) else { throw PdfError("duplicate xref row") }
            if let e { out[id] = e } else { free.insert(id) }
        }
        if keyword(b, start, "xref") {
            var p = start + 4
            while true {
                while p < b.count, PdfLexer.isWhite(b[p]) { p += 1 }
                if keyword(b, p, "trailer") { p += 7; break }
                guard let (first, p1) = uint(b, p) else { throw PdfError("bad xref subsection") }
                p = p1
                while p < b.count, PdfLexer.isWhite(b[p]) { p += 1 }
                // The validator's bounds, plus PRECHECKS #2b (every id below 2^21; Android identical).
                guard let (count, p2) = uint(b, p), first < maxObjectNumber, count <= maxObjectNumber,
                      first <= Int(Structure.maxXrefSize), count <= Int(Structure.maxXrefSize) - first else {
                    throw PdfError("bad xref subsection")
                }
                p = gapEnd(b, p2)
                for k in 0..<count {
                    guard p + 20 <= b.count else { throw PdfError("bad xref entry") }
                    let row = Array(b[p..<(p + 20)])
                    let eol = (row[18], row[19])
                    guard let o = digits(row, 0, 10), let g = digits(row, 11, 5), row[10] == 0x20, row[16] == 0x20,
                          eol == (0x20, 0x0A) || eol == (0x20, 0x0D) || eol == (0x0D, 0x0A), o <= b.count, g <= 65535,
                          row[17] == 0x6E || row[17] == 0x66 else { throw PdfError("bad xref entry") }
                    // Object 0 (R8): only a free row; a "1 N" subsection must not start with a free row (pdf.js renumbers).
                    guard !(first + k == 0 && row[17] != 0x66), !(first == 1 && k == 0 && row[17] == 0x66) else {
                        throw PdfError("xref object 0")
                    }
                    try set(first + k, row[17] == 0x6E && o > 0 ? .offset(o, gen: g) : nil)
                    p += 20
                }
            }
            var lx = PdfLexer(b, at: p)
            guard case .dict(let tr) = try lx.parseObject() else { throw PdfError("bad trailer") }
            return (tr, false, out, free)
        }
        // xref stream object
        let reader = try PdfReader.bare(b)
        let obj = try reader.parseIndirect(at: start, expect: nil)
        guard case .stream(let d, let range) = obj, d["Type"].nameValue == "XRef" else { throw PdfError("xref stream expected") }
        try strictXrefStream(b, at: start, d, range)
        let raw = try reader.decodedStream(obj, strict: true)
        func exact(_ x: PdfObject) -> Int? { if case .int(let v) = x, v >= 0, v <= Int64(Int32.max) { return Int(v) }; return nil }
        guard let wa = d["W"].array, wa.count == 3 else { throw PdfError("bad xref stream /W") }
        let w = try wa.map { x -> Int in
            guard let n = exact(x), n <= 7 else { throw PdfError("bad xref stream /W") }
            return n
        }
        guard case .int(let size) = d["Size"], size >= 0 else { throw PdfError("bad xref stream /Size") }
        var index: [PdfObject] = [.int(0), .int(size)]
        if !d["Index"].isNull {
            guard let ix = d["Index"].array, ix.count % 2 == 0 else { throw PdfError("bad xref stream /Index") }
            index = ix
        }
        let rowLen = w.reduce(0, +)
        guard rowLen > 0 else { throw PdfError("bad xref stream /W") }
        var p = 0
        func field(_ n: Int) -> Int {
            var v = 0
            for _ in 0..<n { v = v << 8 | Int(raw[p]); p += 1 }
            return v
        }
        for pair in stride(from: 0, to: index.count, by: 2) {
            guard case .int(let first) = index[pair], case .int(let count) = index[pair + 1], first >= 0,
                  first < Int64(maxObjectNumber), count >= 0, count <= Int64((raw.count - p) / rowLen),
                  first <= Structure.maxXrefSize, count <= Structure.maxXrefSize - first else {
                throw PdfError("bad xref stream /Index")
            }
            for k in 0..<Int(count) {
                let type = w[0] > 0 ? field(w[0]) : 1
                let f2 = field(w[1]), f3 = field(w[2])
                let id = Int(first) + k
                guard id != 0 || type == 0 else { throw PdfError("xref object 0") }  // R8
                switch type {
                case 0: try set(id, nil)
                // Bounds: gen ≤ 65535, ObjStm number and index < 2^23 — no reader may truncate them into another object.
                case 1:
                    guard f3 <= 65535 else { throw PdfError("xref stream generation") }
                    try set(id, f2 > 0 ? .offset(f2, gen: f3) : nil)
                case 2:
                    guard f2 < maxObjectNumber, f3 < maxObjectNumber else { throw PdfError("xref stream object stream entry") }
                    try set(id, .compressed(stream: f2, index: f3))
                default: throw PdfError("xref stream row type")
                }
            }
        }
        guard p == raw.count else { throw PdfError("xref stream trailing data") }
        return (d, true, out, free)
    }

    /// The validator's `pdfEqual` for trailer values copied into an /XRefStm dictionary (integers, references, strings,
    /// names, arrays of those; anything else is unequal).
    static func same(_ a: PdfObject, _ b: PdfObject) -> Bool {
        switch (a, b) {
        case (.int(let x), .int(let y)): return x == y
        case (.ref(let x), .ref(let y)): return x == y
        case (.string(let x), .string(let y)): return x == y
        case (.name(let x), .name(let y)): return x == y
        case (.array(let x), .array(let y)): return x.count == y.count && zip(x, y).allSatisfy { same($0, $1) }
        default: return false
        }
    }

    /// The validator's `indirect(nil)` framing for an xref stream (R8, Android identical): `N G obj` (N < 2^23, G ≤ 65535,
    /// white space without comments), a direct integer /Length that is the exact data length, `stream` + (CR)LF,
    /// `endstream`, `endobj` — no indirect /Length, no scan-to-endstream fallback.
    static func strictXrefStream(_ b: [UInt8], at start: Int, _ d: PdfDict, _ range: Range<Int>) throws {
        func white(_ p: Int) -> Int {
            var p = p
            while p < b.count, PdfLexer.isWhite(b[p]) { p += 1 }
            return p
        }
        guard let (n, p1) = uint(b, start), n < maxObjectNumber, let (g, p2) = uint(b, white(p1)), g <= 65535,
              keyword(b, white(p2), "obj"), case .int(let len) = d["Length"], len >= 0, range.count == Int(len) else {
            throw PdfError("xref stream framing")
        }
        let lb = range.lowerBound
        guard lb >= 1, b[lb - 1] == 0x0A else { throw PdfError("xref stream framing") }
        var kwEnd = lb - 1
        if kwEnd >= 1, b[kwEnd - 1] == 0x0D { kwEnd -= 1 }
        let es = white(range.upperBound)
        guard kwEnd >= 6, Array(b[(kwEnd - 6)..<kwEnd]) == Array("stream".utf8), keyword(b, es, "endstream") else {
            throw PdfError("xref stream framing")
        }
        var lx = PdfLexer(b, at: es + 9)
        lx.skipWhite()
        guard keyword(b, lx.pos, "endobj") else { throw PdfError("xref stream framing") }
    }

    /// The CA validator's object-number bound (`maxObjectNumber`).
    static let maxObjectNumber = 1 << 23

    /// Position after TAB LF FF CR SP at `off` (the validator's `skipGap`: no NUL, no comment).
    static func gapEnd(_ b: [UInt8], _ off: Int) -> Int {
        var p = max(0, min(off, b.count))
        while p < b.count, b[p] == 9 || b[p] == 10 || b[p] == 12 || b[p] == 13 || b[p] == 32 { p += 1 }
        return p
    }

    /// `k` at `at`, followed by white space, a delimiter or the end (the validator's `keyword`).
    static func keyword(_ b: [UInt8], _ at: Int, _ k: String) -> Bool {
        let kb = Array(k.utf8)
        guard at >= 0, at + kb.count <= b.count, Array(b[at..<(at + kb.count)]) == kb else { return false }
        let e = at + kb.count
        return e == b.count || PdfLexer.isWhite(b[e]) || PdfLexer.isDelim(b[e])
    }

    /// 1…18 decimal digits at `at` (the validator's `uint`).
    static func uint(_ b: [UInt8], _ at: Int) -> (Int, Int)? {
        var p = at, v = 0
        while p < b.count, b[p] >= 0x30, b[p] <= 0x39, p - at < 19 { v = v * 10 + Int(b[p] - 0x30); p += 1 }
        guard p > at, p - at <= 18, !(p < b.count && b[p] >= 0x30 && b[p] <= 0x39) else { return nil }
        return (v, p)
    }

    /// Exactly `n` decimal digits at `at` of `row`.
    static func digits(_ row: [UInt8], _ at: Int, _ n: Int) -> Int? {
        var v = 0
        for c in row[at..<(at + n)] {
            guard c >= 0x30, c <= 0x39 else { return nil }
            v = v * 10 + Int(c - 0x30)
        }
        return v
    }

    /// A reader with no xref (used to parse an xref stream object by offset).
    private init(bare b: [UInt8]) {
        bytes = b; version = ""; trailer = PdfDict(); startXref = 0; xrefIsStream = false; encrypted = false
    }
    private static func bare(_ b: [UInt8]) throws -> PdfReader { PdfReader(bare: b) }

    // MARK: - Objects

    /// The object a reference points to; `.null` when it does not exist (ISO 32000-1 §7.3.10).
    func object(_ ref: PdfRef) throws -> PdfObject {
        if let hit = cache[ref] { return hit }
        guard let entry = xref[ref.id] else { return .null }
        // A stream's /Length (or its object stream) may refer back to an object still being parsed — `3 0 obj
        // <</Length 3 0 R>>` recursed until the stack overflowed (a crash, past every catch). Re-entry and chains deeper
        // than 64 throw instead; the /Length lookup then falls back to scanning for endstream (Go's lazy /Length).
        guard loading.count < Self.maxLoading, loading.insert(ref).inserted else {
            throw PdfError("object \(ref.id) refers to itself")
        }
        defer { loading.remove(ref) }
        let obj: PdfObject
        switch entry {
        case .offset(let off, let gen):
            guard gen == ref.gen else { return .null }
            obj = try parseIndirect(at: off, expect: ref.id)
        case .compressed(let stm, let idx):
            guard ref.gen == 0 else { return .null }
            obj = try objectFromStream(stm, index: idx, id: ref.id)
        }
        cache[ref] = obj
        return obj
    }

    /// Follows references (bounded).
    func resolve(_ o: PdfObject) throws -> PdfObject {
        var cur = o
        var n = 0
        while case .ref(let r) = cur {
            n += 1
            guard n < 16 else { throw PdfError("reference loop") }
            cur = try object(r)
        }
        return cur
    }

    /// `dict[key]` resolved.
    func get(_ d: PdfDict, _ key: String) throws -> PdfObject { try resolve(d[key]) }

    fileprivate func parseIndirect(at off: Int, expect id: Int?) throws -> PdfObject {
        guard off >= 0, off < bytes.count else { throw PdfError("object offset out of range") }
        var lx = PdfLexer(bytes, at: off)
        guard let n = Int(lx.word() ?? ""), Int(lx.word() ?? "") != nil else { throw PdfError("bad object header at \(off)") }
        if let id, n != id { throw PdfError("object \(id) not at its xref offset") }
        try lx.expect("obj")
        let obj = try lx.parseObject()
        guard case .dict(let d) = obj else { return obj }
        lx.skipWhite()
        guard let (w, end) = lx.peekWord(at: lx.pos), w == "stream" else { return obj }
        var start = end
        if start < bytes.count, bytes[start] == 0x0D { start += 1 }
        if start < bytes.count, bytes[start] == 0x0A { start += 1 }
        // /Length is attacker-controlled int64: compared in 64 bits against the bytes left before any Int arithmetic
        // (`start + length` trapped on /Length 9223372036854775807).
        var length: Int64 = -1
        if let l = d["Length"].intValue { length = l }
        else if case .ref(let r) = d["Length"], let l = try? resolve(.ref(r)).intValue { length = l }
        if length >= 0, length <= Int64(bytes.count - start), Self.endstreamFollows(bytes, at: start + Int(length)) {
            return .stream(d, start..<(start + Int(length)))
        }
        // Wrong /Length: up to "endstream".
        let key = Array("endstream".utf8)
        guard let r = bytes[start...].firstRange(of: key) else { throw PdfError("endstream not found") }
        var e = r.lowerBound
        if e > start, bytes[e - 1] == 0x0A { e -= 1 }
        if e > start, bytes[e - 1] == 0x0D { e -= 1 }
        return .stream(d, start..<e)
    }

    /// The dictionary of object `id` at `off` without resolving anything (no /Length lookup) and whether a stream
    /// follows — for the object-stream graph check (`Structure.checkObjStmGraph`). nil when it does not parse.
    func rawHeader(at off: Int, id: Int) -> (PdfDict, Bool)? {
        guard off >= 0, off < bytes.count else { return nil }
        var lx = PdfLexer(bytes, at: off)
        guard Int(lx.word() ?? "") == id, Int(lx.word() ?? "") != nil, (try? lx.expect("obj")) != nil,
              case .dict(let d)? = try? lx.parseObject() else { return nil }
        lx.skipWhite()
        return (d, lx.peekWord(at: lx.pos)?.0 == "stream")
    }

    private static func endstreamFollows(_ b: [UInt8], at p: Int) -> Bool {
        var lx = PdfLexer(b, at: p)
        return lx.word() == "endstream"
    }

    private func objectFromStream(_ stm: Int, index: Int, id: Int) throws -> PdfObject {
        if objStmCache[stm] == nil {
            let s = try object(PdfRef(id: stm, gen: 0))
            guard case .stream(let d, _) = s, d["Type"].nameValue == "ObjStm",
                  let n = d["N"].intValue, let first = d["First"].intValue, n >= 0, n < 1 << 20 else {
                throw PdfError("bad object stream \(stm)")
            }
            let data = try decodedStream(s, strict: true)
            var lx = PdfLexer(data)
            var offsets: [(Int, Int)] = []
            // Go: `id, _ := readToken().(int64)` per pair — a non-integer (or out-of-range) token is 0, also a delimiter,
            // string or name token (`headerToken`), and the header scan stops at the end of the data or at a token Go's
            // lexer rejects; an unusable offset fails only the member that uses it (below), not the stream.
            for _ in 0..<n {
                guard let w1 = lx.headerToken(), let w2 = lx.headerToken() else { break }
                offsets.append((Int(w1) ?? 0, Int(w2) ?? 0))
            }
            objStmCache[stm] = (Int(first), offsets, data)
        }
        guard let entry = objStmCache[stm], index >= 0, index < entry.offsets.count, entry.offsets[index].0 == id else {
            throw PdfError("object \(id) not in object stream \(stm)")
        }
        // /First and the header offset are attacker-controlled: bounded before the sum (no overflow trap).
        let off = entry.offsets[index].1
        guard entry.first >= 0, entry.first <= entry.data.count, off >= 0, off <= entry.data.count - entry.first else {
            throw PdfError("object \(id) offset outside object stream \(stm)")
        }
        var lx = PdfLexer(entry.data, at: entry.first + off)
        return try lx.parseObject()
    }

    // MARK: - Stream data

    /// Decoded data of a stream (FlateDecode with PNG predictors, or unfiltered).
    /// `strict` (xref streams and object streams): exactly the CA validator's `pdfBudget.decode` (docs/specs/hybrid-xref.md
    /// R9, Android identical) — /Filter direct: none, /FlateDecode or a one-element array of it; /DecodeParms direct: none,
    /// a dict or a one-element array of one; /Predictor 1 or 10…15 (integers), then /Columns 1…65536, /Colors 1,
    /// /BitsPerComponent 8, whole PNG rows only.
    func decodedStream(_ s: PdfObject, strict: Bool = false) throws -> [UInt8] {
        guard case .stream(let d, let range) = s else { throw PdfError("not a stream") }
        if strict { try Self.validatorDecodeParams(d, inflated: { try Zlib.inflate(Array(bytes[range])) }) }
        var data = Array(bytes[range])
        let filters: [PdfObject]
        switch try resolve(d["Filter"]) {
        case .null: filters = []
        case .name(let n): filters = [.name(n)]
        case .array(let a): filters = a
        default: throw PdfError("bad /Filter")
        }
        var parms: [PdfObject]
        switch try resolve(d["DecodeParms"]) {
        case .array(let a): parms = a
        case .dict(let p): parms = [.dict(p)]
        default: parms = []
        }
        for (i, f) in filters.enumerated() {
            guard f.nameValue == "FlateDecode" || f.nameValue == "Fl" else {
                throw PdfError("unsupported filter \(f.nameValue ?? "?")")
            }
            data = try Zlib.inflate(data)
            if i < parms.count, let p = try resolve(parms[i]).dict {
                data = try Self.unpredict(data, p)
            }
        }
        return data
    }

    /// The validator's decode preconditions (see `decodedStream(strict:)`); `inflated` gives the inflated data to check
    /// that the PNG rows are whole.
    private static func validatorDecodeParams(_ d: PdfDict, inflated: () throws -> [UInt8]) throws {
        func single(_ v: PdfObject) throws -> PdfObject {
            switch v {
            case .ref: throw PdfError("indirect stream filter parameters")
            case .array(let a) where a.isEmpty: return .null
            case .array(let a) where a.count == 1: return a[0]
            case .array: throw PdfError("more than one stream filter")
            default: return v
            }
        }
        let filter = try single(d["Filter"])
        if filter.isNull { return }
        guard case .name("FlateDecode") = filter else { throw PdfError("stream filter") }
        let parms = try single(d["DecodeParms"])
        if parms.isNull { return }
        guard case .dict(let pd) = parms else { throw PdfError("stream /DecodeParms") }
        func intOr(_ k: String, _ def: Int64) -> Int64 {
            switch pd[k] {
            case .null: return def
            case .int(let v): return v
            default: return -1
            }
        }
        let pred = intOr("Predictor", 1), cols = intOr("Columns", 1)
        if pred == 1 { return }
        guard (10...15).contains(pred), (1...(1 << 16)).contains(cols), intOr("Colors", 1) == 1,
              intOr("BitsPerComponent", 8) == 8 else { throw PdfError("stream predictor parameters") }
        guard try inflated().count % Int(cols + 1) == 0 else { throw PdfError("partial PNG row") }
    }

    private static func unpredict(_ data: [UInt8], _ p: PdfDict) throws -> [UInt8] {
        let predictor = Int(p["Predictor"].intValue ?? 1)
        guard predictor >= 10 else {
            if predictor == 1 { return data }
            throw PdfError("unsupported predictor \(predictor)")
        }
        let colors = p["Colors"].intValue ?? 1, bpc = p["BitsPerComponent"].intValue ?? 8
        let columns = p["Columns"].intValue ?? 1
        // Bounded before multiplying (attacker int64s overflowed `colors * bpc * columns`).
        guard (1...256).contains(colors), (1...32).contains(bpc), columns >= 1, columns <= 1 << 26 else {
            throw PdfError("bad predictor parameters")
        }
        let bpp = max(1, Int(colors * bpc) / 8)
        let rowLen = Int((colors * bpc * columns + 7) / 8)
        guard rowLen > 0 else { throw PdfError("bad predictor parameters") }
        if rowLen >= data.count { return [] }  // no complete row (no row buffer allocated for a hostile /Columns)
        var out: [UInt8] = []
        out.reserveCapacity(data.count)
        var prev = [UInt8](repeating: 0, count: rowLen)
        var i = 0
        while i + 1 + rowLen <= data.count {
            let type = data[i]
            var row = Array(data[(i + 1)..<(i + 1 + rowLen)])
            for x in 0..<rowLen {
                let a = x >= bpp ? Int(row[x - bpp]) : 0
                let b = Int(prev[x])
                let c = x >= bpp ? Int(prev[x - bpp]) : 0
                let add: Int
                switch type {
                case 0: add = 0
                case 1: add = a
                case 2: add = b
                case 3: add = (a + b) / 2
                case 4:
                    let pp = a + b - c, pa = abs(pp - a), pb = abs(pp - b), pc = abs(pp - c)
                    add = (pa <= pb && pa <= pc) ? a : (pb <= pc ? b : c)
                default: throw PdfError("bad PNG predictor row")
                }
                row[x] = UInt8((Int(row[x]) + add) & 0xFF)
            }
            out.append(contentsOf: row)
            prev = row
            i += 1 + rowLen
        }
        return out
    }
}

/// zlib (RFC 1950) inflate via the system libz (reading only — written streams are uncompressed, decision 2026-10-14).
enum Zlib {
    static func inflate(_ input: [UInt8], limit: Int = 64 << 20) throws -> [UInt8] {
        var s = z_stream()
        guard inflateInit_(&s, zlibVersion(), Int32(MemoryLayout<z_stream>.size)) == Z_OK else { throw PdfError("inflateInit") }
        defer { inflateEnd(&s) }
        var out: [UInt8] = []
        var chunk = [UInt8](repeating: 0, count: 64 << 10)
        var src = input
        let status: Int32 = src.withUnsafeMutableBufferPointer { inBuf -> Int32 in
            s.next_in = inBuf.baseAddress
            s.avail_in = uInt(inBuf.count)
            var rc: Int32 = Z_OK
            repeat {
                rc = chunk.withUnsafeMutableBufferPointer { outBuf -> Int32 in
                    s.next_out = outBuf.baseAddress
                    s.avail_out = uInt(outBuf.count)
                    return zlib.inflate(&s, Z_NO_FLUSH)
                }
                let produced = chunk.count - Int(s.avail_out)
                out.append(contentsOf: chunk[0..<produced])
                if out.count > limit { return Z_MEM_ERROR }
                if rc == Z_BUF_ERROR && s.avail_in == 0 { return Z_STREAM_END }   // truncated: keep what we have
            } while rc == Z_OK
            return rc
        }
        guard status == Z_STREAM_END else { throw PdfError("FlateDecode failed (\(status))") }
        return out
    }
}
