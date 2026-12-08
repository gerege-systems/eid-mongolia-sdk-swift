import Foundation

/// "Light" pre-checks before signing — exactly the Go reference `pades/PRECHECKS.md` (pades-client/1), in its order.
/// No chain/revocation/timestamp-trust checks here (that is the Go validator's job).
enum Prechecks {
    static let verifyURLPrefix = "https://ca.eidmongolia.mn/verify/"

    /// PRECHECKS.md #4–#10. (newDoc, revIndex, seals): unsigned → (true, 1, [:]); signed and acceptable → (false,
    /// signatures + 1, seals). `seals` = the checked e-Seal signatures (Sig dictionary object number → position;
    /// APPEARANCE_SPEC.md §6.6 docIdFromStamps — Go `stampSources`). `issuers` = eID issuing CAs (04, 05) + the current
    /// signer's issuer (chain[0]).
    static func inspect(_ doc: [UInt8], issuers: [X509Cert]) throws -> (Bool, Int, [Int: Int]) {
        let (r, root, objs) = try openObjects(doc)
        let sigs = objs.map { $0.dict }
        if sigs.isEmpty { return (true, 1, [:]) }
        guard sigs.count < EidPades.maxSignatures else {                                                     // #7
            throw EidPadesError(code: .pdfTooManySignatures, message: "too many signatures")
        }
        var parsed: [PriorSignature] = []
        for d in sigs {                                                                                      // #8
            guard let p = PriorSignature(d, reader: r, doc: doc) else {
                throw EidPadesError(code: .pdfPriorSignatureInvalid, message: "prior signature is invalid")
            }
            parsed.append(p)
        }
        var locked = docMDPP1(r, (try? r.resolve(root["Perms"]))?.dict.flatMap { try? r.resolve($0["DocMDP"]) }?.dict)
        for d in sigs where docMDPP1(r, d) { locked = true }
        if locked { throw EidPadesError(code: .pdfLocked, message: "document is certified with DocMDP P=1") }   // #9
        let hasDSS = (try? r.resolve(root["DSS"]))?.dict != nil
        for p in parsed where !(p.subFilter == "ETSI.CAdES.detached" && p.hasTimestamp && hasDSS &&             // #10
                                issuers.contains(where: { p.signer.isSigned(by: $0) })) {
            throw EidPadesError(code: .pdfForeignSignature, message: "document has a signature that is not an eID B-LT signature")
        }
        return (false, sigs.count + 1, stampSources(objs.map { $0.id }, parsed))
    }

    /// Go `stampSources` (APPEARANCE_SPEC.md §6.6 step 2.2): of the checked signatures ONLY those with an e-Seal
    /// certificate (`X509Cert.isSealCertificate`), Sig dictionary object number → position (1 + the number of checked
    /// signatures with a smaller ByteRange[2] + ByteRange[3] — PRECHECKS #6 revIndex). A citizen signature is never a
    /// docId source.
    static func stampSources(_ ids: [Int], _ parsed: [PriorSignature]) -> [Int: Int] {
        var out: [Int: Int] = [:]
        for (i, p) in parsed.enumerated() where X509Cert.isSealCertificate(der: p.signer.raw) {
            out[ids[i]] = 1 + parsed.filter { $0.end < p.end }.count
        }
        return out
    }

    /// PRECHECKS.md #4–#6 (Go `encrypted` + `scanSignatures`): the reader, the Catalog and the signature dictionaries.
    /// Shared by `prepare` and `suggestPlacement`.
    static func open(_ doc: [UInt8]) throws -> (PdfReader, PdfDict, [PdfDict]) {
        let (r, root, objs) = try openObjects(doc)
        return (r, root, objs.map { $0.dict })
    }

    /// `open` with each signature dictionary's object number.
    static func openObjects(_ doc: [UInt8]) throws -> (PdfReader, PdfDict, [(id: Int, dict: PdfDict)]) {
        let r: PdfReader
        do { r = try PdfReader(doc) } catch {
            if encryptedByScan(doc) { throw EidPadesError(code: .pdfEncrypted, message: "encrypted PDF") }  // #4
            throw EidPadesError(code: .pdfInvalid, message: "not a PDF or damaged: \(error)")              // #5
        }
        if r.encrypted { throw EidPadesError(code: .pdfEncrypted, message: "encrypted PDF") }  // any xref section
        guard let root = (try? r.resolve(r.trailer["Root"]))?.dict else {
            throw EidPadesError(code: .pdfInvalid, message: "Catalog missing")
        }
        return (r, root, signatureObjects(r))                                                                // #6
    }

    /// A /Reference entry (/TransformMethod /DocMDP or absent) with /TransformParams /P 1.
    static func docMDPP1(_ r: PdfReader, _ sig: PdfDict?) -> Bool {
        guard let sig, let refs = (try? r.resolve(sig["Reference"]))?.array else { return false }
        for e in refs {
            guard let d = (try? r.resolve(e))?.dict else { continue }
            let m = (try? r.resolve(d["TransformMethod"])) ?? .null
            guard m.isNull || m.nameValue == "DocMDP",
                  let tp = (try? r.resolve(d["TransformParams"]))?.dict,
                  case .int(1) = (try? r.resolve(tp["P"])) ?? .null else { continue }
            return true
        }
        return false
    }

    /// Objects with /ByteRange and /Contents (Go `vpage.HasSignatureObjects`), in object-number order.
    static func signatureDicts(_ r: PdfReader) -> [PdfDict] { signatureObjects(r).map { $0.dict } }

    /// `signatureDicts` with each dictionary's object number.
    static func signatureObjects(_ r: PdfReader) -> [(id: Int, dict: PdfDict)] {
        var out: [(id: Int, dict: PdfDict)] = []
        for id in r.xref.keys.sorted() {
            guard let d = (try? r.object(r.registeredRef(id)))?.dict else { continue }
            if !d["ByteRange"].isNull, !d["Contents"].isNull { out.append((id, d)) }
        }
        return out
    }

    /// CMS DER (first ASN.1 element of the hex /Contents) of every signature except the one at `excluding`,
    /// in object-number order (Go `validate.Extract` → `CMSSHA256`), with its revision end
    /// (ByteRange[2]+ByteRange[3] — Go `PriorRevisionSHA256` = sha256(doc[0:end])).
    static func priorSignatures(_ doc: [UInt8], excluding br: [Int]) -> [(cms: [UInt8], end: Int)] {
        guard let r = try? PdfReader(doc) else { return [] }
        var out: [(cms: [UInt8], end: Int)] = []
        for d in signatureDicts(r) {
            if let t = (try? r.resolve(d["Type"]))?.nameValue, t != "Sig" { continue }
            guard let arr = (try? r.resolve(d["ByteRange"]))?.array else { continue }
            let got = arr.compactMap { (try? r.resolve($0))?.intValue }.map(Int.init)
            if got == br { continue }
            if let der = PriorSignature.contentsDER(doc, got), let end = PriorSignature.revisionEnd(got, count: doc.count) {
                out.append((der, end))
            }
        }
        return out
    }

    /// /Encrypt reference or direct dictionary in the raw bytes (readers that cannot open AES-256 files) — PRECHECKS #4.
    static func encryptedByScan(_ doc: [UInt8]) -> Bool { Structure.hasEncryptRef(doc) }

    /// docId from the first eID signature's verification page (/Link /URI https://ca.eidmongolia.mn/verify/<uuid>).
    /// Objects in object-number order, each with the generation its xref entry records (PLACEMENT_SPEC §1a).
    static func docIDFromPage(_ doc: [UInt8], reader: PdfReader? = nil) -> String? {
        guard let r = reader ?? (try? PdfReader(doc)) else { return nil }
        for id in r.xref.keys.sorted() {
            let gen: Int
            if case .offset(_, let g) = r.xref[id]! { gen = g } else { gen = 0 }
            guard let d = (try? r.object(PdfRef(id: id, gen: gen)))?.dict,
                  (try? r.resolve(d["Subtype"]))?.nameValue == "Link",
                  let a = (try? r.resolve(d["A"]))?.dict, case .string(let u) = (try? r.resolve(a["URI"])) ?? .null else { continue }
            let s = String(decoding: u, as: UTF8.self)
            if s.hasPrefix(verifyURLPrefix), EidPades.isUUID(String(s.dropFirst(verifyURLPrefix.count))) {
                return String(s.dropFirst(verifyURLPrefix.count))
            }
        }
        return nil
    }

    /// The first line of a QR stamp's form stream (APPEARANCE_SPEC.md §5 step 6): docId = group 1, rev = group 2.
    static let stampMarker = try! NSRegularExpression(pattern:
        "^/EIDVerify <</URL \\(https://ca\\.eidmongolia\\.mn/verify/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/([1-9][0-9]?)\\)>> BDC\n")
    /// Bytes of the form stream read for the marker (99 + reserve).
    static let stampMarkerMax = 128

    /// Go `docIDFromStamps` (APPEARANCE_SPEC.md §6.6 step 2.2): the docId of the earliest-signed `/EIDVerify` marked
    /// stamp of a checked e-Seal signature (`seals`: Sig object number → position, from `inspect`). A widget is a
    /// dictionary of the latest xref (object-number order, generation from its xref entry) whose OWN `/FT` is `/Sig` and
    /// whose OWN `/V` is an indirect reference — matched raw, never resolved — to a registered e-Seal signature. Two
    /// passes: (1) count widgets per signature (an unreadable object is skipped); (2) only a signature with exactly ONE
    /// widget is read: `/AP` → dictionary, `/N` → stream, `/Filter` absent or a direct null, the first ≤ 128 of its
    /// `/Length` bytes start with `stampMarker` and the marker's rev = the signature's position. Smallest
    /// ByteRange[2] + ByteRange[3] wins (tie: lower Sig object number). nil when there is none. A read failure of a
    /// single-widget candidate's own /AP, /N, /Length, /DecodeParms or stream bytes throws (prepare → PDF_INVALID), even
    /// if another candidate was found. A hint for choosing the docId, not proof: the validator checks the result.
    static func docIDFromStamps(_ doc: [UInt8], seals: [Int: Int], reader: PdfReader? = nil) throws -> String? {
        if seals.isEmpty { return nil }
        let r = try reader ?? PdfReader(doc)
        // (1) count: e-Seal signature → number of widgets, the first widget.
        var widgets: [Int: Int] = [:], first: [Int: PdfDict] = [:]
        for id in r.xref.keys.sorted() {
            guard case .dict(let d)? = try? r.object(r.registeredRef(id)), case .ref(let v) = d["V"],
                  seals[v.id] != nil, r.xref[v.id] != nil, r.registeredRef(v.id) == v,
                  (try? r.resolve(d["FT"]))?.nameValue == "Sig" else { continue }
            widgets[v.id, default: 0] += 1
            if widgets[v.id] == 1 { first[v.id] = d }
        }
        // (2) single-widget signatures: read errors propagate.
        var best: (end: Int, obj: Int, id: String)?
        for (obj, n) in widgets where n == 1 {
            guard let w = first[obj], let rev = seals[obj] else { continue }
            let (docID, end) = try readStamp(r, widget: w, sig: r.registeredRef(obj), rev: rev)
            guard let docID, end >= 0 else { continue }
            if best == nil || end < best!.end || (end == best!.end && obj < best!.obj) { best = (end, obj, docID) }
        }
        return best?.id
    }

    /// Go `readStamp`: the marker docId of a single-widget e-Seal signature's stamp and the signature's
    /// ByteRange[2] + [3] (-1 when unreadable as integers).
    private static func readStamp(_ r: PdfReader, widget w: PdfDict, sig: PdfRef, rev: Int) throws -> (String?, Int) {
        let s = try r.object(sig)
        var end = -1
        if let br = try r.resolve(s.dict?["ByteRange"] ?? .null).array, br.count == 4,
           case .int(let b) = try r.resolve(br[2]), case .int(let c) = try r.resolve(br[3]),
           b >= 0, c >= 0, b <= Int64(r.bytes.count), c <= Int64(r.bytes.count) {
            end = Int(b + c)
        }
        guard case .dict(let ap) = try r.resolve(w["AP"]), case .stream(let n, let range) = try r.resolve(ap["N"]) else {
            return (nil, end)
        }
        // /Filter absent or a direct null (the parser drops a direct null); an indirect one, [], a name → no candidate.
        guard n.entries["Filter"] == nil else { return (nil, end) }
        _ = try r.resolve(n["DecodeParms"])
        // Go `n.Reader()` = SectionReader(offset, Key("Length").Int64()): a missing, real (`99.0`), non-integer or negative
        // /Length reads 0 bytes → no candidate; only a failure resolving it is an error.
        var length: Int64 = 0
        if case .int(let l) = try r.resolve(n["Length"]) { length = l }
        let take = min(Int(max(0, min(length, Int64(stampMarkerMax)))), r.bytes.count - range.lowerBound)
        let head = String(decoding: r.bytes[range.lowerBound..<(range.lowerBound + max(0, take))], as: UTF8.self)
        let ns = head as NSString
        guard let m = stampMarker.firstMatch(in: head, range: NSRange(location: 0, length: ns.length)),
              ns.substring(with: m.range(at: 2)) == String(rev) else { return (nil, end) }
        return (ns.substring(with: m.range(at: 1)), end)
    }
}

/// PRECHECKS #8: ByteRange [0 a b c] framing /Contents, the signed revision ends with %%EOF, the hex /Contents' first
/// ASN.1 SEQUENCE is a CMS SignedData with one SignerInfo whose messageDigest and signature verify.
struct PriorSignature {
    let signer: X509Cert
    let hasTimestamp: Bool
    let subFilter: String
    /// ByteRange[2] + ByteRange[3] — the end of the signed revision (orders the signatures, PRECHECKS #6).
    let end: Int

    init?(_ d: PdfDict, reader r: PdfReader, doc: [UInt8]) {
        guard let arr = (try? r.resolve(d["ByteRange"]))?.array, arr.count == 4 else { return nil }
        var br: [Int] = []
        for e in arr {
            guard case .int(let v) = (try? r.resolve(e)) ?? .null else { return nil }
            br.append(Int(v))
        }
        let a = br[1], b = br[2], c = br[3]
        // Each value bounded before any sum (a hostile ByteRange near Int.max must not trap on overflow).
        guard br[0] == 0, a > 0, a < doc.count, b <= doc.count, c >= 0, c <= doc.count, b > a + 1, b + c <= doc.count,
              doc[a] == 0x3C, doc[b - 1] == 0x3E else { return nil }
        var end = b + c
        while end > 0, doc[end - 1] == 0x0A || doc[end - 1] == 0x0D { end -= 1 }
        guard end >= 5, Array(doc[(end - 5)..<end]) == Array("%%EOF".utf8) else { return nil }
        guard let der = Self.contentsDER(doc, br), let el = try? DER.parse(der), el.tag == 0x30,
              let ci = try? el.children(), ci.count == 2, ci[0].oid == OID.signedData,
              let sd = try? ci[1].child(0).children(), sd.count >= 4,
              let signerInfos = sd.last, signerInfos.tag == 0x31,
              let sis = try? signerInfos.children(), sis.count == 1,
              let si = try? sis[0].children(), si.count >= 6 else { return nil }
        var certs: [X509Cert] = []
        if let cs = sd.first(where: { $0.tag == 0xA0 }) {
            certs = ((try? cs.children()) ?? []).compactMap { try? X509Cert(der: $0.bytes) }
        }
        guard let ias = try? si[1].children(), ias.count == 2,
              let s = certs.first(where: { $0.rawIssuer == ias[0].bytes && DER.minimal($0.serial) == ias[1].unsignedInteger }),
              si[3].tag == 0xA0, let digestAlg = try? si[2].child(0).oid,
              let sigAlg = try? si[4].child(0).oid, let sig = try? si[5].expect(0x04).contents else { return nil }
        var md: [UInt8]?
        for at in (try? si[3].children()) ?? [] {
            if let q = try? at.children(), q.count == 2, q[0].oid == OID.messageDigest { md = try? q[1].child(0).contents }
        }
        var signed = [UInt8]()
        signed.reserveCapacity(a + c)
        signed += doc[0..<a]
        signed += doc[b..<(b + c)]
        guard let want = Crypto.digest(digestAlg, signed), md == want else { return nil }
        var setAttrs = si[3].bytes
        setAttrs[0] = 0x31
        let alg = sigAlg == OID.ecPublicKey ? Crypto.ecdsaAlgorithm(digest: digestAlg) : TSA.signatureAlgorithm(sigAlg, digest: digestAlg)
        guard Crypto.verify(alg: alg, key: s, data: setAttrs, signature: sig) else { return nil }
        signer = s
        var ts = false
        if si.count > 6, si[6].tag == 0xA1 {
            for at in (try? si[6].children()) ?? [] where (try? at.child(0).oid) == OID.timeStampToken { ts = true }
        }
        hasTimestamp = ts
        subFilter = (try? r.resolve(d["SubFilter"]))?.nameValue ?? ""
        self.end = b + c
    }

    /// ByteRange[2] + ByteRange[3] when both lie inside a document of `count` bytes (bounded before the sum — a hostile
    /// ByteRange near Int.max must not trap); nil otherwise.
    static func revisionEnd(_ br: [Int], count: Int) -> Int? {
        guard br.count == 4, br[2] >= 0, br[2] <= count, br[3] >= 0, br[3] <= count, br[2] + br[3] <= count else { return nil }
        return br[2] + br[3]
    }

    /// The hex /Contents framed by ByteRange [0 a b c], decoded; its first ASN.1 element (zero padding dropped).
    static func contentsDER(_ doc: [UInt8], _ br: [Int]) -> [UInt8]? {
        guard br.count == 4 else { return nil }
        let a = br[1], b = br[2]
        guard a > 0, a < doc.count, b <= doc.count, b > a + 1, (b - a - 2) % 2 == 0 else { return nil }
        var raw = [UInt8]()
        raw.reserveCapacity((b - a - 2) / 2)
        var i = a + 1
        while i < b - 1 {
            guard let hi = PdfLexer.hexVal(doc[i]), let lo = PdfLexer.hexVal(doc[i + 1]) else { return nil }
            raw.append(hi << 4 | lo)
            i += 2
        }
        guard let el = try? DER.parse(raw[...]), el.tag == 0x30 else { return nil }
        return el.bytes
    }
}
