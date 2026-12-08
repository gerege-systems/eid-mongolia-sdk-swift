#!/usr/bin/env python3
"""Regenerates the hybrid-xref fixtures (docs/specs/hybrid-xref.md). Deterministic: no time, no randomness.

Run from this directory: python3 -I gen.py. The .pdf files are the contract; this script only documents how
they were built. Keep the output byte-identical when editing (other SDKs copy the files).

The base layout replicates real Microsoft Word hybrid output (Word 2016 / Word for Microsoft 365, checked
2026-12-08 on two private files that are NOT in the repo): objects, then the xref stream, then an older FULL
classic table (type-2 objects and the stream itself marked f), then the newest section = an EMPTY table
`xref\r\n0 0\r\n` whose trailer has /Prev (older table) and /XRefStm. The stream dictionary has no /Index and
copies /Root /Info /ID; its /Size is one less than the trailer's. CRLF line ends.
"""
import struct
import zlib

HEADER = b"%PDF-1.7\r\n%\xb5\xb5\xb5\xb5\r\n"
ID = b"[<0123456789ABCDEF0123456789ABCDEF><0123456789ABCDEF0123456789ABCDEF>]"
TRAILER_SIZE = 10  # objects 0..8 + one more, as Word writes


def obj(num, body):
    return b"%d 0 obj\r\n%s\r\nendobj\r\n" % (num, body)


def stream(dict_, data):
    return b"<<%s/Length %d>>\r\nstream\r\n%s\r\nendstream" % (dict_, len(data), data)


def xref_stream(num, size, rows, extra=b"", w3=2, index=None, flate=False, png=None):
    """rows: list of (objnum, type, f2, f3) in row order; W [1 4 w3]; /Index only when given.
    png: /DecodeParms dict bytes — each xref row becomes one PNG row with filter type 0 (None)."""
    data = b"".join(struct.pack(">BI", r[1], r[2]) + r[3].to_bytes(w3, "big") for r in rows)
    if png is not None:
        rl = 5 + w3
        data = b"".join(b"\x00" + data[i:i + rl] for i in range(0, len(data), rl))
    d = b"/Type/XRef/Size %d/W[1 4 %d]" % (size, w3)
    if index is not None:
        d += b"/Index[" + b" ".join(b"%d %d" % p for p in index) + b"]"
    d += extra
    if flate:
        data = zlib.compress(data, 9)
        d += b"/Filter/FlateDecode"
    if png is not None:
        d += b"/DecodeParms" + png
    return obj(num, stream(d, data))


def table(rows, eol=b"\r\n"):
    """rows: list of (objnum, offset, gen, 'n'|'f'); consecutive ids share a subsection; 20-byte rows."""
    out = b"xref" + eol
    runs = []
    for r in rows:
        if runs and r[0] == runs[-1][-1][0] + 1:
            runs[-1].append(r)
        else:
            runs.append([r])
    for run in runs:
        out += b"%d %d" % (run[0][0], len(run)) + eol
        for num, off, gen, kind in run:
            out += b"%010d %05d %s" % (off, gen, kind.encode()) + eol
    return out


def base(conflict=False, same=False, same_free=False, dup_table=False, dup_stm=False, xrefstm=None,
         stm_target_content=False, stm_size=TRAILER_SIZE - 1, row_beyond=False, stm_extra=None, container=6, gen7=0,
         hide4=False, obj0_used=False, stm_gen=0, xref_len=None, png=None):
    """Word-layout hybrid. Returns (bytes, top table offset, xref stream offset, older table offset)."""
    b = bytearray(HEADER)
    offs = {}

    def put(num, body):
        offs[num] = len(b)
        b.extend(obj(num, body))

    put(1, b"<</Type/Catalog/Pages 2 0 R>>")
    put(2, b"<</Type/Pages/Count 1/Kids[3 0 R]>>")
    put(3, b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Resources<</Font<</F1 5 0 R>>>>/Contents 4 0 R>>")
    put(4, stream(b"", b"BT /F1 12 Tf 72 720 Td (signed) Tj ET"))
    members = b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"
    head = b"5 0 "
    if stm_gen:
        offs[6] = len(b)
        b.extend(b"6 %d obj\r\n%s\r\nendobj\r\n" % (stm_gen, stream(b"/Type/ObjStm/N 1/First %d" % len(head), head + members)))
    else:
        put(6, stream(b"/Type/ObjStm/N 1/First %d" % len(head), head + members))
    put(8, b"<</Producer(synthetic hybrid fixture)>>")
    xs = len(b)
    rows = [(0, 1 if obj0_used else 0, 0, 65535), (1, 1, offs[1], 0), (2, 1, offs[2], 0), (3, 1, offs[3], 0),
            (4, 0 if hide4 else 1, 0 if hide4 else offs[4], 0), (5, 2, container, 0), (6, 1, offs[6], stm_gen),
            (7, 1, xs, gen7), (8, 1, offs[8], 0)]
    index = None
    if dup_stm:
        rows.append((5, 2, container, 0))
        index = [(0, 9), (5, 1)]
    if row_beyond:
        rows.append((TRAILER_SIZE, 1, offs[1], 0))
        index = [(0, 9), (TRAILER_SIZE, 1)]
    extra = b"/Root 1 0 R/Info 8 0 R/ID" + ID if stm_extra is None else stm_extra
    xsb = xref_stream(7, stm_size, rows, extra, w3=3 if png else w3_of(gen7), index=index, flate=True, png=png)
    if xref_len is not None:  # /Length replaced by an indirect reference (pdf.js / mobile scan to endstream)
        xsb = xsb.replace(b"/Length %d" % (len(xsb.split(b"stream\r\n", 1)[1].rsplit(b"\r\nendstream", 1)[0])), xref_len, 1)
    b.extend(xsb)
    older = len(b)
    trows = [(0, 0, 65535, "f"), (1, offs[1], 0, "n"), (2, offs[2], 0, "n"), (3, offs[3], 0, "n"),
             (4, offs[4], 0, "n"), (5, 0, 0, "f"), (6, offs[6], stm_gen, "n"), (7, 0, 0, "f"), (8, offs[8], 0, "n"),
             (9, 0, 0, "f")]
    b.extend(table(trows))
    b.extend(b"trailer\r\n<</Size %d/Root 1 0 R/Info 8 0 R/ID%s>>\r\n" % (TRAILER_SIZE, ID))
    top = len(b)
    toprows = []
    if conflict:
        toprows.append((4, offs[3], 0, "n"))  # in use in both, different offset
    if same:
        toprows.append((4, offs[4], 0, "n"))  # identical to the stream row: allowed
    if same_free:
        toprows.append((5, 0, 1, "f"))  # free in this table, in use (ObjStm) in this section's stream
    if dup_table:
        toprows += [(4, offs[4], 0, "n"), (4, offs[4], 0, "n")]
    b.extend(table(toprows) if toprows else b"xref\r\n0 0\r\n")
    stm = xrefstm if xrefstm is not None else (offs[4] if stm_target_content else xs)
    b.extend(b"trailer\r\n<</Size %d/Root 1 0 R/Info 8 0 R/ID%s /Prev %d/XRefStm %d>>\r\nstartxref\r\n%d\r\n%%%%EOF\r\n"
             % (TRAILER_SIZE, ID, older, stm, top))
    return bytes(b), top, xs, older


def plain(size, trailer_extra=b""):
    """Plain classic file: 1 Catalog, 2 Pages, 3 Page, 4 content; returns (bytes, table offset)."""
    out = bytearray(b"%PDF-1.7\n")
    po = {}
    for num, body in ((1, b"<</Type/Catalog/Pages 2 0 R>>"), (2, b"<</Type/Pages/Count 1/Kids[3 0 R]>>"),
                      (3, b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R>>"),
                      (4, b"<</Length 5>>\nstream\nBT ET\nendstream")):
        po[num] = len(out)
        out += b"%d 0 obj\n%s\nendobj\n" % (num, body)
    px = len(out)
    out += table([(0, 0, 65535, "f")] + [(n, po[n], 0, "n") for n in (1, 2, 3, 4)], eol=b" \n")
    out += b"trailer\n<</Size %d/Root 1 0 R%s>>\nstartxref\n%d\n%%%%EOF\n" % (size, trailer_extra, px)
    return out, px


def w3_of(gen7):
    return 3 if gen7 > 65535 else 2


# ── 02 mobile signature update (iOS/Android PadesSignature.prepare + PdfIncremental.finish, invisible) ─────────
# Shape: base + "\n"; each object "\nN 0 obj\n…\nendobj\n"; "\n" + classic table (CRLF rows, one subsection per
# run) + trailer "<< /Size N /Root R 0 R /Info I 0 R /ID [<a> <b>] /Prev P >>" — no /XRefStm, new Catalog number.
def mobile_sign(doc, prev, first_id=TRAILER_SIZE):
    out = bytearray(doc)
    out += b"\n"
    entries = []
    sig, widget, cat = first_id, first_id + 1, first_id + 2

    def write(num, body):
        out.extend(b"\n")
        entries.append((num, len(out)))
        out.extend(b"%d 0 obj\n" % num + body + b"\nendobj\n")

    contents = b"<" + b"0" * 64 + b">"
    sig_body = (b"<<\n /Type /Sig\n /Filter /Adobe.PPKLite\n /SubFilter /ETSI.CAdES.detached\n /ByteRange "
                + b"[0 AAAAAAAAAA BBBBBBBBBB CCCCCCCCCC]" + b"\n /Contents " + contents
                + b"\n /M (D:20261207120000+08'00')\n>>")
    write(sig, sig_body)
    write(widget, b"<<\n  /Type /Annot\n  /Subtype /Widget\n  /Rect [0 0 0 0]\n  /P 3 0 R\n  /F 132\n  /FT /Sig\n"
                  b"  /T (Signature 1)\n  /V %d 0 R\n>>" % sig)
    write(3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R /Annots [%d 0 R] >>" % widget)
    write(cat, b"<<\n  /Type /Catalog\n  /Pages 2 0 R\n  /AcroForm << /Fields [%d 0 R] /SigFlags 3 >>\n>>" % widget)
    out += b"\n"
    x = len(out)
    entries.sort()
    out += b"xref\n"
    runs = []
    for num, off in entries:
        if runs and num == runs[-1][-1][0] + 1:
            runs[-1].append((num, off))
        else:
            runs.append([(num, off)])
    for run in runs:
        out += b"%d %d\n" % (run[0][0], len(run))
        for _, off in run:
            out += b"%010d 00000 n\r\n" % off
    idhex = b"[<0123456789abcdef0123456789abcdef> <0123456789abcdef0123456789abcdef>]"
    out += b"trailer\n<< /Size %d /Root %d 0 R /Info 8 0 R /ID %s /Prev %d >>\nstartxref\n%d\n%%%%EOF\n" % (
        cat + 1, cat, idhex, prev, x)
    c_at = out.index(contents)
    a, bb = c_at, c_at + len(contents)
    c = len(out) - bb
    for ph, val in ((b"AAAAAAAAAA", a), (b"BBBBBBBBBB", bb), (b"CCCCCCCCCC", c)):
        out = out.replace(ph, b"%010d" % val, 1)
    return bytes(out), x


# ── later hybrid section (Word-style: empty table + /XRefStm) appended after a file ───────────────────────────
def later_hybrid(doc, prev, size, objs, stm_rows_extra=(), xrefstm_at=None, stm_num=None, root=1):
    """objs: {num: body}, listed ONLY in the new xref stream (type 1)."""
    out = bytearray(doc)
    out += b"\r\n"
    offs = {}
    for num in sorted(objs):
        offs[num] = len(out)
        out += obj(num, objs[num])
    stm_num = stm_num or size
    xs = len(out)
    rows = [(n, 1, offs[n], 0) for n in sorted(offs)] + [(stm_num, 1, xs, 0)] + list(stm_rows_extra)
    new_size = max([size, stm_num + 1] + [r[0] + 1 for r in rows])
    out += xref_stream(stm_num, new_size, rows, index=[(r[0], 1) for r in rows])
    x = len(out)
    at = xs if xrefstm_at is None else xrefstm_at
    out += b"xref\r\n0 0\r\ntrailer\r\n<</Size %d/Root %d 0 R/Info 8 0 R/ID%s /Prev %d/XRefStm %d>>\r\nstartxref\r\n%d\r\n%%%%EOF\r\n" % (
        new_size, root, ID, prev, at, x)
    return bytes(out)


def main():
    files = {}
    b, top, xs, older = base()
    files["01-hybrid-base.pdf"] = b
    signed, sx = mobile_sign(b, top)
    files["02-hybrid-signed-mobile.pdf"] = signed
    files["03-hybrid-conflict.pdf"] = base(conflict=True)[0]
    files["04-hybrid-same-entry.pdf"] = base(same=True)[0]
    files["05-hybrid-xrefstm-out-of-range.pdf"] = base(xrefstm=99999999)[0]
    files["06-hybrid-xrefstm-not-xref.pdf"] = base(stm_target_content=True)[0]
    cat = TRAILER_SIZE + 2
    # 07: after the signature, a hybrid section (same /Root /Info /ID) replaces the page content 4 via its stream only.
    files["07-hybrid-later-modifies.pdf"] = later_hybrid(
        signed, sx, cat + 1, {4: stream(b"", b"BT /F1 12 Tf 72 720 Td (forged) Tj ET")}, root=cat)
    # 08: after the signature, a hybrid section whose /XRefStm points back to the signed base stream.
    files["08-hybrid-later-xrefstm-into-signed.pdf"] = later_hybrid(signed, sx, cat + 1, {}, xrefstm_at=xs,
                                                                    stm_num=cat + 1, root=cat)
    # 09: the newest section's stream marks 4 free (its table is silent) while the older table has 4 in use.
    files["09-hybrid-stream-free-hides-older.pdf"] = base(hide4=True)[0]
    # 10: the stream lists id 10 in use (/Index) — at the trailer /Size 10.
    files["10-hybrid-stm-beyond-size.pdf"] = base(row_beyond=True)[0]
    # 11: the stream dictionary has a /Prev different from the trailer's (pdf.js follows it, spec does not).
    files["11-hybrid-stm-prev.pdf"] = base(stm_extra=b"/Root 1 0 R/Info 8 0 R/ID" + ID + b"/Prev 0")[0]
    # 12: the stream dictionary has a /Root different from the trailer's.
    files["12-hybrid-stm-root.pdf"] = base(stm_extra=b"/Root 2 0 R/Info 8 0 R/ID" + ID)[0]
    # 13: a newer Word-style section whose /XRefStm is the base stream offset minus one (whitespace alias).
    alias = bytearray(b)
    ax = len(alias)
    alias += b"xref\r\n0 0\r\ntrailer\r\n<</Size %d/Root 1 0 R/Info 8 0 R/ID%s /Prev %d/XRefStm %d>>\r\nstartxref\r\n%d\r\n%%%%EOF\r\n" % (
        TRAILER_SIZE, ID, top, xs - 1, ax)
    files["13-hybrid-xrefstm-alias.pdf"] = bytes(alias)
    # 14: object 5 in "ObjStm 99" — the container number is at or above /Size.
    files["14-hybrid-stm-container-beyond-size.pdf"] = base(container=99)[0]
    # 15: the stream's own row has generation 70000 (W [1 4 3]) — above 65535.
    files["15-hybrid-stm-gen-overflow.pdf"] = base(gen7=70000)[0]
    # 16 / 17: an id listed twice in one section (the stream; the newest table).
    files["16-hybrid-stm-duplicate-row.pdf"] = base(dup_stm=True)[0]
    files["17-hybrid-table-duplicate-row.pdf"] = base(dup_table=True)[0]
    # 18: plain classic file (no /XRefStm): object 4 in use while the trailer says /Size 4.
    files["18-plain-inuse-beyond-size.pdf"] = plain(4)[0]
    # 19: the newest table lists 5 free while the same section's stream has 5 in use (pdf.js: free; spec: stream).
    files["19-hybrid-same-section-free.pdf"] = base(same_free=True)[0]
    # 20: the stream /Size (11) is larger than the trailer /Size (10).
    files["20-hybrid-stm-size-above-trailer.pdf"] = base(stm_size=TRAILER_SIZE + 1)[0]
    # 21: plain file, two classic sections; only the OLDER trailer has /Encrypt (the newest has none).
    p0, px = plain(5, b"/Encrypt 9 0 R")
    p0 += b"xref\n0 0\ntrailer\n<</Size 5/Root 1 0 R/Prev %d>>\nstartxref\n%d\n%%%%EOF\n" % (px, len(p0))
    files["21-plain-encrypt-older-section.pdf"] = bytes(p0)
    # 22: plain file, valid, but 1100 spaces after %%EOF — `startxref` is not within the last 1024 bytes.
    files["22-plain-startxref-outside-1024.pdf"] = plain(5)[0] + b" " * 1100
    # 23: plain file with a comment after %%EOF (only TAB LF FF CR SP may follow).
    files["23-plain-junk-after-eof.pdf"] = plain(5)[0] + b"% trailing\n"
    # 24: control for 21-23 — the same plain file, valid.
    files["24-plain-valid.pdf"] = plain(5)[0]
    # 25: plain file whose table writes object 0 as "n" at offset 0 (pdf.js: "unexpected first object").
    p25, _ = plain(5)
    files["25-plain-obj0-in-use.pdf"] = bytes(p25).replace(b"0000000000 65535 f \n", b"0000000000 65535 n \n", 1)
    # 26: Word-layout hybrid whose stream writes object 0 as type 1 at offset 0.
    files["26-hybrid-stm-obj0-type1.pdf"] = base(obj0_used=True)[0]
    # 27: plain file whose first subsection is "1 5" starting with a free row (pdf.js renumbers it from 0).
    p27, _ = plain(5)
    files["27-plain-subsection-1-free.pdf"] = bytes(p27).replace(b"xref \n0 5 \n0000000000 65535 f \n",
                                                                 b"xref \n1 5 \n0000000000 65535 f \n", 1)
    # 28: Word-layout hybrid whose ObjStm 6 has generation 1 (object 5 inside it is unreadable: containers are gen 0).
    files["28-hybrid-objstm-gen1.pdf"] = base(stm_gen=1)[0]
    # 29: Word-layout hybrid whose xref stream has an indirect /Length.
    files["29-hybrid-stm-indirect-length.pdf"] = base(xref_len=b"/Length 8 0 R")[0]
    # 30: plain file with a real-number trailer /Size 5.0.
    files["30-plain-size-real.pdf"] = bytes(plain(5)[0]).replace(b"/Size 5/", b"/Size 5.0/", 1)
    # 31: Word-layout hybrid whose xref stream uses a PNG predictor with /Colors 2 /BitsPerComponent 16 /Columns 2
    # (W [1 4 3]: one 8-byte row per PNG row, filter type 0). Valid for a general PDF reader; the validator's decoder
    # accepts only /Colors 1 /BitsPerComponent 8 — signers must refuse it too.
    files["31-hybrid-stm-predictor-colors2-bpc16.pdf"] = base(
        png=b"<</Predictor 12/Colors 2/BitsPerComponent 16/Columns 2>>")[0]
    for name, data in files.items():
        with open(name, "wb") as f:
            f.write(data)
        print(name, len(data))
    print("signed-range-end", len(signed))
    print("base-end", len(b))


if __name__ == "__main__":
    main()
