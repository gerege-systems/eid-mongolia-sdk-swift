# hybrid-xref fixtures

Shared, byte-exact fixtures for hybrid-reference PDFs (classic xref table whose trailer has `/XRefStm`,
ISO 32000-1 §7.5.8.4). Rules: `docs/specs/hybrid-xref.md`. Every SDK port copies these files unchanged and
asserts the outcomes below. `gen.py` documents how they were built (deterministic; `python3 -I gen.py` in this
directory). No real CMS: signatures are placeholders, the tests work at the xref/revision level.

Base layout (01) = the structure of real Microsoft Word hybrid output (Word 2016 / Word for Microsoft 365; the real
files are private and not in the repo), CRLF line ends:

- objects 1 Catalog, 2 Pages, 3 Page, 4 content stream, 6 ObjStm holding 5 (font dict), 8 Info;
- 7 = the xref stream: no `/Index` (rows 0…8), `/Size 9`, copies `/Root 1 0 R /Info 8 0 R /ID`, FlateDecode; rows
  0 type 0, 1–4 6 8 type 1, 5 type 2 (ObjStm 6), 7 type 1 (itself);
- an older full classic table `0 10` (5, 7, 9 free) + trailer `/Size 10 /Root /Info /ID`;
- the newest section: empty table `xref\r\n0 0\r\n` + trailer `/Size 10 /Root /Info /ID /Prev <older> /XRefStm <7>`.

Length 1256 bytes.

| File | Expected | Rule |
|---|---|---|
| `01-hybrid-base.pdf` | opens; object 5 = Helvetica font from ObjStm 6 | R1, R3 |
| `02-hybrid-signed-mobile.pdf` | opens; changes after byte 1256 = signatures only (1 signature) in the broad and the prod (own-signer) profile. ByteRange `[0 1399 1465 675]`, length 2140 | R6 — iOS/Android `PadesSignature.prepare` + `PdfIncremental.finish` (invisible) on the Word layout |
| `03-hybrid-conflict.pdf` | reject: the newest table has 4 in use at another offset than the stream | R2 |
| `04-hybrid-same-entry.pdf` | opens: the newest table repeats the stream's row for 4 exactly | R2 |
| `05-hybrid-xrefstm-out-of-range.pdf` | reject: `/XRefStm 99999999` | R1 |
| `06-hybrid-xrefstm-not-xref.pdf` | reject: `/XRefStm` points at the content stream | R1 |
| `07-hybrid-later-modifies.pdf` | 02 + a later Word-style hybrid section (same `/Root /Info /ID`) whose stream alone replaces 4: opens; modification relative to byte 2140 in every profile | R5 |
| `08-hybrid-later-xrefstm-into-signed.pdf` | 02 + a later section whose `/XRefStm` is the signed base stream: reject (stream claimed twice) | R1, R5 |
| `09-hybrid-stream-free-hides-older.pdf` | reject: the stream marks 4 free (newest table silent) while the older table has 4 in use | R4 |
| `10-hybrid-stm-beyond-size.pdf` | reject: the stream lists id 10 in use, trailer `/Size 10` | R1 `/Size` |
| `11-hybrid-stm-prev.pdf` | reject: stream `/Prev 0` ≠ trailer `/Prev` | R1 |
| `12-hybrid-stm-root.pdf` | reject: stream `/Root 2 0 R` ≠ trailer `/Root 1 0 R` | R1 |
| `13-hybrid-xrefstm-alias.pdf` | reject: a newer section's `/XRefStm` is the base stream offset − 1 | R1 |
| `14-hybrid-stm-container-beyond-size.pdf` | reject: 5 in ObjStm 99 ≥ `/Size` | R1 bounds |
| `15-hybrid-stm-gen-overflow.pdf` | reject: stream row generation 70000 (`/W [1 4 3]`) | R1 bounds |
| `16-hybrid-stm-duplicate-row.pdf` | reject: id 5 twice in the stream | R1 duplicates |
| `17-hybrid-table-duplicate-row.pdf` | reject: id 4 twice in the newest table | R1 duplicates |
| `18-plain-inuse-beyond-size.pdf` | reject: plain classic file, object 4 in use, `/Size 4` | R1 `/Size` (every file) |
| `19-hybrid-same-section-free.pdf` | reject: the newest table lists 5 `f`, the same section's stream has 5 in use | R2 (same-section free) |
| `20-hybrid-stm-size-above-trailer.pdf` | reject: stream `/Size 11` > trailer `/Size 10` | R1 |
| `21-plain-encrypt-older-section.pdf` | reject: plain file, `/Encrypt` only in the older section's trailer. Signer readers open it but flag `encrypted`; the signer refuses | R7 |
| `22-plain-startxref-outside-1024.pdf` | reject: 1100 spaces after `%%EOF`, `startxref` not in the last 1024 bytes | R7 |
| `23-plain-junk-after-eof.pdf` | reject: a comment after `%%EOF` | R7 |
| `24-plain-valid.pdf` | opens (control for 21–23) | — |
| `25-plain-obj0-in-use.pdf` | reject: table row for object 0 is `n` (offset 0) | R8 |
| `26-hybrid-stm-obj0-type1.pdf` | reject: stream row for object 0 is type 1 (offset 0) | R8 |
| `27-plain-subsection-1-free.pdf` | reject: subsection `1 5` starts with a free row | R8 |
| `28-hybrid-objstm-gen1.pdf` | opens; reading object 5 fails — its ObjStm 6 has generation 1 | R8 |
| `29-hybrid-stm-indirect-length.pdf` | reject: the xref stream's `/Length` is an indirect reference | R8 |
| `30-plain-size-real.pdf` | reject: trailer `/Size 5.0` (a real) | R8 |
| `31-hybrid-stm-predictor-colors2-bpc16.pdf` | validator rejects; signers refuse: xref stream `/DecodeParms <</Predictor 12 /Colors 2 /BitsPerComponent 16 /Columns 2>>` (a general reader decodes it) | R9 |

Signer readers (iOS `PdfReader`, Android `PdfReader`, Java/Go/TS/.NET ports): open 01, 02, 04, 07, 24 (and 21, flagged
`encrypted` → the signer refuses); refuse every other file.
