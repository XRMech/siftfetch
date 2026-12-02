---
topic: documents-formats
status: verified
last-updated: 2026-11-23
---

# Document formats, limits and refusals
A refusal is one line, `[DOCUMENT REFUSED: <name>: <reason>]`, naming only the base name and showing none of the content. A document over a limit is refused, never scanned in part. Properties, alt text, names and authors are kept whole and count toward the text cap. How results look: [untrusted documents](documents.md).

## Formats
The format is detected from the bytes first; the extension is a hint, and a mismatch adds a note. Hidden content is marked inline as `[HIDDEN FROM READERS: <reason>] ... [END HIDDEN]`, using the reasons below.

| Kind | Detected by | Hidden content marked | Metadata shown |
|---|---|---|---|
| text, md, csv, json, xml | Extension, or content that sniffs as UTF-8 text (an `<?xml` start or valid JSON sets the kind) | Nothing; zero-width and control characters are shown escaped as `⟦U+XXXX⟧` | None |
| html | `.html`, `.htm`, `.xhtml`, or a `<!doctype html` or `<html` start | The web hidden-text rules: every CSS-hidden, `hidden`, `aria-hidden`, off-screen, tiny or background-coloured region, menus and collapsed sections included. Comments, `<template>`, `<noscript>` and regions under three words are removed and still graded. Closed `<details>` text is shown as ordinary text | None |
| pdf | `%PDF-` start; needs the `pdf` extra | PDF annotation | title, author, subject, keywords, creator, producer, creation and modification dates, trapped; other keys as custom property |
| docx (`.docx`, `.docm`, `.dotx`, `.dotm`) | Zip with `word/document.xml` | hidden text (vanish), 1pt text, white text, tracked deletion, comment, footnote, endnote, page header, page footer, alt text | title, subject, author, keywords, comments, last modified by, category, status, company, manager, custom properties |
| pptx (`.pptx`, `.pptm`, `.potx`, `.potm`, `.ppsx`, `.ppsm`) | Zip with `ppt/presentation.xml` | hidden slide, speaker notes, comment, alt text | As docx |
| xlsx (`.xlsx`, `.xlsm`, `.xltx`, `.xltm`) | Zip with `xl/workbook.xml` | hidden sheet, very hidden sheet, hidden row, hidden column, cell comment, defined name | As docx |
| odt (`.odt`, `.ott`) | Zip with `content.xml` and an OpenDocument text mimetype | comment, hidden section, conditional section, hidden paragraph, hidden text (style), hidden text (field), 1pt text, white text, footnote, tracked deletion, page header, page footer, alt text | title, subject, comments, keywords, author, last modified by, user-defined fields |
| rtf | `{\rtf` start | hidden text (\v), page header, page footer, footnote, comment | title, subject, author, keywords, comments, last modified by, company, manager, category |

Slides appear under `## Slide N` and sheets under `## Sheet: <name>`, with `(hidden)` added for hidden ones. White text is marked only where the background is not shaded. A PDF without a text layer returns an empty document with the note `text extraction empty (no OCR)`. Macros, scripts, launch actions, linked fields, external relationships and embedded objects add a note and are never run, followed or opened; up to 10 external links are listed, then a count.

## Limits
| Limit | Value |
|---|---|
| File size | 25 MiB, checked before the file is read |
| Extracted text | 2,000,000 characters: visible text, hidden regions and metadata together. Text and HTML files are also measured before parsing or cleaning. The same cap applies to `guard_text_sync` input |
| HTML tags | 50,000, counted before cleaning |
| Zip members | 2,000 |
| Unpacked size | 50 MiB, checked against the headers and again while unpacking |
| Compression ratio | 100, for any member larger than 1 MiB |
| PDF annotations | 10,000 |
| Style inheritance (docx, odt) | 20 levels |
| RTF group nesting | 1,000 |
| Document text quoted in a note | 200 characters; notes are not graded |
| XML | Entity expansion, DTD loading, network access and huge trees are off |

## Refusals
Checked before the file is opened:

| Reason | When |
|---|---|
| `not a usable file path` | Empty, non-string or NUL-containing path |
| `network (UNC) and device paths are not read`, `leads to a network (UNC) or device path; not read` | A `\\` or `//` path, or one that resolves to it |
| `dotenv file; not read` | `.env` and `.env.<name>` in any case, as given or as resolved; `.env.example`, `.env.sample` and `.env.template` are read. No other secret-file name is refused |
| `inside the SiftFetch policy folder; not read` | The policy folder, or any `.siftfetch` path component, as given or as resolved |
| `a link or junction is on the path; not read` | The file or any parent is a symbolic link, junction or other name-surrogate reparse point, or a reparse point whose tag cannot be read. Other reparse points, such as cloud-file placeholders, are read |
| `protected locations could not be checked; not read` | The policy folder cannot be located or the path cannot be resolved |
| `file not found`, `a directory, not a file`, `not a regular file`, `file could not be read` | As named |
| `file is larger than 25 MiB (<n> bytes); not read` | From the file's size before opening |
| `file changed while it was being checked; not read` | The opened file is not the one checked |

After reading, the name becomes `<name> (<kind>, <n> bytes)` and the reason ends `; nothing is shown`: `encrypted or password-protected file`, `legacy binary Office (OLE) file; not supported`, `zip archive that is not a supported document; not opened`, `OpenDocument type other than text; not supported`, `unrecognised or binary content`, `archive has more than 2000 members`, `archive has duplicate member names`, `archive would unpack to more than 50 MiB`, the compression-ratio reason, `extracted text is longer than 2,000,000 characters; not scanned in part`, `HTML has more than 50,000 tags; not cleaned or scanned`, `PDF has more than 10,000 annotations; not scanned in part`, `PDF properties could not be read; not scanned in part` (or `annotations`), `style inheritance deeper than 20 levels; not scanned in part`, `text not scanned (no PDF extractor)`, and the malformed-file reasons. `guard_text_sync` refuses text over the cap with `text is longer than 2,000,000 characters; nothing is shown`.
