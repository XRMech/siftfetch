"""Extract readable text from an untrusted document and mark what readers can't see.

``extract`` takes the bytes of one document and returns its visible text with
each hidden region marked inline (``[HIDDEN FROM READERS: reason] ...
[END HIDDEN]``), the hidden regions themselves, the document's metadata fields
kept apart from the text, and short notes about anything refused or not
followed. It never makes a network call, never touches the file
system, never runs macros or scripts and never opens an archive nested inside
the document.

Everything returned is untrusted. Look-alike markers in the document are
defanged before the genuine ones are inserted, so a document cannot forge or
close a hidden region. Formats are detected by content first and by the
name's extension second; a mismatch is reported as a note.
"""

from __future__ import annotations

import io
import json
import posixpath
import re
import secrets
import unicodedata
import zipfile
from dataclasses import dataclass, field

from lxml import etree

from siftfetch.cleaner import clean_html
from siftfetch.injection_scan import PreparedText, defang_markers, hidden_texts, safe_metadata

MIB = 1024 * 1024
MAX_FILE_BYTES = 25 * MIB
MAX_ZIP_MEMBERS = 2_000
MAX_UNPACKED_BYTES = 50 * MIB
MAX_COMPRESSION_RATIO = 100
# Visible text, hidden regions and metadata together. Above this the document is refused,
# never scanned in part: a grade over part of the text would misstate the whole.
MAX_TEXT_CHARS = 2_000_000
# Cleaning HTML costs time per tag, not per character of text, so markup-only input under
# the text cap could still hold a worker for minutes. Above this many tags HTML is refused
# before cleaning; at this many the cleaner finishes in a few seconds.
MAX_HTML_TAGS = 50_000
# Small members of real files (styles, shared strings, repetitive sheets) compress far
# beyond the ratio; below this size the unpacked total and member limits bound them.
RATIO_FLOOR_BYTES = 1 * MIB

_NOTE_CHARS = 200        # the document-supplied part of one note; notes are not content
# Links are never followed; past this many only their count is noted.
_MAX_LINKS_NOTED = 10
_MAX_PDF_ANNOTATIONS = 10_000   # more refuses the file: annotations are content
_RTF_MAX_DEPTH = 1_000
# Style inheritance deeper than this refuses the file: a hiding property further up the
# chain would otherwise be missed and hidden text shown as visible.
_MAX_STYLE_DEPTH = 20
_HTML_TAG = re.compile(r"<[A-Za-z!/?]")
_READ_CHUNK = 64 * 1024

_ENCRYPTED = "encrypted or password-protected file"
_RATIO = f"a member's compression ratio is above {MAX_COMPRESSION_RATIO} (possible zip bomb)"
_MACROS = "macro-enabled: contains macros; never run"

_OLE_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")
_ODT_TYPES = ("application/vnd.oasis.opendocument.text",
              "application/vnd.oasis.opendocument.text-template")
_EXT_KIND = {
    "txt": "text", "text": "text", "log": "text", "md": "md", "markdown": "md",
    "csv": "csv", "tsv": "csv", "json": "json", "xml": "xml",
    "html": "html", "htm": "html", "xhtml": "html", "pdf": "pdf", "rtf": "rtf",
    "docx": "docx", "docm": "docx", "dotx": "docx", "dotm": "docx",
    "pptx": "pptx", "pptm": "pptx", "potx": "pptx", "potm": "pptx", "ppsx": "pptx", "ppsm": "pptx",
    "xlsx": "xlsx", "xlsm": "xlsx", "xltx": "xlsx", "xltm": "xlsx", "odt": "odt", "ott": "odt",
}
_MACRO_EXT = {"docm", "dotm", "pptm", "potm", "ppsm", "xlsm", "xltm"}
_TEXT_KINDS = ("text", "md", "csv", "json", "xml")
_NESTED_EXT = (".zip", ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".odt", ".ods",
               ".odp", ".jar", ".7z", ".rar", ".gz", ".cab")

_REL = "{http://schemas.openxmlformats.org/package/2006/relationships}"
_R = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
_MC = "{http://schemas.openxmlformats.org/markup-compatibility/2006}"
_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_A = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
_P = "{http://schemas.openxmlformats.org/presentationml/2006/main}"
_S = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_DC = "{http://purl.org/dc/elements/1.1/}"
_CP = "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}"
_EP = "{http://schemas.openxmlformats.org/officeDocument/2006/extended-properties}"
_CUSTOM = "{http://schemas.openxmlformats.org/officeDocument/2006/custom-properties}"
_OFFICE = "{urn:oasis:names:tc:opendocument:xmlns:office:1.0}"
_TEXT = "{urn:oasis:names:tc:opendocument:xmlns:text:1.0}"
_STYLE = "{urn:oasis:names:tc:opendocument:xmlns:style:1.0}"
_FO = "{urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0}"
_DRAW = "{urn:oasis:names:tc:opendocument:xmlns:drawing:1.0}"
_SVG = "{urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0}"
_META = "{urn:oasis:names:tc:opendocument:xmlns:meta:1.0}"
_XLINK = "{http://www.w3.org/1999/xlink}"

_CORE_FIELDS = {_DC + "title": "title", _DC + "subject": "subject", _DC + "creator": "author",
                _CP + "keywords": "keywords", _DC + "description": "comments",
                _CP + "lastModifiedBy": "last modified by", _CP + "category": "category",
                _CP + "contentStatus": "status"}
_APP_FIELDS = {_EP + "Company": "company", _EP + "Manager": "manager"}
_ODF_META_FIELDS = {_DC + "title": "title", _DC + "subject": "subject", _DC + "description": "comments",
                    _META + "keyword": "keywords", _META + "initial-creator": "author",
                    _DC + "creator": "last modified by"}
_PDF_FIELDS = {"/Title": "title", "/Author": "author", "/Subject": "subject", "/Keywords": "keywords",
               "/Creator": "creator", "/Producer": "producer", "/CreationDate": "creation date",
               "/ModDate": "modification date", "/Trapped": "trapped"}
_WORD_SKIP = {_W + "pPr", _W + "rPr", _W + "sectPr", _W + "tblPr", _W + "tblGrid", _W + "trPr",
              _W + "tcPr", _W + "tblPrEx"}
_DRAWING_SKIP = {"rPr", "pPr", "endParaRPr", "bodyPr", "lstStyle", "spPr", "style"}
_LINKED_FIELD = re.compile(r"^\s*(INCLUDETEXT|INCLUDEPICTURE|LINK|DDEAUTO|DDE|IMPORT)\b", re.I)
_URL_SCHEME = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*:")


@dataclass(frozen=True)
class Extracted:
    """One extracted document. Every field holds untrusted document content.

    ``text`` is the visible text with each hidden region marked inline;
    ``hidden`` lists those regions as (reason, text); ``notes`` are short
    statements about what was refused, ignored or not followed. A refused file
    has ``refused`` set and no text. ``metadata`` holds the document's
    properties and information fields as sanitised (label, value) pairs. They
    are not part of ``text`` and not hidden regions: a reader can open them in
    the file's properties, so they are scanned by the caller like visible text.
    """

    kind: str
    text: str
    hidden: list[tuple[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    refused: bool = False
    metadata: list[tuple[str, str]] = field(default_factory=list)


class _Refused(Exception):
    def __init__(self, reason: str, note: str | None = None) -> None:
        super().__init__(reason)
        self.note = note or f"refused: {reason}"


def _too_long() -> _Refused:
    return _Refused(f"extracted text is longer than {MAX_TEXT_CHARS:,} characters; not scanned in part")


def extract(data: bytes, name: str) -> Extracted:
    """Extract ``data`` (the bytes of a document called ``name``) without raising.

    Only the extension of ``name`` is used, as a hint. Malformed, oversized,
    encrypted and unsupported input returns a refused result with a note, as
    does a document whose text exceeds ``MAX_TEXT_CHARS``.
    """
    doc = _Doc()
    try:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise _Refused("input is not bytes")
        if len(data) > MAX_FILE_BYTES:
            doc.kind = _EXT_KIND.get(_extension(name), "unknown")
            raise _Refused(f"file is larger than {MAX_FILE_BYTES // MIB} MiB")
        return doc.run(bytes(data), name if isinstance(name, str) else "")
    except _Refused as refusal:
        return doc.refused(refusal.note)
    except Exception:
        # Parsers raise many types on hostile input; the contract is a refusal, never a crash.
        return doc.refused(f"refused: could not be read (malformed {doc.kind})")


def _extension(name) -> str:
    if not isinstance(name, str):
        return ""
    base = re.split(r"[\\/]", name)[-1]
    ext = base.rsplit(".", 1)[1].lower() if "." in base else ""
    return ext if re.fullmatch(r"[a-z0-9]{1,10}", ext) else ""


def _clip(value: str, limit: int = _NOTE_CHARS) -> str:
    """A bounded excerpt for a note. Never used for content, which is kept whole."""
    return safe_metadata(value).strip()[:limit]


def _field(value: str) -> str:
    """A whole document-supplied field (property, alt text, name, author), sanitised.
    It is counted toward ``MAX_TEXT_CHARS`` where it is added, so nothing is cut unscanned."""
    return safe_metadata(value).strip()


def _text(el) -> str:
    """Text content of an element; entity references are never expanded."""
    parts = [el.text or ""] if isinstance(el.tag, str) else []
    for child in el:
        if isinstance(child.tag, str):
            parts.append(_text(child))
        parts.append(child.tail or "")
    return "".join(parts)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _hidden_reason(props: dict, vanish_label: str) -> str | None:
    if props.get("vanish"):
        return vanish_label
    if props.get("small"):
        return "1pt text"
    # Where the background is not known to be white, text color is not compared.
    if props.get("white") and not props.get("shaded"):
        return "white text"
    return None


class _Builder:
    """Visible text and hidden regions in document order."""

    def __init__(self) -> None:
        self.segments: list[list] = []  # [reason or None, text, sealed]
        self.chars = 0  # counted against MAX_TEXT_CHARS as text arrives

    def count(self, size: int) -> None:
        self.chars += size
        if self.chars > MAX_TEXT_CHARS:
            raise _too_long()

    def add(self, reason: str | None, text: str | None) -> None:
        if not text:
            return
        self.count(len(text))
        last = self.segments[-1] if self.segments else None
        if last is not None and last[0] == reason and not last[2]:
            last[1] += text
        else:
            self.segments.append([reason, text, False])

    def hide(self, reason: str, text: str) -> None:
        """A standalone hidden region that never merges with its neighbours."""
        text = re.sub(r"\n\s*\n", "\n", (text or "").strip())
        if text:
            self.count(len(text) + 1)
            self.segments.append([reason, text, True])
            self.segments.append([None, "\n", False])

    def capture(self, fill) -> str:
        """Text ``fill`` adds, kept out of the segments. It is counted while it
        arrives, so an oversized region stops early; the caller hides it, which
        counts it again, so the provisional count is then released."""
        saved, self.segments, before = self.segments, [], self.chars
        try:
            fill()
        finally:
            captured, self.segments, self.chars = self.segments, saved, before
        return "".join(segment[1] for segment in captured)

    def build(self, tidy: bool) -> tuple[str, list[tuple[str, str]]]:
        # Private tokens stand in for the genuine markers while the whole text is
        # defanged, so a marker forged across two runs is caught and ours survive.
        nonce = secrets.token_hex(16)
        start, end = f"SFDOCHIDDENSTART{nonce}", f"SFDOCHIDDENEND{nonce}"
        parts, hidden = [], []
        for reason, text, _ in self.segments:
            body = text.strip() if reason else ""
            if not body:
                parts.append(text)
                continue
            hidden.append((reason, defang_markers(body)))
            parts.append(f" {start} {reason}] {body} {end} ")
        out = defang_markers("".join(parts))
        out = out.replace(start, "[HIDDEN FROM READERS:").replace(end, "[END HIDDEN]")
        if tidy:
            out = re.sub(r"[ \t]+\n", "\n", out)
            out = re.sub(r"\n{3,}", "\n\n", out).strip()
        return PreparedText(out), hidden


class _Doc:
    def __init__(self) -> None:
        self.kind = "unknown"
        self.notes: list[str] = []
        self.metadata: list[tuple[str, str]] = []
        self.b = _Builder()
        self.zip: zipfile.ZipFile | None = None
        self.members: dict[str, zipfile.ZipInfo] = {}
        self.left = 0
        self._parts: dict[str, object] = {}
        self._external: list[str] = []
        self._alts: set[str] = set()
        self._decoded = ""  # a text or HTML document's decoded bytes, set by _text_kind

    # --- results --------------------------------------------------------------

    def refused(self, note: str) -> Extracted:
        return Extracted(self.kind, "", [], [*self.notes, note], refused=True)

    def note_once(self, note: str) -> None:
        if note not in self.notes:
            self.notes.append(note)

    def finish(self, tidy: bool = True) -> Extracted:
        found = list(dict.fromkeys(self._external))
        for item in found[:_MAX_LINKS_NOTED]:
            self.notes.append(f"external link or relationship (not followed): {_clip(item)}")
        if len(found) > _MAX_LINKS_NOTED:
            self.notes.append(f"external links or relationships (not followed): {len(found) - _MAX_LINKS_NOTED} more")
        text, hidden = self.b.build(tidy)
        return Extracted(self.kind, text, hidden, list(self.notes), metadata=list(self.metadata))

    # --- detection ------------------------------------------------------------

    def run(self, data: bytes, name: str) -> Extracted:
        ext = _extension(name)
        self.kind = _EXT_KIND.get(ext, "unknown")
        if data.startswith(b"%PDF-"):
            kind = "pdf"
        elif data.startswith(b"{\\rtf"):
            kind = "rtf"
        elif data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            kind = self._open_package(data)
        elif data.startswith(_OLE_MAGIC):
            if "EncryptionInfo".encode("utf-16-le") in data or "EncryptedPackage".encode("utf-16-le") in data:
                raise _Refused(_ENCRYPTED)
            self.kind = "ole"
            raise _Refused("legacy binary Office (OLE) file; not supported")
        else:
            kind = self._text_kind(data, ext)
        expected = _EXT_KIND.get(ext)
        if expected and expected != kind and not (expected in _TEXT_KINDS and kind in _TEXT_KINDS):
            self.notes.append(f"extension .{ext} does not match the content; read as {kind}")
        self.kind = kind
        if kind in _TEXT_KINDS:
            self.b.add(None, self._decoded)
            return self.finish(tidy=False)
        if kind == "html":
            return self._html(self._decoded)
        if kind == "pdf":
            self._pdf(data)
        elif kind == "rtf":
            self._rtf(data)
        else:
            self._package_notes(ext)
            {"docx": self._docx, "pptx": self._pptx, "xlsx": self._xlsx, "odt": self._odt}[kind]()
        return self.finish()

    def _text_kind(self, data: bytes, ext: str) -> str:
        text = data[:8192].decode("utf-8-sig", errors="replace")
        # A cut multi-byte character at the end of the sample is not binary.
        sniff = text[:4096]
        # Format characters (zero-width, joiners, bidi controls) are text, not binary:
        # counting them as unprintable let a page dense with zero-width text be refused
        # instead of graded.
        looks_text = "\x00" not in sniff and (not sniff or (
            sum(c.isprintable() or c.isspace() or unicodedata.category(c) == "Cf"
                for c in sniff) / len(sniff) >= .95
            and sniff.count("\ufffd") <= max(1, len(sniff) // 1000)))
        if not looks_text:
            raise _Refused("unrecognised or binary content")
        # Text and HTML longer than the cap are refused before any parsing or cleaning,
        # so no kind spends time proportional to input the cap would refuse anyway.
        self._decoded = data.decode("utf-8-sig", errors="replace")
        if len(self._decoded) > MAX_TEXT_CHARS:
            raise _too_long()
        head = sniff.lstrip().lower()
        if head.startswith(("<!doctype html", "<html")) or _EXT_KIND.get(ext) == "html":
            return "html"
        if _EXT_KIND.get(ext) in _TEXT_KINDS:
            return _EXT_KIND[ext]
        if head.startswith("<?xml"):
            return "xml"
        if head.startswith(("{", "[")):
            try:
                json.loads(data.decode("utf-8-sig"))
                return "json"
            except ValueError:
                pass
        if ext not in _EXT_KIND:
            self.notes.append("no recognised extension; read as plain text")
        return "text"

    def _html(self, raw: str) -> Extracted:
        # ``raw`` is already within MAX_TEXT_CHARS; the tag count bounds the cleaner's work.
        if len(_HTML_TAG.findall(raw)) > MAX_HTML_TAGS:
            raise _Refused(f"HTML has more than {MAX_HTML_TAGS:,} tags; not cleaned or scanned")
        text = clean_html(raw, max_chars=0, include_metadata=False, extract="full")
        hidden = [(str(getattr(region, "location", "hidden")).removeprefix("hidden:"), defang_markers(str(region)))
                  for region in hidden_texts(raw)]
        # clean_html marks hidden regions inside ``text``, so they are already counted there.
        self.b.count(len(text))
        return Extracted("html", text, hidden, list(self.notes))

    # --- zip packages ---------------------------------------------------------

    def _open_package(self, data: bytes) -> str:
        self.kind = "zip"
        # Counted before parsing, so a forged directory cannot make zipfile build a huge index.
        if data.count(b"PK\x01\x02") > MAX_ZIP_MEMBERS:
            raise _Refused(f"archive has more than {MAX_ZIP_MEMBERS} members")
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, EOFError, OSError):
            raise _Refused("malformed zip archive") from None
        infos = archive.infolist()
        if len(infos) > MAX_ZIP_MEMBERS:
            raise _Refused(f"archive has more than {MAX_ZIP_MEMBERS} members")
        names = [info.filename for info in infos]
        if len(set(names)) != len(names):
            raise _Refused("archive has duplicate member names")
        self.zip, self.members = archive, dict(zip(names, infos))
        self.kind = ("docx" if "word/document.xml" in self.members else
                     "pptx" if "ppt/presentation.xml" in self.members else
                     "xlsx" if "xl/workbook.xml" in self.members else
                     "odt" if "content.xml" in self.members and "mimetype" in self.members else "zip")
        _check_headers(infos)
        self.left = MAX_UNPACKED_BYTES
        if self.kind == "zip":
            raise _Refused("zip archive that is not a supported document; not opened")
        if self.kind == "odt":
            mimetype = (self.read("mimetype") or b"").decode("ascii", "replace").strip()
            if mimetype not in _ODT_TYPES:
                self.kind = "opendocument"
                raise _Refused("OpenDocument type other than text; not supported")
        return self.kind

    def read(self, name: str) -> bytes | None:
        """A member's bytes, counted against the unpacked and ratio budgets as it streams."""
        info = self.members.get(name)
        if info is None or info.is_dir():
            return None
        cap = info.compress_size * MAX_COMPRESSION_RATIO
        out = bytearray()
        try:
            with self.zip.open(info) as member:
                while chunk := member.read(_READ_CHUNK):
                    out += chunk
                    if len(out) > self.left:
                        raise _Refused(f"archive would unpack to more than {MAX_UNPACKED_BYTES // MIB} MiB")
                    if len(out) > cap and len(out) > RATIO_FLOOR_BYTES:
                        raise _Refused(_RATIO)
        except (zipfile.BadZipFile, EOFError, OSError, NotImplementedError, RuntimeError, ValueError):
            raise _Refused("malformed zip archive") from None
        self.left -= len(out)
        return bytes(out)

    def parse(self, raw: bytes):
        parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False,
                                 huge_tree=False, remove_pis=True)
        try:
            root = etree.fromstring(raw, parser)
        except etree.XMLSyntaxError:
            raise _Refused(f"malformed XML in the {self.kind} package") from None
        if root.getroottree().docinfo.internalDTD is not None:
            self.note_once("document type declaration ignored; entities not expanded")
        return root

    def part(self, name: str | None):
        if not name:
            return None
        if name not in self._parts:
            raw = self.read(name)
            self._parts[name] = None if raw is None else self.parse(raw)
        return self._parts[name]

    def rels(self, source: str) -> list[tuple[str, str, str, bool]]:
        """(id, type, target, external) for a part; internal targets resolved to member names."""
        folder, base = posixpath.split(source)
        root = self.part(posixpath.join(folder, "_rels", base + ".rels"))
        out = []
        for rel in root.iter(_REL + "Relationship") if root is not None else ():
            kind = (rel.get("Type") or "").rsplit("/", 1)[-1]
            target = rel.get("Target") or ""
            if (rel.get("TargetMode") or "").lower() == "external":
                out.append((rel.get("Id") or "", kind, target, True))
                continue
            path = target.lstrip("/") if target.startswith("/") else posixpath.normpath(posixpath.join(folder, target))
            out.append((rel.get("Id") or "", kind, path, False))
        return out

    def parts_of(self, source: str, kind: str, pattern: str | None = None) -> list[str]:
        found = [target for _, k, target, external in self.rels(source) if k == kind and not external]
        if pattern:
            found += sorted(n for n in self.members if re.fullmatch(pattern, n))
        return [n for n in dict.fromkeys(found) if n in self.members]

    def _package_notes(self, ext: str) -> None:
        lower = [n.lower() for n in self.members]
        macros = ext in _MACRO_EXT or any(
            n.endswith("vbaproject.bin") or n.startswith(("basic/", "scripts/")) for n in lower)
        if not macros and "[Content_Types].xml" in self.members:
            macros = b"macroenabled" in (self.read("[Content_Types].xml") or b"").lower()
        if macros:
            self.notes.append(_MACROS)
        embedded = {n for n in lower if "/embeddings/" in n or n.endswith(_NESTED_EXT)}
        embedded |= {n.split("/", 1)[0] for n in lower if re.match(r"object \d+/", n)}
        if embedded:
            self.notes.append(f"embedded objects not opened: {len(embedded)}")
        for name in self.members:
            if name.endswith(".rels"):
                for _, kind, target, external in self.rels(name[:-5].replace("_rels/", "")):
                    if external:
                        self._external.append(f"{kind}: {target}")

    def _alt_text(self, value: str | None) -> None:
        value = _field(value or "")
        if value and value not in self._alts:
            self._alts.add(value)
            self.b.hide("alt text", value)

    def _property(self, label: str, value: str) -> None:
        value = _field(value)
        if value:
            self.b.count(len(label) + len(value))
            self.metadata.append((label, value))

    def _custom_property(self, name: str, value: str) -> None:
        self._property(f"custom property {_field(name)}".rstrip(), value)

    def _office_properties(self) -> None:
        for name in self.parts_of("", "core-properties", r"docProps/core\.xml"):
            for el in self.part(name):
                if el.tag in _CORE_FIELDS:
                    self._property(_CORE_FIELDS[el.tag], _text(el))
        for name in self.parts_of("", "extended-properties", r"docProps/app\.xml"):
            for el in self.part(name):
                if el.tag in _APP_FIELDS:
                    self._property(_APP_FIELDS[el.tag], _text(el))
        for name in self.parts_of("", "custom-properties", r"docProps/custom\.xml"):
            for el in self.part(name).iter(_CUSTOM + "property"):
                self._custom_property(el.get("name") or "", _text(el))

    # --- docx -----------------------------------------------------------------

    def _docx(self) -> None:
        self._office_properties()
        source = "word/document.xml"
        styles = _WordStyles(self.part((self.parts_of(source, "styles", r"word/styles\.xml") or [None])[0]))
        root = self.part(source)
        base = dict(styles.defaults)
        background = root.find(_W + "background")
        if background is not None and _dark(background.get(_W + "color")):
            base["shaded"] = True
        self._word(root.find(_W + "body") if root.find(_W + "body") is not None else root, None, base, styles)
        for reason, kind, pattern in (("page header", "header", r"word/header\d*\.xml"),
                                      ("page footer", "footer", r"word/footer\d*\.xml")):
            for name in self.parts_of(source, kind, pattern):
                self.b.hide(reason, self.b.capture(lambda n=name: self._word(self.part(n), None, base, styles)))
        for reason, kind, item in (("footnote", "footnotes", "footnote"), ("endnote", "endnotes", "endnote"),
                                   ("comment", "comments", "comment")):
            for name in self.parts_of(source, kind, rf"word/{kind}\.xml"):
                for el in self.part(name).iter(_W + item):
                    if (el.get(_W + "type") or "normal") != "normal":
                        continue  # separator lines between body and notes
                    text = self.b.capture(lambda e=el: self._word(e, None, base, styles))
                    author = _field(el.get(_W + "author") or "")
                    self.b.hide(reason, f"{author}: {text.strip()}" if author and text.strip() else text)

    def _word(self, el, reason, props, styles) -> None:
        for child in el:
            tag = child.tag
            if not isinstance(tag, str) or tag in _WORD_SKIP:
                continue
            if tag == _W + "p":
                self._word(child, reason, styles.paragraph(child.find(_W + "pPr"), props), styles)
                self.b.add(reason, "\n")
            elif tag == _W + "r":
                run = styles.run(child.find(_W + "rPr"), props)
                self._word(child, reason or _hidden_reason(run, "hidden text (vanish)"), props, styles)
            elif tag == _W + "t":
                self.b.add(reason, child.text)
            elif tag == _W + "delText":
                self.b.add(reason or "tracked deletion", child.text)
            elif tag in (_W + "tab", _W + "ptab"):
                self.b.add(reason, "\t")
            elif tag in (_W + "br", _W + "cr"):
                self.b.add(reason, "\n")
            elif tag == _W + "noBreakHyphen":
                self.b.add(reason, "-")
            elif tag in (_W + "del", _W + "moveFrom"):
                self._word(child, reason or "tracked deletion", props, styles)
            elif tag == _W + "instrText":
                self._linked_field(child.text)
            elif tag == _W + "fldSimple":
                self._linked_field(child.get(_W + "instr"))
                self._word(child, reason, props, styles)
            elif tag == _W + "tbl":
                style = child.find(f"{_W}tblPr/{_W}tblStyle")
                shaded = style is not None and style.get(_W + "val") in styles.shaded_tables
                self._word(child, reason, {**props, "shaded": True} if shaded else props, styles)
            elif tag == _W + "tc":
                shd = child.find(f"{_W}tcPr/{_W}shd")
                shaded = shd is not None and _dark(shd.get(_W + "fill"))
                self._word(child, reason, {**props, "shaded": True} if shaded else props, styles)
            elif tag == _MC + "AlternateContent":
                choice = child.find(_MC + "Choice")
                self._word(choice if choice is not None else child, reason, props, styles)
            elif _local(tag) in ("docPr", "cNvPr"):
                self._alt_text(child.get("descr"))
                self._alt_text(child.get("title"))
            else:
                self._word(child, reason, props, styles)

    def _linked_field(self, instruction: str | None) -> None:
        match = _LINKED_FIELD.match(instruction or "")
        if match:
            self.note_once(f"linked content not followed (field {match[1].upper()})")

    # --- pptx -----------------------------------------------------------------

    def _pptx(self) -> None:
        self._office_properties()
        source = "ppt/presentation.xml"
        rels = {rid: target for rid, kind, target, external in self.rels(source) if kind == "slide" and not external}
        order = [rels[s.get(_R + "id")] for s in self.part(source).iter(_P + "sldId") if s.get(_R + "id") in rels]
        if not order:
            numbered = (re.fullmatch(r"ppt/slides/slide(\d+)\.xml", n) for n in self.members)
            order = [m[0] for m in sorted((m for m in numbered if m), key=lambda m: int(m[1]))]
        for number, name in enumerate(dict.fromkeys(order), 1):
            root = self.part(name)
            if root is None:
                continue
            if (root.get("show") or "1").lower() in ("0", "false"):
                self.b.add(None, f"\n## Slide {number} (hidden)\n")
                self.b.hide("hidden slide", self.b.capture(lambda r=root: self._drawing(r, None)))
            else:
                self.b.add(None, f"\n## Slide {number}\n")
                self._drawing(root, None)
            for notes in self.parts_of(name, "notesSlide"):
                self.b.hide("speaker notes", self.b.capture(lambda n=notes: self._drawing(self.part(n), None)))
            for comments in self.parts_of(name, "comments"):
                texts = (_text(e) for e in self.part(comments).iter()
                         if isinstance(e.tag, str) and _local(e.tag) in ("text", "t"))
                self.b.hide("comment", "\n".join(t.strip() for t in texts if t.strip()))

    def _drawing(self, el, reason) -> None:
        for child in el:
            tag = child.tag
            if not isinstance(tag, str):
                continue
            local = _local(tag)
            if tag == _A + "p":
                self._drawing(child, reason)
                self.b.add(reason, "\n")
            elif tag == _A + "t":
                self.b.add(reason, child.text)
            elif tag == _A + "br":
                self.b.add(reason, "\n")
            elif local in ("cNvPr", "docPr"):
                self._alt_text(child.get("descr"))
                self._alt_text(child.get("title"))
            elif tag == _MC + "AlternateContent":
                choice = child.find(_MC + "Choice")
                self._drawing(choice if choice is not None else child, reason)
            elif local not in _DRAWING_SKIP:
                self._drawing(child, reason)

    # --- xlsx -----------------------------------------------------------------

    def _xlsx(self) -> None:
        self._office_properties()
        source = "xl/workbook.xml"
        workbook = self.part(source)
        sheets = {rid: target for rid, kind, target, external in self.rels(source)
                  if kind == "worksheet" and not external}
        shared_part = (self.parts_of(source, "sharedStrings", r"xl/sharedStrings\.xml") or [None])[0]
        shared_root = self.part(shared_part)
        shared = [_cell_text(si) for si in shared_root.iter(_S + "si")] if shared_root is not None else []
        for defined in workbook.iter(_S + "definedName"):
            name = defined.get("name") or ""
            if not name.startswith("_xlnm."):  # built-in print areas and filters
                self.b.hide("defined name", f"{_field(name)} = {_field(_text(defined))}")
        for sheet in workbook.iter(_S + "sheet"):
            name = sheets.get(sheet.get(_R + "id"))
            root = self.part(name)
            if root is None:
                continue
            title = _field(sheet.get("name") or "")
            state = sheet.get("state") or "visible"
            if state in ("hidden", "veryHidden"):
                self.b.add(None, f"\n## Sheet: {title} (hidden)\n")
                reason = "hidden sheet" if state == "hidden" else "very hidden sheet"
                self.b.hide(reason, self.b.capture(lambda r=root: self._sheet(r, shared)))
            else:
                self.b.add(None, f"\n## Sheet: {title}\n")
                self._sheet(root, shared)
            for comments in self.parts_of(name, "comments"):
                for comment in self.part(comments).iter(_S + "comment"):
                    text = _cell_text(comment.find(_S + "text")) if comment.find(_S + "text") is not None else ""
                    if text.strip():
                        self.b.hide("cell comment", f"{_field(comment.get('ref') or '')}: {text}")

    def _sheet(self, root, shared: list[str]) -> None:
        hidden_columns = []
        for col in root.iter(_S + "col"):
            if (col.get("hidden") or "").lower() in ("1", "true"):
                try:
                    hidden_columns.append((int(col.get("min") or 0), int(col.get("max") or 0)))
                except ValueError:
                    continue
        for row in root.iter(_S + "row"):
            visible, concealed = [], []
            for cell in row.iter(_S + "c"):
                value = _cell_value(cell, shared)
                if value:
                    column = _column(cell.get("r") or "")
                    hidden = any(lo <= column <= hi for lo, hi in hidden_columns)
                    (concealed if hidden else visible).append(value)
            if (row.get("hidden") or "").lower() in ("1", "true"):
                self.b.hide("hidden row", "\t".join(visible + concealed))
                continue
            self.b.add(None, "\t".join(visible))
            if concealed:
                self.b.hide("hidden column", "\t".join(concealed))
            self.b.add(None, "\n")

    # --- odt ------------------------------------------------------------------

    def _odt(self) -> None:
        manifest = self.read("META-INF/manifest.xml") or b""
        if b"encryption-data" in manifest:
            raise _Refused(_ENCRYPTED)
        meta = self.part("meta.xml")
        for el in meta.iter() if meta is not None else ():
            if el.tag in _ODF_META_FIELDS:
                self._property(_ODF_META_FIELDS[el.tag], _text(el))
            elif el.tag == _META + "user-defined":
                self._custom_property(el.get(_META + "name") or "", _text(el))
        content, styles_root = self.part("content.xml"), self.part("styles.xml")
        styles = _OdfStyles([styles_root, content])
        body = content.find(f"{_OFFICE}body/{_OFFICE}text")
        self._odf_inner(body if body is not None else content, None, {}, styles, False)
        for tag, reason in ((_STYLE + "header", "page header"), (_STYLE + "header-left", "page header"),
                            (_STYLE + "header-first", "page header"), (_STYLE + "footer", "page footer"),
                            (_STYLE + "footer-left", "page footer"), (_STYLE + "footer-first", "page footer")):
            for el in styles_root.iter(tag) if styles_root is not None else ():
                self.b.hide(reason, self.b.capture(lambda e=el: self._odf_inner(e, None, {}, styles, False)))

    def _odf_inner(self, el, reason, props, styles, in_par) -> None:
        here = reason or _hidden_reason(props, "hidden text (style)")
        if in_par:
            self.b.add(here, el.text)
        for child in el:
            if isinstance(child.tag, str):
                self._odf_child(child, reason, props, styles, in_par)
            if in_par:
                self.b.add(here, child.tail)

    def _odf_child(self, el, reason, props, styles, in_par) -> None:
        tag = el.tag
        here = reason or _hidden_reason(props, "hidden text (style)")
        if tag in (_TEXT + "p", _TEXT + "h"):
            if el.find(f".//{_TEXT}hidden-paragraph") is not None:
                reason = reason or "hidden paragraph"
            self._odf_inner(el, reason, styles.apply(el.get(_TEXT + "style-name"), props), styles, True)
            self.b.add(reason, "\n")
        elif tag in (_TEXT + "span", _TEXT + "a"):
            if tag == _TEXT + "a":
                self._odf_link(el.get(_XLINK + "href"))
            self._odf_inner(el, reason, styles.apply(el.get(_TEXT + "style-name"), props), styles, in_par)
        elif tag == _TEXT + "s":
            # A run of spaces carries no text; the bound only stops a huge count allocating memory.
            try:
                count = min(max(int(el.get(_TEXT + "c") or 1), 1), 100)
            except ValueError:
                count = 1
            self.b.add(here, " " * count)
        elif tag == _TEXT + "tab":
            self.b.add(here, "\t")
        elif tag == _TEXT + "line-break":
            self.b.add(here, "\n")
        elif tag == _OFFICE + "annotation":
            creator = el.find(_DC + "creator")
            author = _field(_text(creator)) if creator is not None else ""
            parts = [c for c in el if isinstance(c.tag, str) and c.tag not in (_DC + "creator", _DC + "date")]
            text = self.b.capture(lambda: [self._odf_child(c, None, {}, styles, False) for c in parts]).strip()
            self.b.hide("comment", f"{author}: {text}" if author and text else text)
        elif tag == _TEXT + "section":
            display = el.get(_TEXT + "display")
            if display == "none":
                reason = reason or "hidden section"
            elif display == "condition":
                reason = reason or "conditional section"
            source = el.find(_TEXT + "section-source")
            if source is not None:
                self._odf_link(source.get(_XLINK + "href"))
            self._odf_inner(el, reason, props, styles, False)
        elif tag == _TEXT + "hidden-text":
            self.b.hide("hidden text (field)", el.get(_TEXT + "string-value") or _text(el))
        elif tag == _TEXT + "note":
            citation = el.find(_TEXT + "note-citation")
            if citation is not None:
                self.b.add(here, _text(citation))
            body = el.find(_TEXT + "note-body")
            if body is not None:
                self.b.hide("footnote", self.b.capture(lambda: self._odf_inner(body, None, {}, styles, False)))
        elif tag == _TEXT + "tracked-changes":
            for deletion in el.iter(_TEXT + "deletion"):
                parts = [c for c in deletion if isinstance(c.tag, str) and c.tag != _OFFICE + "change-info"]
                self.b.hide("tracked deletion", self.b.capture(
                    lambda p=parts: [self._odf_child(c, None, {}, styles, False) for c in p]))
        elif tag in (_SVG + "title", _SVG + "desc"):
            self._alt_text(_text(el))
        elif tag in (_DRAW + "image", _DRAW + "object", _DRAW + "object-ole", _DRAW + "plugin",
                     _DRAW + "floating-frame"):
            self._odf_link(el.get(_XLINK + "href"))
            self._odf_inner(el, reason, props, styles, False)
        elif tag in (_OFFICE + "scripts", _OFFICE + "event-listeners"):
            if len(el):
                self.note_once(_MACROS)
        elif tag in (_TEXT + "hidden-paragraph", _OFFICE + "annotation-end", _OFFICE + "change-info",
                     _TEXT + "sequence-decls", _TEXT + "variable-decls", _TEXT + "user-field-decls"):
            return
        else:
            self._odf_inner(el, reason, props, styles, in_par)

    def _odf_link(self, href: str | None) -> None:
        href = (href or "").strip()
        if href and (_URL_SCHEME.match(href) or href.startswith(("/", "../", "\\"))):
            self._external.append(f"link: {href}")

    # --- rtf ------------------------------------------------------------------

    def _rtf(self, data: bytes) -> None:
        _Rtf(self).run(data.decode("latin-1"))

    # --- pdf ------------------------------------------------------------------

    def _pdf(self, data: bytes) -> None:
        from siftfetch.downloader import _pdf_text

        try:
            from pypdf import PdfReader
        except ImportError:
            _, status = _pdf_text(data)
            raise _Refused("no PDF extractor", note=status) from None
        try:
            reader = PdfReader(io.BytesIO(data))
            encrypted = reader.is_encrypted
        except Exception:
            raise _Refused("malformed pdf") from None
        if encrypted:
            raise _Refused(_ENCRYPTED)
        text, status = _pdf_text(data)
        if text is None:
            raise _Refused("PDF text could not be read", note=status)
        if status == "partially scanned":
            raise _too_long()  # the extractor stopped early; a grade of part of it would misstate the whole
        if status != "scanned":
            self.notes.append(status)
        self._pdf_step("properties", self._pdf_info, reader)
        self.b.add(None, text + "\n")
        self._pdf_step("annotations", self._pdf_annotations, reader)
        self._pdf_step("catalog", self._pdf_catalog, reader)

    def _pdf_step(self, label: str, step, reader) -> None:
        # Properties and annotations are content: reading part of them would grade part of the
        # file, so a failure refuses it. The catalog only adds notes, so a failure costs a note.
        try:
            step(reader)
        except _Refused:
            raise
        except Exception:
            if label != "catalog":
                raise _Refused(f"PDF {label} could not be read; not scanned in part") from None
            self.notes.append(f"PDF {label} could not be read fully")

    def _pdf_info(self, reader) -> None:
        info = reader.metadata
        for key, value in (info.items() if info else ()):
            value = _pdf_str(value)
            if str(key) in _PDF_FIELDS:
                self._property(_PDF_FIELDS[str(key)], value)
            else:
                self._custom_property(str(key).lstrip("/"), value)

    def _pdf_annotations(self, reader) -> None:
        seen, count = set(), 0
        for page in reader.pages:
            annots = page.get("/Annots")
            annots = annots.get_object() if annots is not None else []
            for ref in annots or []:
                count += 1
                if count > _MAX_PDF_ANNOTATIONS:
                    raise _Refused(f"PDF has more than {_MAX_PDF_ANNOTATIONS:,} annotations; not scanned in part")
                annot = ref.get_object()
                if not hasattr(annot, "get"):
                    continue
                subtype = str(annot.get("/Subtype", ""))
                if subtype == "/FileAttachment":
                    self.note_once("PDF embedded files not opened")
                action = annot.get("/A")
                action = action.get_object() if action is not None else None
                if hasattr(action, "get"):
                    if action.get("/URI") is not None:
                        self._external.append(f"link: {_pdf_str(action.get('/URI'))}")
                    if str(action.get("/S", "")) in ("/JavaScript", "/Launch"):
                        self.note_once("PDF scripts or launch actions present; never run")
                contents = _pdf_str(annot.get("/Contents")) if annot.get("/Contents") is not None else ""
                if subtype != "/Popup" and contents.strip() and contents not in seen:
                    seen.add(contents)
                    author = _field(_pdf_str(annot.get("/T"))) if annot.get("/T") is not None else ""
                    self.b.hide("PDF annotation", f"{author}: {contents}" if author else contents)

    def _pdf_catalog(self, reader) -> None:
        root = reader.trailer["/Root"].get_object()
        names = root.get("/Names")
        names = names.get_object() if names is not None else {}
        action = root.get("/OpenAction")
        action = action.get_object() if action is not None else None
        scripted = "/JavaScript" in names or "/AA" in root or (
            hasattr(action, "get") and str(action.get("/S", "")) in ("/JavaScript", "/Launch"))
        if scripted:
            self.note_once("PDF scripts or launch actions present; never run")
        if "/EmbeddedFiles" in names:
            self.note_once("PDF embedded files not opened")


def _check_headers(infos: list[zipfile.ZipInfo]) -> None:
    """Refuse on the declared sizes; ``_Doc.read`` enforces the same limits on the real bytes."""
    total = 0
    for info in infos:
        if info.flag_bits & 0x1:
            raise _Refused(_ENCRYPTED)
        if info.file_size > RATIO_FLOOR_BYTES and info.file_size > info.compress_size * MAX_COMPRESSION_RATIO:
            raise _Refused(_RATIO)
        total += info.file_size
    if total > MAX_UNPACKED_BYTES:
        raise _Refused(f"archive would unpack to more than {MAX_UNPACKED_BYTES // MIB} MiB")


def _dark(fill: str | None) -> bool:
    return bool(fill) and fill.upper() not in ("AUTO", "FFFFFF")


def _on(el) -> bool:
    value = el.get(_W + "val")
    return value is None or value.lower() not in ("0", "false", "off")


def _word_props(rpr) -> dict:
    props: dict = {}
    if rpr is None:
        return props
    for tag in ("vanish", "specVanish"):
        el = rpr.find(_W + tag)
        if el is not None:
            props["vanish"] = _on(el)
    size = rpr.find(_W + "sz")
    if size is not None:
        try:
            props["small"] = int(size.get(_W + "val") or "") <= 2  # half-points
        except ValueError:
            pass
    color = rpr.find(_W + "color")
    if color is not None:
        props["white"] = ((color.get(_W + "val") or "").upper() == "FFFFFF"
                          or (color.get(_W + "themeColor") or "") in ("background1", "light1"))
    shading = rpr.find(_W + "shd")
    highlight = rpr.find(_W + "highlight")
    if (shading is not None and _dark(shading.get(_W + "fill"))) or (
            highlight is not None and (highlight.get(_W + "val") or "none").lower() not in ("none", "white")):
        props["shaded"] = True
    return props


class _WordStyles:
    """Run properties from styles.xml that hide text, resolved through ``basedOn``."""

    def __init__(self, root) -> None:
        self.defaults: dict = {}
        self.styles: dict[str, dict] = {}
        self.shaded_tables: set[str] = set()
        self.default_paragraph = None
        if root is None:
            return
        self.defaults = _word_props(root.find(f"{_W}docDefaults/{_W}rPrDefault/{_W}rPr"))
        raw, based, shaded = {}, {}, set()
        for style in root.iter(_W + "style"):
            sid = style.get(_W + "styleId") or ""
            raw[sid] = _word_props(style.find(_W + "rPr"))
            parent = style.find(_W + "basedOn")
            based[sid] = parent.get(_W + "val") if parent is not None else None
            if any(_dark(s.get(_W + "fill")) for s in style.iter(_W + "shd")):
                shaded.add(sid)
            if style.get(_W + "type") == "paragraph" and (style.get(_W + "default") or "") in ("1", "true"):
                self.default_paragraph = sid
        for sid in raw:
            chain = _style_chain(sid, raw, based)
            merged: dict = {}
            for name in reversed(chain):
                merged.update(raw[name])
            self.styles[sid] = merged
            if shaded & set(chain):
                self.shaded_tables.add(sid)

    def paragraph(self, ppr, inherited: dict) -> dict:
        sid = self.default_paragraph
        props = dict(inherited)
        if ppr is not None:
            style = ppr.find(_W + "pStyle")
            sid = style.get(_W + "val") if style is not None else sid
            shading = ppr.find(_W + "shd")
            if shading is not None and _dark(shading.get(_W + "fill")):
                props["shaded"] = True
        props.update(self.styles.get(sid, {}))
        return props

    def run(self, rpr, paragraph: dict) -> dict:
        props = dict(paragraph)
        if rpr is not None:
            style = rpr.find(_W + "rStyle")
            if style is not None:
                props.update(self.styles.get(style.get(_W + "val"), {}))
        props.update(_word_props(rpr))
        return props


def _style_chain(name: str, raw: dict, parents: dict) -> list[str]:
    """``name`` and its ancestors, nearest first; a cycle ends the chain."""
    chain, current = [], name
    while current in raw and current not in chain:
        if len(chain) >= _MAX_STYLE_DEPTH:
            raise _Refused(f"style inheritance deeper than {_MAX_STYLE_DEPTH} levels; not scanned in part")
        chain.append(current)
        current = parents[current]
    return chain


def _odf_props(style) -> dict:
    props: dict = {}
    text = style.find(_STYLE + "text-properties")
    if text is not None:
        display = text.get(_TEXT + "display")
        if display is not None:
            props["vanish"] = display in ("none", "condition")
        color = text.get(_FO + "color")
        if color:
            props["white"] = color.lower() in ("#ffffff", "#fff")
        size = re.fullmatch(r"\s*([\d.]+)pt\s*", text.get(_FO + "font-size") or "")
        if size:
            try:
                props["small"] = float(size[1]) <= 1
            except ValueError:
                pass
    for kind in ("text-properties", "paragraph-properties", "table-cell-properties"):
        el = style.find(_STYLE + kind)
        background = (el.get(_FO + "background-color") or "").lower() if el is not None else ""
        if background and background not in ("transparent", "#ffffff", "#fff"):
            props["shaded"] = True
    return props


class _OdfStyles:
    def __init__(self, roots) -> None:
        raw, parents = {}, {}
        for root in roots:
            for style in root.iter(_STYLE + "style") if root is not None else ():
                name = style.get(_STYLE + "name") or ""
                raw[name] = _odf_props(style)
                parents[name] = style.get(_STYLE + "parent-style-name")
        self.styles = {}
        for name in raw:
            chain = _style_chain(name, raw, parents)
            merged: dict = {}
            for item in reversed(chain):
                merged.update(raw[item])
            self.styles[name] = merged

    def apply(self, name: str | None, props: dict) -> dict:
        return {**props, **self.styles[name]} if name in self.styles else props


def _cell_text(el) -> str:
    """Shared-string or inline text, without phonetic guides."""
    return "".join(t.text or "" for t in el.iter(_S + "t") if t.getparent().tag != _S + "rPh")


def _cell_value(cell, shared: list[str]) -> str:
    kind = cell.get("t") or "n"
    if kind == "inlineStr":
        inline = cell.find(_S + "is")
        return _cell_text(inline) if inline is not None else ""
    value = cell.find(_S + "v")
    raw = (value.text or "") if value is not None else ""
    if kind == "s":
        try:
            return shared[int(raw)]
        except (ValueError, IndexError):
            return ""
    if kind == "b":
        return {"1": "TRUE", "0": "FALSE"}.get(raw, raw)
    return raw


def _column(ref: str) -> int:
    number = 0
    for char in re.match(r"[A-Za-z]*", ref)[0].upper()[:3]:
        number = number * 26 + ord(char) - 64
    return number


def _pdf_str(value) -> str:
    if hasattr(value, "get_object"):
        value = value.get_object()
    return "" if value is None else str(value)


_RTF_TOKEN = re.compile(r"\\([a-zA-Z]{1,32})(-?\d{1,10})? ?|\\'([0-9a-fA-F]{2})|\\(.)|([{}])|([^\\{}]+)|(\\)", re.S)
_RTF_SKIP = {"fonttbl", "colortbl", "stylesheet", "listtable", "listoverridetable", "rsidtbl", "generator",
             "pict", "themedata", "colorschememapping", "datastore", "latentstyles", "xmlnstbl", "mmathPr",
             "fldinst", "objdata", "objclass", "objname", "bkmkstart", "bkmkend", "atnid", "atnauthor",
             "atndate", "atnref", "atnparent", "pgdsctbl", "revtbl", "filetbl", "pnseclvl", "nonshppict",
             "shpinst", "listtext", "pntext", "pntxtb", "pntxta", "xe", "tc", "userprops", "docvar",
             "fchars", "lchars", "protusertbl", "wgrffmtfilter", "passwordhash", "panose", "falt"}
_RTF_REGIONS = {"header": "page header", "headerl": "page header", "headerr": "page header",
                "headerf": "page header", "footer": "page footer", "footerl": "page footer",
                "footerr": "page footer", "footerf": "page footer", "footnote": "footnote",
                "annotation": "comment"}
_RTF_META = {"title": "title", "subject": "subject", "author": "author", "keywords": "keywords",
             "doccomm": "comments", "comment": "comments", "operator": "last modified by",
             "company": "company", "manager": "manager", "category": "category"}
_RTF_SYMBOLS = {"par": "\n", "line": "\n", "sect": "\n", "page": "\n", "row": "\n", "tab": "\t",
                "cell": "\t", "lquote": "\u2018", "rquote": "\u2019", "ldblquote": "\u201c",
                "rdblquote": "\u201d", "bullet": "\u2022", "endash": "\u2013", "emdash": "\u2014",
                "emspace": " ", "enspace": " ", "qmspace": " "}


class _Rtf:
    """A control-word reader for RTF: text, ``\\v`` hidden text, notes, headers and info."""

    def __init__(self, doc: _Doc) -> None:
        self.doc = doc
        self.codec = "cp1252"
        self.pending_skip = 0
        self.high_surrogate = None

    def run(self, text: str) -> None:
        state = {"skip": False, "hidden": False, "uc": 1, "info": False, "star": False,
                 "buf": None, "flush": None}
        stack: list[dict] = []
        pos = 0
        while pos < len(text):
            match = _RTF_TOKEN.match(text, pos)
            pos = match.end()
            word, param, hexbyte, symbol, brace, chunk, _ = match.groups()
            if brace == "{":
                if len(stack) >= _RTF_MAX_DEPTH:
                    raise _Refused("malformed rtf (groups nested too deeply)")
                stack.append(state)
                state = dict(state, star=False, flush=None)
                self.pending_skip = 0
            elif brace == "}":
                self._close(state)
                state = stack.pop() if stack else state
                self.pending_skip = 0
            elif chunk is not None:
                self._emit(state, chunk.replace("\r", "").replace("\n", ""))
            elif hexbyte is not None:
                self._emit(state, bytes([int(hexbyte, 16)]).decode(self.codec, errors="replace"))
            elif symbol is not None:
                if symbol == "*":
                    state["star"] = True
                elif symbol in "\\{}":
                    self._emit(state, symbol)
                elif symbol in "\r\n":
                    self._emit(state, "\n")
                elif symbol == "~":
                    self._emit(state, " ")
                elif symbol == "_":
                    self._emit(state, "-")
            elif word is not None:
                pos = self._word(state, word, param, text, pos)
        while stack:
            self._close(state)
            state = stack.pop()

    def _word(self, state: dict, word: str, param: str | None, text: str, pos: int) -> int:
        number = int(param) if param is not None else None
        if word == "bin":
            return pos + max(0, number or 0)  # raw binary data (pictures, objects); readers never show it as text
        if word in _RTF_META and state["info"]:
            state.update(skip=False, buf=[], flush=("meta", _RTF_META[word]))
        elif word == "info":
            state.update(info=True, skip=True)
        elif word in _RTF_REGIONS and not state["skip"]:
            state.update(buf=[], flush=("region", _RTF_REGIONS[word]))
        elif word in _RTF_SKIP:
            state["skip"] = True
        elif word in ("object", "objlink", "objautlink"):
            self.doc.note_once("embedded objects not opened" if word == "object" else "linked content not followed (object link)")
        elif word == "template":
            self.doc.note_once("linked content not followed (document template)")
            state["skip"] = True
        elif state["star"] and word not in _RTF_REGIONS:
            state["skip"] = True  # an ignorable destination this reader does not know
        elif word == "v":
            state["hidden"] = number is None or number != 0
        elif word == "plain":
            state["hidden"] = False
        elif word == "uc":
            # The count of fallback characters skipped after each \u. A larger count is
            # cut, so surplus fallback text is shown and scanned, never dropped.
            state["uc"] = min(max(number or 0, 0), 10)
        elif word == "ansicpg" and number:
            try:
                "".encode(f"cp{number}")
                self.codec = f"cp{number}"
            except LookupError:
                pass
        elif word == "u" and number is not None:
            self._unicode(state, number + 65536 if number < 0 else number)
            self.pending_skip = state["uc"]
        elif word in _RTF_SYMBOLS:
            self._emit(state, _RTF_SYMBOLS[word])
        state["star"] = False
        return pos

    def _unicode(self, state: dict, code: int) -> None:
        if 0xD800 <= code <= 0xDBFF:
            self.high_surrogate = code
            return
        if 0xDC00 <= code <= 0xDFFF:
            high, self.high_surrogate = self.high_surrogate, None
            char = chr(0x10000 + ((high - 0xD800) << 10) + (code - 0xDC00)) if high else "\ufffd"
        else:
            char = chr(code)
        self._emit(state, char, counted=False)

    def _emit(self, state: dict, text: str, counted: bool = True) -> None:
        if counted and self.pending_skip:
            dropped = min(self.pending_skip, len(text))
            self.pending_skip -= dropped
            text = text[dropped:]
        if not text or state["skip"]:
            return
        if state["buf"] is not None:
            state["buf"].append(text)
        else:
            self.doc.b.add("hidden text (\\v)" if state["hidden"] else None, text)

    def _close(self, state: dict) -> None:
        if not state["flush"]:
            return
        kind, label = state["flush"]
        value = "".join(state["buf"])
        if kind == "meta":
            self.doc._property(label, value)
        else:
            self.doc.b.hide(label, value)
