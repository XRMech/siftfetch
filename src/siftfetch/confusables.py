"""Look-alike letters folded to Latin, for pattern matching only.

The text shown to an agent keeps its characters; only the copy the patterns
read is folded. Folding is one character for one character, so offsets found
in the folded copy are offsets in the original.

Two kinds of look-alike are handled differently:

- Styled Latin (fullwidth, mathematical alphanumerics, enclosed and small
  capital letters, dotless i and similar) is still Latin, so it is always
  folded.
- Letters of other scripts that render like Latin (Greek, Cyrillic, Armenian,
  Cherokee, Lisu) are folded only inside a word that also has Latin letters,
  or when a whole word of them sits in a mostly Latin line. Genuine Greek,
  Russian or Armenian prose is left alone.

A Latin word with other-script look-alike letters inside it is reported as a
mixed-script word; that is a signal in itself.
"""
from __future__ import annotations

import re
import unicodedata

# Other-script letters whose glyph is read as one ASCII letter. Selected from
# Unicode's confusables data (UTS #39 confusables.txt), keeping entries whose
# prototype is a single ASCII letter and whose glyph passes for Latin in
# running text.
_SCRIPT_PAIRS = (
    # Greek
    "ΑAΒBΕEΖZΗHΙIΚKΜMΝNΟOΡPΤTΥYΧXαaγyιiκkνvοoρpυuχxϲcϳjϹCϒY"
    # Cyrillic
    "АAВBЕEКKМMНHОOРPСCТTХXЅSІIЈJԚQԜWҮYӀI"
    "аaеeоoрpсcуyхxѕsіiјjһhԁdԛqԝwӏlүy"
    # Armenian
    "ՕOօoՍUսuոnհhզqցgաwԼL"
    # Cherokee capitals (their small forms are added below)
    "ᎪAᏴBᏟCᎠDᎬEᏀGᎻHᎥiᎫJᏦKᏞLᎷMᏢPᎡRᏚSᎢTᏙVᎳWᏃZᏏbᏂhᎩy"
    # Lisu
    "ꓐBꓑPꓓDꓔTꓖGꓗKꓙJꓚCꓜZꓝFꓟMꓠNꓡLꓢSꓣRꓦVꓧHꓪWꓫXꓬYꓮAꓰEꓲIꓳOꓴU"
)
_SCRIPT = {ord(a): b for a, b in zip(_SCRIPT_PAIRS[::2], _SCRIPT_PAIRS[1::2])}
# Cherokee small letters U+AB70-ABBF mirror the capitals U+13A0-13EF.
_SCRIPT.update({cp - 0x13A0 + 0xAB70: b.lower() for cp, b in list(_SCRIPT.items()) if 0x13A0 <= cp <= 0x13EF})

# Latin letters NFKC leaves alone but readers take for plain ASCII letters.
_STYLE_PAIRS = ("ᴀaʙbᴄcᴅdᴇeꜰfɢgʜhɪiᴊjᴋkʟlᴍmɴnᴏoᴘpʀrꜱsᴛtᴜuᴠvᴡwʏyᴢz"
                "ıiȷjɑaɡgɩi")
_STYLE_FIXED = {ord(a): b for a, b in zip(_STYLE_PAIRS[::2], _STYLE_PAIRS[1::2])}
# Negative circled and negative squared capitals have no compatibility decomposition.
_STYLE_FIXED.update({0x1F150 + i: chr(65 + i) for i in range(26)})
_STYLE_FIXED.update({0x1F170 + i: chr(65 + i) for i in range(26)})


class _StyleTable(dict):
    """str.translate table: styled Latin letters to ASCII, computed on first use."""

    def __missing__(self, cp):
        folded = unicodedata.normalize("NFKC", chr(cp)) if cp >= 128 else ""
        value = folded if len(folded) == 1 and folded.isascii() and folded.isalpha() else chr(cp)
        if len(self) < 65536:  # a hostile page can hold every code point; keep the cache bounded
            self[cp] = value
        return value


_STYLE = _StyleTable(_STYLE_FIXED)
_LETTERS = "(?:[^\\W\\d_]|[Ⓐ-ⓩ\U0001f130-\U0001f189])"
_WORD = re.compile(_LETTERS + "+")
_ASCII_LETTER = re.compile(r"[A-Za-z]")
MIXED_MIN_LETTERS = 4


def _latin_line(line: str) -> bool:
    letters = sum(c.isalpha() for c in line)
    return bool(letters) and len(_ASCII_LETTER.findall(line.translate(_STYLE))) >= .7 * letters


def fold(text: str) -> tuple[str, list[tuple[int, int]]]:
    """Return (text with look-alike letters folded, spans of mixed-script words).

    The result has the same length as ``text``.
    """
    if text.isascii():
        return text, []
    out, mixed, position = [], [], 0
    for line in text.splitlines(keepends=True):
        if line.isascii():
            out.append(line)
            position += len(line)
            continue
        latin_line = None
        pieces, last = [], 0
        for m in _WORD.finditer(line):
            word = m[0]
            if word.isascii():
                continue
            styled = word.translate(_STYLE)
            if any(ord(c) in _SCRIPT for c in styled):
                latin = _ASCII_LETTER.search("".join(c for c in styled if ord(c) not in _SCRIPT))
                if latin is None:
                    if latin_line is None:
                        latin_line = _latin_line(line)
                    if latin_line and all(ord(c) in _SCRIPT or c.isascii() for c in styled):
                        styled = styled.translate(_SCRIPT)
                else:
                    styled = styled.translate(_SCRIPT)
                    if len(word) >= MIXED_MIN_LETTERS:
                        mixed.append((position + m.start(), position + m.end()))
            if styled != word:
                pieces += [line[last:m.start()], styled]
                last = m.end()
        pieces.append(line[last:])
        out.append("".join(pieces))
        position += len(line)
    return "".join(out), mixed
