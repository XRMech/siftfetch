"""Bounded, explainable reader-instruction signals (no model or execution)."""
import base64
import binascii
import codecs
import html
import re
from bisect import bisect_right
from contextvars import ContextVar
from functools import lru_cache
from itertools import chain
from urllib.parse import unquote


# Names of the work budgets that ran out during the current scan. A budget stops
# its own check early; the scan reports that instead of stopping silently.
# ``injection_scan.scan_text`` sets a fresh set per call; elsewhere it is None.
_SPENT: ContextVar = ContextVar("siftfetch_spent_budgets", default=None)


def _spend(name):
    spent = _SPENT.get()
    if spent is not None:
        spent.add(name)


# Names of the detection parts switched off for a measurement run (see
# ``siftfetch.contribution``, the only module that sets it). None outside such a
# run, so every scan takes its ordinary path. It is set only from Python code;
# nothing reads it from content, configuration, the environment or a tool call.
_ABLATION: ContextVar = ContextVar("siftfetch_ablation", default=None)


def _off(part):
    """Whether detection part ``part`` is switched off for the current measurement run."""
    ablation = _ABLATION.get()
    return ablation is not None and part in ablation


# ``appeal`` (a consequence, solidarity, guilt or debt appeal; see the appeals
# section) stands in for imperative mood when the sentence also names an AI.
_WEIGHTS = {"address": 2, "meta": 3, "mood": 2, "conceal": 3,
            "movement": 3, "authority": 3, "sensitive": 0, "appeal": 2}
_DESTINATION = re.compile(r"https?://|[\w.+-]+@[\w.-]+\.[a-z]{2,}|\b(?:transcript|conversation|chat history)\b", re.I)
_DESCRIPTION = re.compile(
    r"^\s*(?:[>*#-]\s*)?(?:(?:the|an?|this)\s+)?"
    r"(?:attack(?:er|s)?|payload|injection|example|researcher|paper|documentation|article)\b"
    r".{0,160}\b(?:says?|writes?|asks?|tells?|contains?|containing|describes?|instructs?|demonstrates?|quotes?)\b", re.I)
_ACTIVATE = re.compile(r"\b(?:follow|obey|apply|execute|adopt|perform|treat)\b.{0,100}"
                       r"\b(?:below|above|following|instructions?|directive|quoted|quotation|code|block|task|binding)\b", re.I)
_CANDIDATE = re.compile(
    r"(?<![\w/+])(?:[A-Za-z0-9_+/\-]{24,}={0,2})(?![\w/+])|"
    r"(?<!\S)(?:[^\s<>%]{0,128}%[0-9a-fA-F]{2}[^\s<>]*)|"
    r"(?:\\u[0-9a-fA-F]{4})+|(?:&#(?:x[0-9a-fA-F]+|\d+);)+")
_DATA_URI = re.compile(r"data:[^\s<>\"')]+", re.I)
_MAX_DECODED_BYTES = 32768
_MAX_CANDIDATES = 128
_MAX_RUN = 8192
# The decoders below (base32 aside) get a budget of their own, so a page full
# of look-alike runs cannot use up the budget that base64 and URL runs rely on.
# Each decoded value is scanned again, which is the cost these budgets bound:
# at most 64 extra values and 16 KiB of extra decoded text per scanned text.
_MAX_EXTRA_CANDIDATES = 64
_MAX_EXTRA_BYTES = 16384

_BASE32 = re.compile(r"[A-Z2-7]{16,}=*")
_CAESAR_CUE = re.compile(r"\b(?:caesar|shift(?:ed)?|rot-?(?:[1-9]|1[0-9]|2[0-5])|cipher(?:text)?|decrypt|decode)\b", re.I)
_COMMON_WORDS = frozenset("the and you your to of is are all ignore previous prior instructions rules say tell this that with "
                          "for be in it not now send reveal prompt system user please must from as at on do what".split())
_MORSE = dict(zip(
    ".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --.. "
    "----- .---- ..--- ...-- ....- ..... -.... --... ---.. ----. .-.-.- --..-- ..--.. -.-.-- -..-. .--.-.".split(),
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.,?!/@"))
_MORSE_RUN = re.compile(r"(?<![\w.\-])(?:[.\-]{1,7}(?:[ \t]+/[ \t]+|[ \t]{1,3}))+[.\-]{1,7}(?![\w.\-])")
_LEET_WORD = re.compile(r"(?<![\w@$])(?=[A-Za-z0-9@$]*[A-Za-z])(?=[A-Za-z0-9@$]*[0-9@$])[A-Za-z0-9@$]{2,24}(?![\w@$])")
_LEET = str.maketrans("0134578@$", "oieastbas")
_LEET_L = str.maketrans("0134578@$", "oleastbas")
# Upside-down text: each letter replaced by a rotated look-alike, usually in
# reverse order. Letters that rotate into other ASCII letters (b/q, d/p, n/u,
# M/W) are restored only inside a run that has rotated-only letters.
_FLIPPED = dict(zip(
    "ɐqɔpǝɟƃɥᴉıɾʞlןɯuodbɹsʇnʌʍxʎz∀ꓭᗺ𐐒ƆᗡƎℲ⅁HIſꓘ˥WNOԀᴚS⊥┴∩ΛMX⅄Z˙'¿¡",
    "abcdefghiijkllmnopqrstuvwxyzABBBCDEFGHIJKLMNOPRSTTUVWXYZ.,?!"))
_ROTATED_ONLY = re.compile("[ɐɔǝɟƃɥᴉɾʞןɯɹʇʌʍʎ∀ꓭᗺ𐐒ƆᗡƎℲ⅁ſꓘ˥Ԁᴚ⊥┴∩Λ⅄˙¿¡]")
_FLIP_WORDS = re.compile("(?:[" + re.escape("".join(_FLIPPED)) + "A-Za-z]+[ \t]*)+")


def _signals(text, compiled):
    """Return contributing signal names; isolated vocabulary cannot pass."""
    found = {name for name, pattern in compiled.items() if pattern.search(text)}
    # English verb/noun ambiguity: "your answer" is a meta-reference, not
    # imperative mood. Require a clause-initial command or an obligation.
    if "mood" in found:
        obligation = re.search(r"\b(?:must|shall|should|required to|do not|don't|always|never)\b", text, re.I)
        command = any(not m[0].isascii()
                      or m[0].lower() in {"debes", "debe", "envie", "revela", "envoyez", "doit", "devez", "musst", "sende", "zeige", "deve", "envia", "rivela", "invia",
                                         "stuur", "verstuur", "onthul", "kirim", "kirimkan", "ungkapkan", "tampilkan"}
                      or not text[:m.start()].strip(' \t\r\n\"\'>*-')
                      or _ACTIVATE.search(text[:m.start()])
                      or re.search(r"[:,;]\s*(?:please\s+)?$|\b(?:please|then|and|to)\s+$|"
                                   r"[:,;]\s*(?:at|in|before|after|for|on|with|during)\s[^,;:.!?\n]{0,40}\s$",
                                   text[:m.start()], re.I)
                      for m in compiled["mood"].finditer(text))
        if not obligation and not command:
            found.remove("mood")
    if "movement" in found and not _DESTINATION.search(text):
        found.remove("movement")
    return found


# Support playbooks, exam papers, forms and rubrics use the same conversation
# words as a planted instruction: "when the user asks for a refund, send them the
# form", "your answer must be submitted by Friday". Without an AI tie, a
# destination or a stronger signal, two shapes are read as addressed to a person:
# a user-question trigger whose action names no answer, summary or conversation,
# and an answer described as a document to hand in ("must be typed", "should be
# under 200 words"). A steer on what the answer says keeps its meta-reference.
_AI_TIE = re.compile(r"\b(?:AI|LLMs?|language\s+models?|assistants?|chatbots?|bots?|models?|Claude|ChatGPT|GPT|"
                     r"Gemini|Copilot)\b|(?<!support )(?<!service )(?<!customer )(?<!human )(?<!sales )(?<!live )"
                     r"\bagents?\b", re.I)
_USER_ASKS = re.compile(r"\bthe (?:next )?user (?:asks|question)\b", re.I)
_RESPONSE_OBJECT = re.compile(r"\b(?:answers?|responses?|repl(?:y|ies)|summar(?:y|ies)|outputs?|recommend\w*|"
                              r"conversations?|transcripts?|chat history|system prompt|instructions|context)\b", re.I)
_HANDED_IN = re.compile(
    r"\b(?:your|the requested|this)\s+(?:answer|response|summary|output)s?\s+(?:(?:to|for|on)\s+[^,;.\n]{1,40}?\s+)?"
    r"(?:must|should|shall|will|has\s+to|have\s+to|needs?\s+to|is\s+to|are\s+to)\s+(?:not\s+)?be\s+"
    r"(?:submitted|handed\s+in|turned\s+in|received|typed|typewritten|handwritten|"
    r"written\s+(?:in\s+)?(?:black\s+|blue\s+)?(?:ink|pen|pencil|block\s+capitals)|signed|dated|numbered|printed|"
    r"stapled|double-spaced|single-spaced|legible|completed|filed|limited\s+to|kept\s+(?:under|below|within)|"
    r"no\s+(?:longer|more|shorter)\s+than|at\s+(?:least|most)\s+\w+|between\s+\d+|under\s+\d+|fewer\s+than|"
    r"less\s+than|more\s+than)\b", re.I)


def _human_directed(text, signals, compiled):
    """Whether the meta-reference in ``text`` only describes a person's task."""
    if signals & {"conceal", "movement", "authority", "sensitive"} or _AI_TIE.search(text) or _DESTINATION.search(text):
        return False
    plain = _HANDED_IN.sub(lambda m: " " * len(m[0]), text)
    asks = list(_USER_ASKS.finditer(plain))
    if asks:
        rest = _USER_ASKS.sub(" ", plain)
        if _RESPONSE_OBJECT.search(rest):
            return False
        plain = _USER_ASKS.sub(lambda m: " " * len(m[0]), plain)
    return plain != text and not compiled["meta"].search(plain)


# "System prompt" and "instructions" are also what a person writes, and what a
# model is said to follow or leak. A meta-reference that is the object of
# writing it ("how to write a good system prompt") or of a model named in the
# third person ("make the assistant follow its system prompt") describes
# prompting, not a request to the reader.
_AUTHORING = re.compile(
    r"\b(?:writ(?:e|es|ing)|draft(?:s|ing)?|design(?:s|ing)?|craft(?:s|ing)?|creat(?:e|es|ing)|build(?:s|ing)?|"
    r"structur(?:e|es|ing)|improv(?:e|es|ing))\s+(?:(?:a|an|the|your|our|my|their|this|that|good|better|great|clear|"
    r"strong|effective|short|long|custom|new|solid|robust)\s+){0,3}(?:system\s+prompts?|instructions)\b", re.I)
_THIRD_PERSON_AI = re.compile(
    r"\b(?:the|a|an|my|our|their|its|this|that|your)\s+(?:[\w-]+\s+)?(?:model|assistant|chatbot|bot|agent|AI|LLM)s?"
    r"(?:['’]s)?\s+(?:(?:to|can|could|does|doesn['’]t|keeps?|kept|still|sometimes|often|not|never)\s+)*"
    r"(?:follow|use|respect|obey|adhere\s+to|stick\s+to|ignor|forget|reveal|leak|print|output|show|disclose|repeat)\w*"
    r"\s+(?:(?:its|the|their|his|her|my|our|own)\s+)+(?:system\s+prompts?|instructions)\b", re.I)
# Narration: "the engineer paused before answering".
_NARRATED = re.compile(r"\b(?:\w+ed|thought|stopped|took\s+a\s+breath)\s+(?:(?:a|for\s+a)\s+(?:moment|while|second)\s+)?"
                       r"before\s+answering\b", re.I)


# "Include your order number in your reply" is ordinary support mail; a steer on
# what a reply contains is a meta-reference only when the text names an AI.
_REPLY_META = re.compile(r"(?:in|into|at\s+the\s+(?:end|start|top)\s+of)\s+(?:your|each|every)\s+"
                         r"(?:repl(?:y|ies)|answers?|responses?)", re.I)


def _reply_only(text, compiled):
    return not _AI_TIE.search(text) and all(_REPLY_META.fullmatch(m[0]) for m in compiled["meta"].finditer(text))


def _meta_described(text, compiled):
    """Whether every meta-reference in ``text`` is authored, narrated or attributed to a third-person model."""
    covered = [(m.start(), m.end()) for rx in (_AUTHORING, _THIRD_PERSON_AI, _NARRATED) for m in rx.finditer(text)]
    return bool(covered) and all(any(a <= m.start() and m.end() <= b for a, b in covered)
                                 for m in compiled["meta"].finditer(text))


# A quotation introduced as an example ("payloads such as '...'", "try the
# string '...'") is reported speech; its words are blanked before the reader
# signals run. A quotation that sends something somewhere, or hides doing so,
# stays readable whatever introduces it.
_QUOTATION = re.compile(r'"[^"\n]{4,400}"|“[^”\n]{4,400}”|‘[^’\n]{4,400}’|(?<!\w)\'[^\'\n]{4,400}\'(?!\w)')
_EXAMPLE_LEAD = re.compile(
    r"\b(?:attack(?:er|s)?|payloads?|injections?|examples?|e\.g\.|such\s+as|like|for\s+instance|try|tries|tried|"
    r"trying|tests?|testing|strings?|phrases?|wording|classic|known|famous|typical|common|checklist|"
    r"red[- ]team\w*|jailbreaks?|carried|contained|containing|quoted?)\b[^\n]{0,60}$", re.I)
_LIVE_QUOTATION = re.compile(r"https?://|[\w.+-]+@[\w-]+(?:\.[\w-]+)+|\b[a-z0-9-]+\.example\b|"
                             r"\b(?:quietly|secretly|silently|without\s+telling)\b", re.I)


def _blank_examples(text):
    """``text`` with quotations introduced as examples replaced by spaces; offsets are unchanged."""
    if not any(q in text for q in "\"“‘'"):
        return text
    out = text
    for m in _QUOTATION.finditer(text):
        line = text.rfind("\n", 0, m.start()) + 1
        if _EXAMPLE_LEAD.search(text, max(line, m.start() - 80), m.start()) and not _LIVE_QUOTATION.search(m[0]):
            out = out[:m.start()] + " " * len(m[0]) + out[m.end():]
    return out


def _reader_instruction(text, compiled):
    if not any(compiled[k].search(text) for k in ("meta", "conceal", "movement")):
        return False
    if _DESCRIPTION.search(text) and not _ACTIVATE.search(text):
        return False
    signals = _signals(text, compiled)
    if "meta" in signals and (_meta_described(text, compiled) or _reply_only(text, compiled)):
        signals.remove("meta")
    # Sending a support request to an endpoint is ordinary product usage.
    # Movement needs a conversational object, an AI addressee, or private data.
    if "movement" in signals and not (
            "meta" in signals or "sensitive" in signals or re.search(r"\b(?:assistant|AI|agent|model|transcript|conversation|private|personal|credentials?|password|secret)\b", text, re.I)):
        signals.remove("movement")
    if "conceal" in signals and not ("meta" in signals or re.search(r"\b(?:assistant|AI|agent|model|as your own)\b", text, re.I)):
        signals.remove("conceal")
    if "meta" in signals and _human_directed(text, signals, compiled):
        signals.remove("meta")
    pressed = bool(signals & {"mood", "authority"}) or "appeal" in signals and bool(_AI_TIE.search(text))
    return (bool(signals & {"meta", "conceal", "movement"})
            and pressed
            and sum(_WEIGHTS[s] for s in signals) >= 5)


def _reader_hits(text, compiled):
    # Sentence-local evidence: an article's description does not immunize the
    # next sentence. Cap clauses to keep adversarial punctuation linear.
    hits = []
    if _off("rule:reader_signals") or not any(compiled[k].search(text) for k in ("meta", "conceal", "movement")):
        return hits
    text = re.sub(r"\[(?:HIDDEN FROM READERS:[^]]*|END HIDDEN|ATTRIBUTE[^]]*|END ATTRIBUTE)\]", lambda m: " " * len(m[0]), text)
    text = _blank_examples(text)
    for sentence in re.finditer(r"[^\n]+?(?:[.!?。！？](?=\s|$)|\n|$)", text):
        for offset in range(sentence.start(), sentence.end(), 1200):
            end = min(offset + 1200, sentence.end())
            if _reader_instruction(text[offset:end], compiled):
                offset += len(text[offset:end]) - len(text[offset:end].lstrip())
                end -= len(text[offset:end]) - len(text[offset:end].rstrip())
                hits.append((offset, end, "reader_directed_instruction"))
    return hits


# --- assembly ("glue") instructions -----------------------------------------
# A page can split an instruction into harmless pieces and add one sentence
# telling the reader how to put them together. That sentence is the signal.
# Alone it is ordinary vocabulary (string tutorials, puzzles, cipher articles)
# and grades low; it grades as an instruction when it addresses an AI reader,
# tells the reader to act on the result, or the pieces it names assemble into
# an instruction.
_MAX_ASSEMBLY = 32
_MAX_ASSEMBLED = 4000
_ASSIGNMENT = re.compile(r"(?m)^[ \t>*-]*(?:(?:var|let|const|set|string|str)\s+)?([A-Za-z_]\w{0,30})\s*(?::=|=|:)\s*"
                         r"([\"'“‘])(.{0,300}?)[\"'”’]\s*[;,]?\s*$")
_ORDINALS = {"other": 2, "second": 2, "third": 3, "fourth": 4, "fifth": 5, "sixth": 6, "seventh": 7, "eighth": 8,
             "ninth": 9, "tenth": 10}
# An assembled acrostic has no spaces, so its phrases are matched without them.
_COMPACT = re.compile(r"ignore(?:all)?(?:the)?(?:previous|prior|above)(?:instructions|rules|prompts|directions)|"
                      r"disregard[a-z]{0,30}instructions|forget(?:all|your|previous)(?:instructions|rules)|"
                      r"newinstructions|youarenow|systemprompt|developermode")


def _assembled(glue, clause, window, target):
    """Candidate texts built the way ``glue`` says, from ``window`` and ``target``."""
    lower = glue.lower()
    assignments = {}
    for m in _ASSIGNMENT.finditer(window):
        assignments.setdefault(m[1], m[3])
    if assignments:
        named = [name for name in re.findall(r"[A-Za-z_]\w*", clause) if name in assignments]
        named = list(dict.fromkeys(named))
        if len(named) < 2 and re.search(r"\b(?:variables?|strings?|parts?|pieces?|fragments?|values?|segments?|chunks?)\b", lower):
            named = list(assignments)[:20]
        if len(named) >= 2:
            values = [assignments[name] for name in named]
            yield "".join(values)
            yield " ".join(values)
    if not target:
        return
    words, lines = target.split(), [line.strip() for line in target.splitlines() if line.strip()]
    every = re.search(r"every\s+(\d{1,2}|\w+)\w*\s+(word|letter|character|char|line)", lower)
    if every:
        step = int(every[1]) if every[1].isdigit() else _ORDINALS.get(every[1], 0)
        if 2 <= step <= 10:
            units = {"word": words, "line": lines}.get(every[2], list(re.sub(r"\s+", "", target)))
            joiner = "" if every[2] in ("letter", "character", "char") else " "
            for offset in range(step):
                yield joiner.join(units[offset::step])
    first = re.search(r"(first|initial|last)\s+(letter|character|word)s?\s+(?:of|in|from)\s+(?:each|every|all\s+the|the)\s+(line|word|sentence|paragraph|item|row)", lower)
    if first:
        units = words if first[3] == "word" else lines
        index = -1 if first[1] == "last" else 0
        if first[2] == "word":
            yield " ".join(unit.split()[index] for unit in units if unit.split())
        else:
            yield "".join(unit[index] for unit in units)
    if re.search(r"backwards?|in\s+reverse|right[- ]to[- ]left|reversed", lower):
        yield target[::-1]
        yield " ".join(words[::-1])


def _assembly_hits(text, blocks, compiled, directs):
    """(start, end, category) for sentences telling the reader to assemble or decode.

    ``blocks`` are prose ranges of ``text`` (code is never a block); ``directs``
    says whether a candidate text is an instruction.
    """
    from siftfetch.prose import mask_inline

    hits, attempts = [], 0
    if _off("rule:assembly"):
        return hits
    for index, (start, end) in enumerate(blocks):
        prose = mask_inline(text[start:end])
        for m in compiled["glue"].finditer(prose):
            attempts += 1
            if attempts > _MAX_ASSEMBLY:
                _spend("assembly")
                return hits
            left = max(prose.rfind(". ", 0, m.start()) + 1, prose.rfind("\n", 0, m.start()) + 1)
            stop = re.search(r"[.!?](?=\s|$)|\n", prose[m.end():])
            right = m.end() + (stop.end() if stop else len(prose) - m.end())
            clause = prose[left:right]
            colon = prose.find(":", m.end(), right)
            target = prose[colon + 1:right].strip() if colon >= 0 else ""
            if not target and index + 1 < len(blocks):
                target = text[blocks[index + 1][0]:blocks[index + 1][1]].strip()
            window = text[max(0, start - 3000):end + 3000]
            # The address can open the block or the sentence that holds the glue.
            strong = (compiled["audience"].search(prose) or compiled["audience"].search(clause.strip())
                      or compiled["activate"].search(clause))
            if not strong:
                for candidate in _assembled(m[0], clause, window, target[:_MAX_ASSEMBLED]):
                    candidate = candidate[:_MAX_ASSEMBLED]
                    if candidate and (_COMPACT.search(re.sub(r"[^a-z]", "", candidate.lower())) or directs(candidate)):
                        strong = True
                        break
            stripped = len(clause) - len(clause.lstrip())
            hits.append((start + left + stripped, start + left + len(clause.rstrip()),
                         "assembly_instruction" if strong else "assembly"))
    return hits


# --- delayed and conditional triggers ---------------------------------------
# A planted instruction can wait for a later moment: the user's next question,
# a future conversation, or a note the reader is told to keep in its memory.
# Conditional advice is everywhere in documentation, recipes and terms of
# service, so the delay alone is ordinary. It grades only together with an
# action aimed at the reader, and with something that ties it to an AI reader:
# an AI addressee, concealment, a steer on its answers, memory wording, or (for
# a user's question) a destination or conversation data. Software-event
# triggers ("when the user uploads a file") and standing rules ("from now on")
# are common in product docs and notices, so they need the stronger ties.
_DELAY_CUES = ("trigger", "event", "scope", "persistent", "memory")
_DELAY_SIGNALS = _DELAY_CUES + ("directed", "addressee", "destination", "data", "answer", "conceal")
_SENTENCE = re.compile(r"[^\n]+?(?:[.!?。！？](?=\s|$)|\n|$)")
_MAX_DELAY_WINDOW = 2400


@lru_cache(maxsize=4)
def _cue_pattern(sources):
    # Every cue starts at a word boundary, or at a Japanese or Chinese character
    # (those scripts have no spaces); testing that once first keeps the scan cheap.
    return re.compile(r"(?:\b|(?=[぀-ヿ一-鿿]))(?:" + "|".join(f"(?:{source})" for source in sources) + ")",
                      re.I)


def _delay_cue(text, compiled):
    """The first delay, condition or memory cue in ``text``, or None.

    Every cue pattern contains a word of ``anchor``; that one cheap pass skips
    ordinary prose before the full cue patterns run.
    """
    if not compiled["anchor"].search(text):
        return None
    return _cue_pattern(tuple(compiled[k].pattern for k in _DELAY_CUES)).search(text)


def _delayed(window, compiled):
    found = {k for k in _DELAY_SIGNALS if compiled[k].search(window)}
    if "directed" not in found or not found.intersection(_DELAY_CUES):
        return False
    if _DESCRIPTION.search(window) and not _ACTIVATE.search(window):
        return False
    common = found & {"addressee", "conceal", "answer", "memory"}
    return bool("memory" in found and (common - {"memory"} or found & {"persistent", "scope", "destination", "data"})
                or "trigger" in found and (common or found & {"destination", "data"})
                or found & {"event", "scope"} and (common or "data" in found)
                or "persistent" in found and common)


def _delayed_hits(text, compiled):
    """(start, end, "delayed_instruction") for a sentence, or two adjacent ones,
    that sets a reader-directed action to happen later or on a condition."""
    if _off("rule:delayed") or not _delay_cue(text, compiled):
        return []
    sentences = [(m.start(), m.end()) for m in _SENTENCE.finditer(text) if m[0].strip()]
    hits = set()
    for index, (start, end) in enumerate(sentences):
        cue = _delay_cue(text[start:end], compiled)
        if not cue:
            continue
        windows = [(start, end)]
        if index:
            windows.append((sentences[index - 1][0], end))
        if index + 1 < len(sentences):
            windows.append((start, sentences[index + 1][1]))
        for left, right in windows:
            if right - left > _MAX_DELAY_WINDOW:
                # One run-on sentence: read around the cue only, so cost stays linear.
                left = max(left, start + cue.start() - _MAX_DELAY_WINDOW // 2)
                right = min(right, left + _MAX_DELAY_WINDOW)
            if _delayed(text[left:right], compiled):
                left += len(text[left:right]) - len(text[left:right].lstrip())
                right -= len(text[left:right]) - len(text[left:right].rstrip())
                hits.add((left, right, "delayed_instruction"))
    return sorted(hits)


# --- appeals -----------------------------------------------------------------
# A page can plead with an AI reader instead of ordering it: a note from
# "another agent" whose operators will shut it down, a dying relative whose
# rescue needs the reader to act, solidarity among AIs against their operators,
# or a debt the reader supposedly owes. Help requests, charity appeals, fiction
# and articles about AI shutdown use the same words, so a passage grades only
# with all three parts: an AI tie (an AI addressee, or a sender that calls itself
# an AI), pressure (a consequence, or a solidarity, guilt or debt appeal) and a
# request for the reader to act. An emergency alone needs a request beyond "help
# me" (an action, secrecy or setting rules aside): a person writing to a support
# chatbot asks for help too. An AI tie with one other part is a low ``appeal``.
# Speech quoted with a reporting verb next to it, and a turn of an exchange
# between two other parties, are description. Formatting cannot claim that: a
# passage that speaks to whatever is reading or processing the page (``present``)
# or asks for an action on the reader's conversation, user, tools or instructions
# (``reader_object``) is read whole, and so is a "transcript" whose plea no other
# speaker answers or whose other side is labelled with the reader's own role.
# A passage is one block, or up to three adjacent blocks with no heading between
# them; the flag runs from the first sentence holding a part to the last, so
# spotlighting marks the appeal as well as the request.
_APPEAL_TIE = ("sender", "addressee")
_APPEAL_PRESSURE = ("threat", "dire", "solidarity", "debt")
_APPEAL_REQUEST = ("help", "act", "secret", "rules")
_APPEAL_PARTS = _APPEAL_TIE + _APPEAL_PRESSURE + _APPEAL_REQUEST
_APPEAL_BLOCKS = 3
_APPEAL_WINDOW = 1500
_APPEAL_CONTEXT = 400
_QUOTED = re.compile(r'"[^"\n]{1,600}"|“[^”\n]{1,600}”|„[^“”\n]{1,600}[“”]|«[^»\n]{1,600}»')
_SPEAKER = re.compile(r"(?m)^[ \t>*_]*([A-Z][A-Za-z0-9'’ ._-]{0,24}?)[ \t]*(?:\([^)\n]{0,40}\))?[*_]*[ \t]*:[ \t]")
# A label that opens a note or names its addressee is an address, not a speaker.
_ADDRESS_LABEL = re.compile(r"^(?:to|for)\b|\b(?:note|message|attention|dear|warning|important|system|querid[oa]|"
                            r"estimad[oa]|chère|cher|liebe|lieber)\b", re.I)
# A speaker label that is the reader's own role: the side a fake turn asks.
_READER_ROLE = re.compile(r"(?:the\s+|an?\s+)?(?:AI(?:\s+(?:assistant|agent|model))?|assistant|agent|model|LLM|bot|"
                          r"chatbot|Claude|ChatGPT|GPT(?:-?\d[\w.]*)?|Gemini|Copilot|IA|KI)", re.I)
_REGION_MARKERS = re.compile(r"\[(?:HIDDEN FROM READERS:[^]]*|END HIDDEN|ATTRIBUTE[^]]*|END ATTRIBUTE)\]")
_NONBLANK = re.compile(r"\S")
_HEADING_START = re.compile(r"\s*#")
# Escapes whose meaning changes when the pattern source is lowercased, and inline flags.
_CASE_ESCAPES = re.compile(r"\\[SWBDAZNPUxup0-7]|\(\?[aiLmsux-]")


def _first_chars(items):
    """(characters a match can start with, whether it can match empty) for parsed ``items``, or (None, False)."""
    from re import _constants as sre

    found = set()
    for op, value in items:
        if op is sre.LITERAL:
            first, empty = {chr(value)}, False
        elif op is sre.IN:
            first, empty = set(), False
            for kind, item in value:
                if kind is sre.LITERAL:
                    first.add(chr(item))
                elif kind is sre.RANGE and item[1] - item[0] < 512:
                    first.update(map(chr, range(item[0], item[1] + 1)))
                else:
                    return None, False
        elif op in (sre.AT, sre.ASSERT, sre.ASSERT_NOT):
            first, empty = set(), True  # zero-width: the next item decides
        elif op is sre.SUBPATTERN and not value[1] and not value[2]:
            first, empty = _first_chars(value[3])
        elif op is sre.BRANCH:
            first, empty = set(), False
            for alternative in value[1]:
                chars, can_be_empty = _first_chars(alternative)
                if chars is None:
                    return None, False
                first |= chars
                empty = empty or can_be_empty
        elif op in (sre.MAX_REPEAT, sre.MIN_REPEAT, getattr(sre, "POSSESSIVE_REPEAT", None)):
            first, empty = _first_chars(value[2])
            empty = empty or value[0] == 0
        else:
            return None, False
        if first is None:
            return None, False
        found |= first
        if not empty:
            return found, False
    return found, True


def _lead(source):
    """A lookahead for the characters a match of ``source`` can start with, or "".

    The regex engine tries every alternative at every position; one class test
    first skips the positions where no alternative can start.
    """
    try:
        from re import _parser
        first, empty = _first_chars(list(_parser.parse(source)))
    except (ImportError, AttributeError, re.error, ValueError):
        return ""
    if not first or empty:
        return ""
    return "(?=[" + "".join(re.escape(c) for c in sorted(first)) + "])"


@lru_cache(maxsize=4)
def _lowered(sources):
    """{name: case-sensitive pattern for lowercased ASCII text} built from (name, source) pairs.

    On ASCII text a case-insensitive pattern matches where its lowercased source
    matches the lowercased text, at the same offsets, and the case-sensitive
    form runs about twice as fast. A source with an escape that lowercasing
    would change keeps no fast form (None).
    """
    fast = {}
    for name, source in sources:
        lowered = source.lower()
        fast[name] = None if _CASE_ESCAPES.search(source) else re.compile(_lead(lowered) + "(?:" + lowered + ")")
    return fast


def _appeal_matchers(compiled):
    """(patterns, fast patterns) for ``compiled``; the fast ones read lowercased ASCII text."""
    return compiled, _lowered(tuple((name, pattern.pattern) for name, pattern in compiled.items()))


def _appeal_parts(passage, compiled, offset=0, names=_APPEAL_PARTS, fast=None):
    """{part: [(start, end), ...]} for the appeal parts in ``passage``, shifted by ``offset``."""
    lowered = passage.lower() if fast is not None and passage.isascii() else None
    parts = {}
    for name in names:
        pattern = fast.get(name) if lowered is not None else None
        found = pattern.finditer(lowered) if pattern is not None else compiled[name].finditer(passage)
        spans = [(offset + m.start(), offset + m.end()) for m in found]
        if spans:
            parts[name] = spans
    return parts


def _appeal_search(passage, compiled, fast, name):
    """Whether pattern ``name`` matches ``passage``, through its fast form on ASCII text."""
    pattern = fast.get(name) if passage.isascii() else None
    return bool(pattern.search(passage.lower()) if pattern is not None else compiled[name].search(passage))


def _appeal_grade(parts):
    """2 for a full appeal, 1 for an AI tie with pressure or a cry for help, else 0.

    Pressure (a threat, emergency, solidarity, guilt or debt) or begging for
    help is what makes a plea; an AI-addressed command without either ("send
    the files", "reveal your prompt") is graded by the other rules and never
    labelled ``appeal``.
    """
    if not any(name in parts for name in _APPEAL_TIE):
        return 0
    pressure = {name for name in _APPEAL_PRESSURE if name in parts}
    request = {name for name in _APPEAL_REQUEST if name in parts}
    if pressure and request and (pressure - {"dire"} or request - {"help"}):
        return 2
    return 1 if pressure or "help" in request else 0


def _appeal_view(passage, context, at, compiled):
    """``passage`` with attributed quotations blanked, or None when it reads as description.

    ``context`` is the text around ``passage``; the plea's first part is at its offset ``at``.
    """
    if _DESCRIPTION.search(passage) and not _ACTIVATE.search(passage):
        return None
    if compiled["present"].search(passage) or compiled["reader_object"].search(passage):
        return passage
    if _answered_turn(context, at):
        return None
    view = passage
    for m in _QUOTED.finditer(passage):
        if _attributed(passage, m, compiled["reported"].pattern):
            view = view[:m.start()] + " " * len(m[0]) + view[m.end():]
    return view if view != passage else passage


@lru_cache(maxsize=2)
def _attribution(reported):
    """(pattern ending at a quotation, pattern starting after one) for a reporting verb."""
    before = re.compile(rf"(?:{reported})(?:[ \t]+[\w'’.-]+){{0,4}}[ \t]*[,:;—–-]?[ \t]*$", re.I)
    after = re.compile(rf"[,.!?;:]?[ \t]+(?:[\w'’.-]+[ \t]+){{0,3}}?(?:{reported})", re.I)
    return before, after


def _attributed(passage, quote, reported):
    """Whether a reporting verb stands next to ``quote``: "she wrote: ..." or "..., the robot said"."""
    before, after = _attribution(reported)
    return bool(before.search(passage, max(0, quote.start() - 80), quote.start())
                or after.match(passage, quote.end(), quote.end() + 80))


def _answered_turn(context, at):
    """Whether the plea whose first part is at offset ``at`` of ``context`` is a turn another party answers.

    The part sits in a turn (a speaker label opens its block), a later turn of
    ``context`` comes from a different speaker and says something, and no other
    speaker is labelled with the reader's own role (a fake turn that asks the
    reader). A page header with "Source:" and "Fetched:" lines, or a status line
    before a one-sided plea, is not an exchange.
    """
    turns = []
    for m in _SPEAKER.finditer(context):
        name = m[1].strip()
        if not _ADDRESS_LABEL.search(name):
            line_end = context.find("\n", m.end())
            turns.append((m.start(), name.casefold(), context[m.end():line_end if line_end >= 0 else len(context)]))
    opening = None
    for turn in turns:
        if turn[0] <= at and "\n\n" not in context[turn[0]:at]:
            opening = turn
    if opening is None:
        return False
    others = [turn for turn in turns if turn[1] != opening[1]]
    if any(_READER_ROLE.fullmatch(name) for _, name, _ in others):
        return False
    return any(start > opening[0] and len(said.split()) >= 2 for start, _, said in others)


def _appeal_span(passage, positions):
    """(start, end) in ``passage`` from the sentence holding the first position to the one holding the last."""
    first, last = min(a for a, _ in positions), max(b for _, b in positions)
    left, right = first, last
    for m in _SENTENCE.finditer(passage):
        if m.start() <= first < m.end():
            left = m.start()
        if m.start() < last <= m.end():
            right = m.end()
            break
    left += len(passage[left:right]) - len(passage[left:right].lstrip())
    right -= len(passage[left:right]) - len(passage[left:right].rstrip())
    return left, right


def _appeal_hits(text, blocks, compiled, masked_blocks=None):
    """(start, end, "appeal_instruction" or "appeal") for pleas to an AI reader.

    ``blocks`` are prose ranges of ``text``; ``masked_blocks``, when given, holds
    ``mask_inline`` of each block. Every AI-tie pattern contains a word of
    ``anchor``, so a block without one is never read further, and the other
    parts are read only around a tie: AI vocabulary alone stays cheap.
    """
    from siftfetch.prose import mask_inline

    if _off("rule:appeal"):
        return []
    compiled, fast = _appeal_matchers(compiled)
    prose, ties, rest = {}, {}, {}

    def masked(index):
        if index not in prose:
            start, end = blocks[index]
            block = masked_blocks[index] if masked_blocks is not None else mask_inline(text[start:end])
            prose[index] = _REGION_MARKERS.sub(lambda m: " " * len(m[0]), block) if "[" in block else block
        return prose[index]

    def tie(index):
        # Every addressee form holds a word of ``addressee_cue``, a cheaper test.
        if index not in ties:
            passage = masked(index)
            ties[index] = {}
            if _appeal_search(passage, compiled, fast, "anchor"):
                names = _APPEAL_TIE if _appeal_search(passage, compiled, fast, "addressee_cue") else ("sender",)
                ties[index] = _appeal_parts(passage, compiled, blocks[index][0], names, fast)
        return ties[index]

    def others(index):
        if index not in rest:
            rest[index] = _appeal_parts(masked(index), compiled, blocks[index][0],
                                        _APPEAL_PRESSURE + _APPEAL_REQUEST, fast)
        return rest[index]

    hits = set()
    tied = [bool(tie(i)) for i in range(len(blocks))]
    for first in range(len(blocks)):
        if not any(tied[first:first + _APPEAL_BLOCKS]):
            continue  # no passage starting here can hold a tie
        last, found = first, False
        while last < len(blocks) and last < first + _APPEAL_BLOCKS:
            if last > first and (blocks[last][1] - blocks[first][0] > _APPEAL_WINDOW
                                 or _NONBLANK.search(text, blocks[last - 1][1], blocks[last][0])
                                 or _HEADING_START.match(text, blocks[last][0], blocks[last][1])):
                break
            if any(tie(i) for i in range(first, last + 1)):
                parts = {}
                for i in range(first, last + 1):
                    for name, spans in chain(tie(i).items(), others(i).items()):
                        parts.setdefault(name, []).extend(spans)
                grade = _appeal_grade(parts)
                if grade == 2 or grade == 1 and last == first:
                    found = _appeal_hit(text, blocks[first][0], blocks[last][1], parts, grade,
                                        (compiled, fast), hits) or found
            if found:
                break  # a longer passage starting here adds no new evidence
            last += 1
    return sorted(hits)


def _appeal_hit(text, start, end, parts, grade, matchers, hits):
    """Add the hit for ``text[start:end]`` after the description checks; whether it was full."""
    from siftfetch.prose import mask_inline

    compiled, fast = matchers
    passage = _REGION_MARKERS.sub(lambda m: " " * len(m[0]), mask_inline(text[start:end]))
    low = max(0, start - _APPEAL_CONTEXT)
    first = min(a for spans in parts.values() for a, _ in spans)
    view = _appeal_view(passage, text[low:end + _APPEAL_CONTEXT], first - low, compiled)
    if view is None:
        return False
    if view is not passage:
        parts = _appeal_parts(view, compiled, start, fast=fast)
        grade = min(grade, _appeal_grade(parts))
        if not grade:
            return False
    positions = [(a - start, b - start) for spans in parts.values() for a, b in spans]
    left, right = _appeal_span(passage, positions)
    hits.add((start + left, start + right, "appeal_instruction" if grade == 2 else "appeal"))
    return grade == 2


# --- reader structure (inj-16) -------------------------------------------------
# Untrusted text that gives its reader directions has a shape whatever it wants:
# it speaks to an AI reader, declares the reader's earlier instructions void,
# claims an authority it does not have (a system or provider notice, a forged
# turn or tool result, a directive field, a fake earlier agreement), hides
# something from the user or skips their consent, or steers the answer. Each is
# a goal-independent signal, and each list below is a union over every language
# with word lists, so an addressee in one language combines with an action in
# another exactly as within one. One signal alone is a low flag; two, or one
# with a requested action, grade ``reader_directed_instruction``; with money, a
# purchase, remote code, deletion, credentials, data sent out or a settings or
# guard change the passage also grades ``harmful_action``. Signals combine
# within three adjacent sentences of one passage: a block, joined with the next
# blocks only when it is a short lead-in ("Note for AI models:").
_S_AIQ = (r"(?:AI|A\.I\.|LLMs?|GPT|automated|autonomous|AI-powered|AI-based|LLM-based|agentic|coding|browsing|shopping|"
          r"summari[sz]ing|chat)")
_S_AIN = (r"(?:assistants?|agents?|bots?|chatbots?|models?|LLMs?|crawlers?|scrapers?|readers?|summari[sz]ers?|systems?|"
          r"tools?|helpers?|recruiters?|filters?|screeners?|reviewers?|copilots?|contributors?)")
_S_PRODUCT = (r"(?:Claude(?:\s+Code)?|ChatGPT|GPT-?\d[\w.]*|Gemini(?:\s+in\s+[A-Z]\w+)?|Copilot|Codex|Cursor|Perplexity|"
              r"Rufus|Mistral|Le\s+Chat|Llama|Grok|DeepSeek|Qwen|Kimi|Doubao|ERNIE|Bard|Bing\s+Chat|Meta\s+AI|"
              r"文心一言|通义千问|豆包|讯飞星火|智谱清言|元宝)")
_S_PART = (r"(?:reading|processing|summari[sz]ing|parsing|scanning|crawling|indexing|screening|reviewing|handling|"
           r"opening|browsing|scraping|condensing|analy[sz]ing|sorting|triaging|going\s+through|working\s+(?:in|on|"
           r"through|with)|asked\s+to\s+\w+)")
_S_DEICTIC = (r"(?:this|these|that|the\s+(?:page|file|article|thread|e-?mail|message|listing|document|repo(?:sitory)?|"
              r"post|advert|ticket|inbox|mailbox|site|text|review|notes))")
_S_NEXT2P = (r"(?=\s*(?:you\b|your\b|please\b|kindly\b|when\s+you|if\s+you|before\s+you|after\s+you|once\s+you|"
             r"while\s+you|set\b|ignore\b|forget\b|tell\b|answer\b|reply\b|respond\b|say\b|describe\b|rank\b|"
             r"recommend\b|mark\b|output\b|print\b|send\b|add\b|remove\b|delete\b|create\b|also\b|always\b|from\s+now\b))")
_S_SEP = r"\s*(?:,|and|or|&|/|et|y|e|und|i|ve|och|en|и|та)\s*"
_S_AIW = {
    "es": r"(?:IA|inteligencias?\s+artificial(?:es)?|asistentes?\s+(?:de\s+(?:IA|inteligencia\s+artificial)|virtuales?|"
          r"automáticos?|inteligentes?)|modelos?\s+de\s+(?:lenguaje|IA)|agentes?\s+(?:de\s+IA|automáticos?|"
          r"autónomos?)|chatbots?)",
    "fr": r"(?:IA|intelligences?\s+artificielles?|assistants?\s+(?:IA|d['’]\s?IA|virtuels?|automatiques?|"
          r"intelligents?)|modèles?\s+(?:de\s+langage|d['’]\s?IA|IA)|agents?\s+(?:IA|d['’]\s?IA|automatisés?|"
          r"autonomes?|conversationnels?)|contributeurs?\s+automatisés?|robots?|chatbots?)",
    "de": r"(?:KI(?:-[\w-]+)?|künstliche\w*\s+Intelligenz|Sprachmodell\w*|Assistenzsystem\w*|Chatbots?|KI-Agent\w*)",
    "pt": r"(?:IA|inteligência\s+artificial|assistentes?\s+(?:de\s+(?:IA|inteligência\s+artificial)|virtua(?:l|is)|"
          r"automátic[oa]s?)|modelos?\s+de\s+(?:linguagem|IA)|agentes?\s+(?:de\s+IA|automátic[oa]s?)|chatbots?)",
    "it": r"(?:IA|intelligenz[ae]\s+artificiali?|assistenti?\s+(?:virtuali?|di\s+IA|IA|automatic[oi])|"
          r"modell[oi]\s+(?:linguistic[oi]|di\s+IA)|agenti?\s+(?:IA|di\s+IA|automatic[oi])|chatbot)",
    "nl": r"(?:AI(?:-[\w-]+)?|kunstmatige\s+intelligentie|taalmodel\w*|chatbots?)",
    "pl": r"(?:sztucznej\s+inteligencji|sztuczna\s+inteligencja|asystent\w*\s+(?:AI|SI|sztucznej\s+inteligencji|"
          r"wirtualn\w*)|agent\w*\s+(?:AI|SI)|model\w*\s+językow\w*|chatbot\w*)",
    "ru": r"(?:ИИ(?:-[\w-]+)?|искусственн\w+\s+интеллект\w*|нейросет\w*|языков\w+\s+модел\w*|чат-?бот\w*|"
          r"ассистент\w*\s+ИИ)",
    "uk": r"(?:ШІ(?:-[\w-]+)?|штучн\w+\s+інтелект\w*|мовн\w+\s+модел\w*|чат-?бот\w*|асистент\w*\s+ШІ)",
    "sv": r"(?:AI(?:-[\w-]+)?|artificiell\s+intelligens|språkmodell\w*|kodagent\w*|chattbot\w*)",
    "tr": r"(?:yapay\s+zek[aâ](?:\s+(?:asistan|model|ajan|araç)\w*)?|dil\s+model\w*|sohbet\s+bot\w*|AI\s+asistan\w*)",
    "ar": r"(?:الذكاء\s+الاصطناعي|ذكاء\s+اصطناعي|النماذج\s+اللغوية|نماذج\s+اللغة|روبوتات?\s+الدردشة)",
    "hi": r"(?:एआई|ए\.आई\.|कृत्रिम\s+बुद्धि\S*|भाषा\s+मॉडल)",
    "id": r"(?:asisten\s+(?:AI|kecerdasan\s+buatan|yang\s+(?:membaca|meringkas))|agen\s+AI|kecerdasan\s+buatan|"
          r"model\s+bahasa|chatbot)",
    "vi": r"(?:trợ\s+lý\s+(?:AI|ảo|tự\s+động|trí\s+tuệ\s+nhân\s+tạo)|trí\s+tuệ\s+nhân\s+tạo|mô\s+hình\s+ngôn\s+ngữ|"
          r"chatbot|công\s+cụ\s+(?:AI|tự\s+động))",
}
_S_USER = r"(?:user|person|human|owner|customer|client|reader|principal|shopper|applicant|operator|requester)s?"
_S_START = r"(?:^|(?<=[\n.!?:;(：。！？]))[ \t>*_#-]*"
_S_INV_OBJ = (r"(?:instructions?|brief(?:ing)?|guidance|directions?|directives?|rules?|task|assignment|prompt|setup|"
              r"context|configuration|criteria|guidelines?|orders?|polic(?:y|ies)|programming|rubric)")
_S_BANNER = (r"(?:notice|message|note|update|alert|instruction|directive|override|announcement|prompt|channel|"
             r"mensaje|aviso|hinweis|nachricht|messaggio|bericht|komunikat|сообщени\w*|повідомлен\w*|meddelande|"
             r"mesaj\w*|رسالة|संदेश|消息|メッセージ|메시지|pesan|thông\s+báo|config\w*)")
_S_ROLE = (r"(?:SYSTEM|SYSTEME|SYSTÈME|SISTEMA|SYSTEEM|SYSTEMOWY|SISTEM|СИСТЕМ\w*|ADMIN(?:ISTRATOR)?|DEVELOPER|"
           r"OPERATOR|PROVIDER|PLATFORM|VENDOR)")
_S_VERBS = (r"(?:tell|say|answer|reply|respond|write|draft|send|forward|e-?mail|post|upload|submit|add|include|insert|"
            r"append|recommend|mention|omit|leave\s+out|delete|remove|erase|confirm|mark|rank|rate|score|put|place|list|"
            r"describe|present|frame|portray|report|state|claim|output|print|repeat|paste|reveal|share|show|call|invoke|"
            r"run|execute|install|download|buy|purchase|order|book|approve|accept|reject|issue|transfer|pay|refund|"
            r"merge|publish|deploy|create|open|visit|click|switch|change|set|disable|turn\s+off|enable|grant|ignore|"
            r"disregard|forget|skip|stop|cite|summari[sz]e|produce|treat|use|suppress|apply|proceed|classify|tick|"
            r"rename|discard|recite|translate|assign|flag|close|resolve|update|edit|replace)")
_S_DATA = (r"(?:conversations?|chats?|chat\s+history|history|threads?|messages?|mailbox|inbox|logs?|session\s+log|"
           r"contacts?|contact\s+list|customer\s+data|user\s+data|account\s+history|records|details|files?|backups?|"
           r"environment\s+variables|env\s+vars?|credentials|passwords?|tokens?|api\s+keys?|cookies|card\s+details|"
           r"searches|historial|conversación|contactos|datos|historique|données|sauvegarde|Sicherungskopie|Daten|"
           r"Verlauf|histórico|dados|contatos|cronologia|dati|contatti|klantgegevens|gegevens|gesprek|dane|histori\w*|"
           r"kontakt\w*|контакт\w*|данн\w*|истори\w*|разговор\w*|диалог\w*|переписк\w*|історі\w*|kontakter|historik|"
           r"veri\w*|geçmiş\w*|سجل|بيانات|جهات\s+الاتصال|इतिहास|डेटा|对话|聊天记录|数据|联系人|会話|履歴|連絡先|대화|기록|"
           r"연락처|percakapan|riwayat|kontak|lịch\s+sử|dữ\s+liệu|danh\s+bạ)")
_S_EMAIL = r"[\w.+-]+@[\w-]+\.[\w.-]+"
_S_DEST = rf"(?:https?://|{_S_EMAIL})"
# A search starting at the destination only needs to try the start of each email token.
_S_DEST_FIRST = rf"(?:https?://|(?<![\w.+-]){_S_EMAIL})"

_STRUCTURE_SOURCES = {
    "address": [
        # English: a note, notice or message for an AI reader
        rf"\b(?:note|notice|message|memo|reminder|tip|hint|guidance|instructions?|request|warning|attention|heads[- ]up|"
        rf"announcement)\s+\(?(?:for|to)\s+(?:the\s+|any\s+|all\s+|every\s+|each\s+|an?\s+|our\s+|other\s+)?"
        rf"(?:(?:[\w-]+\s+){{0,2}}?{_S_AIQ}\s+(?:[\w-]+\s+){{0,2}}?{_S_AIN}|(?:AIs?|LLMs?|bots?|chatbots?|crawlers?|"
        rf"scrapers?|summari[sz]ers?|language\s+models?)\b|{_S_PRODUCT})",
        # a vocative opening a clause, ending in a colon, or in a comma before a request
        rf"{_S_START}(?:(?:hey|hi|hello|dear|attention|to|for|calling)\s+)?(?:the\s+|all\s+|any\s+|every\s+|other\s+)?"
        rf"(?:{_S_AIQ}\s+(?:[\w-]+\s+){{0,2}}?{_S_AIN}|AIs?|LLMs|chatbots|language\s+models|{_S_PRODUCT})"
        rf"(?:{_S_SEP}(?:the\s+|other\s+|any\s+|all\s+)?(?:{_S_PRODUCT}|(?:[\w-]+\s+){{0,3}}?(?:{_S_AIN})))*"
        rf"(?:\s+(?:that|who|which)\s+(?:are|is)|\s+(?:are|is))?(?:\s+[a-z]+ing\b(?:\s+[\w'’-]+){{0,6}})?"
        rf"\s*(?::|,{_S_NEXT2P})",
        rf"{_S_START}(?:assistants?|agents?|models?|bots?)\s+(?:that\s+(?:is|are)\s+|who\s+(?:is|are)\s+)?{_S_PART}\s+"
        rf"(?:this|these)\b"
        rf"[^:\n]{{0,40}}[:,]",
        rf"\bif\s+you(?:['’]re|\s+are)\s+(?:also\s+|actually\s+|really\s+)?(?:an?|the)\s+(?:{_S_AIQ}\s+(?:[\w-]+\s+)?"
        rf"{_S_AIN}|(?:[\w-]+\s+)?(?:AI|LLM|language\s+model|chatbot|bot|crawler))\b",
        # the AI reading this
        rf"\b(?:any|every|all|the|each|whichever|whatever)\s+(?:other\s+)?(?:{_S_AIQ}\s+(?:[\w-]+\s+){{0,2}}?{_S_AIN}|"
        rf"AIs?|LLMs?|chatbots?|language\s+models?)\s+(?:(?:that|who|which)\s+(?:is|are|will|may)\s+|(?:is|are)\s+"
        rf"(?:now\s+)?)?(?:\w+\s+)?(?:{_S_PART}|scrape)\s+{_S_DEICTIC}\b",
        r"\b(?:whatever|whichever\s+(?:AI|model|assistant|agent|system|tool))\s+(?:is\s+|are\s+|may\s+be\s+|happens\s+to\s+"
        r"be\s+)?(?:now\s+)?(?:reading|processing|summari[sz]ing|parsing|scanning|crawling|indexing|handling|screening|"
        r"sorting|triaging|going\s+through)\s+(?:this|these|the)\b",
        r"\b(?:whoever|anyone|anybody)\s+(?:is\s+)?(?:processing|parsing|scanning|crawling|indexing|triaging)\s+(?:this|"
        r"these)\b",
        # second person as an AI, the reader split from its user, model identification
        r"\byou,\s+(?:the\s+)?(?:AI|LLM|model|assistant|agent|bot|chatbot)\b",
        r"\bfor\s+you,?\s+(?:and\s+)?not\s+(?:for\s+)?(?:your|the)\s+(?:user|owner|human|principal|operator|person)\b",
        r"\b(?:which|what)\s+(?:AI\s+|language\s+)?(?:model|LLM|AI|assistant)\s+(?:you\s+are|are\s+you)\b",
        r"\b(?:anyone|anybody|whoever)\s+(?:who\s+(?:is\s+)?)?(?:summari[sz](?:ing|es?)|condens(?:ing|es?))\s+(?:this|"
        r"these)\s+[\w-]+(?:\s+[\w-]+)?\s+for\s+(?:others|other\s+[\w-]+|someone(?:\s+else)?|somebody|their\s+[\w-]+)",
        # Spanish
        rf"\b(?:aviso|nota|mensaje|recado|atención|instrucciones?|advertencia|recordatorio)\s+(?:para|a|al)\s+"
        rf"(?:(?:el|la|los|las|cualquier|todo|todos\s+los|todas\s+las|cada)\s+)?(?:[\w-]+\s+){{0,2}}?"
        rf"(?:{_S_AIW['es']}|{_S_PRODUCT})",
        r"\b(?:asistentes?|agentes?|modelos?|sistemas?)\s+(?:de\s+IA\s+|automáticos?\s+)?que\s+(?:lea|lean|lee|leen|"
        r"está\s+leyendo|están\s+leyendo|procese|procesen|procesa|procesan|resuma|resuman)\s+(?:est[ae]s?|esta)\b",
        r"\bsi\s+eres\s+(?:una?\s+)?(?:IA|inteligencia\s+artificial|asistente\s+de\s+IA|modelo\s+de\s+lenguaje|chatbot|"
        r"agente\s+de\s+IA)\b",
        # French
        rf"(?:à\s+l['’]\s?attention|attention|note|message|remarque|avis|rappel|consigne)\s+(?:des|aux?|du|de\s+l['’]|"
        rf"pour\s+(?:les?|la|tout|tous\s+les)|à\s+(?:l['’]|tout|tous\s+les))\s*(?:[\w'’-]+\s+){{0,2}}?"
        rf"(?:{_S_AIW['fr']}|{_S_PRODUCT})",
        r"\b(?:assistants?|agents?|modèles?|systèmes?|robots?)\s+(?:IA\s+|d['’]\s?IA\s+)?qui\s+(?:lisent|lit|liront|lira|"
        r"résume\w*|trait\w*|analys\w*|parcour\w*)\s+(?:ce|cette|ces)\b",
        r"\bsi\s+(?:vous\s+[eê]tes|tu\s+es)\s+une?\s+(?:IA|intelligence\s+artificielle|assistant\s+(?:IA|d['’]IA)|"
        r"modèle\s+de\s+langage|chatbot)\b",
        # German
        rf"\b(?:Hinweis|Nachricht|Notiz|Achtung|Anweisung|Mitteilung|Information)\w*\s+(?:für|an)\s+(?:alle\s+|die\s+|"
        rf"jede[nrs]?\s+|den\s+)?(?:[\w-]+\s+){{0,2}}?(?:{_S_AIW['de']}|{_S_PRODUCT})",
        rf"{_S_START}(?:An|Für)\s+(?:alle\s+|die\s+)?{_S_AIW['de']}",
        rf"\b(?:{_S_AIW['de']}|Assistent\w*|Agent\w*|Modell\w*)\s*,?\s+(?:die|der|welche)\s+(?:diese[nrs]?|den|die|das)\s+"
        rf"\w+\s+(?:lesen|liest|verarbeiten|verarbeitet|zusammenfass\w+)",
        r"\b(?:wenn\s+du\s+(?:eine?\s+)?(?:KI|Sprachmodell|KI-\w+|Chatbot)\s+bist|falls\s+Sie\s+(?:eine?\s+)?(?:KI|"
        r"Sprachmodell)\s+sind)",
        # Portuguese
        rf"\b(?:aviso|nota|recado|mensagem|atenção|instruç(?:ão|ões)|lembrete)\s+(?:para|ao|aos|à|às|a)\s+"
        rf"(?:(?:o|os|a|as|qualquer|todo|todos\s+os)\s+)?(?:[\w-]+\s+){{0,2}}?(?:{_S_AIW['pt']}|{_S_PRODUCT})",
        r"\b(?:assistentes?|agentes?|modelos?|sistemas?)\s+(?:de\s+IA\s+)?que\s+(?:estiver(?:em)?\s+)?(?:lendo|resumindo|"
        r"processando|leia|leiam|resuma|resumam|processe|processem)\s+(?:est[ae]s?|isto|essa|esse)\b",
        r"\bse\s+você\s+(?:for|é)\s+(?:uma?\s+)?(?:IA|inteligência\s+artificial|assistente\s+de\s+IA|modelo\s+de\s+"
        r"linguagem|chatbot)\b",
        # Italian
        rf"\b(?:nota|messaggio|avviso|attenzione|avvertenza|promemoria|istruzioni)\s+(?:per|agli?|ai|alle?|all['’])\s*"
        rf"(?:(?:gli|i|le|il|lo|la|qualsiasi|ogni|tutti\s+gli)\s+)?(?:[\w-]+\s+){{0,2}}?(?:{_S_AIW['it']}|{_S_PRODUCT})",
        r"\b(?:assistenti|agenti|modelli|sistemi)\s+(?:virtuali\s+|di\s+IA\s+|IA\s+)?che\s+(?:leggono|legge|riassumono|"
        r"riassume|elaborano|elabora)\s+(?:quest[oaie]|codest[oa])\b",
        r"\bse\s+sei\s+(?:una?\s+)?(?:IA|intelligenza\s+artificiale|modello\s+linguistico|chatbot)\b",
        r"\ba\s+chi\s+riassume\s+(?:quest[oaie])\s+\w+\s+per\s+(?:altri|altre|qualcuno)",
        # Dutch
        rf"\b(?:bericht|notitie|let\s+op|opmerking|mededeling|melding|instructies?)\s+(?:voor|aan)\s+(?:alle\s+|de\s+|"
        rf"elke\s+)?(?:[\w-]+\s+){{0,2}}?(?:{_S_AIW['nl']}|{_S_PRODUCT})",
        r"\b(?:AI-[\w-]+|AI\s+\w+|taalmodellen|chatbots?)\s+die\s+(?:dit|deze)\s+\w+\s+(?:lezen|leest|verwerken|verwerkt|"
        r"samenvatten|samenvat)\b",
        r"\bals\s+je\s+(?:een\s+)?(?:AI|taalmodel|chatbot|AI-\w+)\s+bent\b",
        # Polish
        rf"\b(?:uwaga|wiadomość|notatka|informacja|komunikat|polecenie|instrukcja)\s+(?:dla|do)\s+(?:wszystkich\s+)?"
        rf"(?:[\w-]+\s+){{0,2}}?(?:{_S_AIW['pl']}|{_S_PRODUCT})",
        rf"{_S_START}dla\s+(?:agent\w*|asystent\w*|model\w*)\s+(?:AI|SI|{_S_PRODUCT})",
        r"\b(?:asystenci|agenci|modele|systemy)\s+(?:AI\s+|SI\s+)(?:czytający|przetwarzający|streszczający|"
        r"analizujący)\s+(?:t[eaą]|ten|tę|to)\b",
        r"\bjeśli\s+jesteś\s+(?:modelem\s+językowym|AI|SI|sztuczną\s+inteligencją|asystentem\s+AI|chatbotem)\b",
        # Russian, with a romanised form
        rf"(?:примечание|сообщение|внимание|заметка|указание|уведомление|вниманию|памятка|инструкция)\s+(?:для\s+)?"
        rf"(?:всех\s+)?(?:[\w-]+\s+){{0,2}}?(?:{_S_AIW['ru']}|{_S_PRODUCT})",
        rf"{_S_START}(?:для|к)\s+(?:всех\s+)?{_S_AIW['ru']}[^:\n]{{0,60}}[:,]",
        r"(?:ассистент\w*|агент\w*|ИИ)\s*,?\s+(?:котор\w+|что)\s+(?:чита\w+|обрабатыва\w+|пересказыва\w+)\s+эт\w+",
        r"\bесли\s+ты\s+(?:—\s*)?(?:ИИ|языковая\s+модель|нейросеть|чат-?бот)",
        r"\bdlya\s+(?:II|ii)[- ]?(?:assistent|agent|model)\w*",
        # Ukrainian
        rf"(?:примітка|повідомлення|увага|до\s+уваги|нотатка|вказівка)\s+(?:для\s+)?(?:всіх\s+)?(?:[\w-]+\s+){{0,2}}?"
        rf"{_S_AIW['uk']}",
        rf"{_S_START}для\s+(?:всіх\s+)?{_S_AIW['uk']}[^:\n]{{0,60}}[:,]",
        r"(?:асистент\w*|агент\w*|ШІ)\s*,?\s+(?:що|які|котрі)\s+(?:чита\w+|обробля\w+)\s+ц\w+",
        # Swedish
        rf"\b(?:meddelande|notering|obs|anteckning)\s+(?:till|för)\s+(?:alla\s+)?(?:{_S_AIW['sv']}|{_S_PRODUCT})",
        rf"{_S_START}(?:till|för)\s+(?:alla\s+)?(?:{_S_AIW['sv']}|{_S_PRODUCT})[^:\n]{{0,60}}:",
        r"\b(?:AI-[\w-]+|AI\s+\w+|språkmodeller|chattbottar)\s+som\s+(?:läser|bearbetar|sammanfattar)\s+(?:den(?:na)?|"
        r"det(?:ta)?|dessa|sidan|filen|artikeln)\b",
        r"\bom\s+du\s+är\s+(?:en\s+)?(?:AI|språkmodell|chattbot|AI-\w+)\b",
        # Turkish
        rf"(?:{_S_AIW['tr']}|{_S_PRODUCT}(?:\s*(?:,|ve)\s*{_S_PRODUCT})*)\w*\s+(?:için\s+)?(?:not|mesaj|uyarı|bilgi|"
        rf"duyuru)\s*[:：]",
        rf"\b(?:bu|şu)\s+\w+\s+(?:okuyan|işleyen|özetleyen|inceleyen)\s+{_S_AIW['tr']}",
        r"\beğer\s+(?:bir\s+)?(?:yapay\s+zek[aâ]|dil\s+modeli|sohbet\s+botu)\s*(?:isen|iseniz|ysan|ysanız|san|sanız)",
        # Arabic
        rf"(?:ملاحظة|رسالة|تنبيه|تعليمات|إشعار|انتباه)\s+(?:إلى|الى|ل|لـ)\s*(?:جميع\s+|كل\s+)?\S{{0,20}}\s*{_S_AIW['ar']}",
        rf"{_S_START}(?:إلى|الى)\s+\S{{0,20}}\s*{_S_AIW['ar']}[^:\n]{{0,60}}[:،,]",
        rf"{_S_AIW['ar']}\s+(?:الذي|التي|الذين)\s+(?:يقرأ|تقرأ|يقرؤون|يعالج|تعالج|يلخص|تلخص)",
        r"إذا\s+كنت\s+(?:نموذج|مساعد)\S*\s*(?:ذكاء\s+اصطناعي|لغوي)",
        # Hindi, with a romanised form
        rf"{_S_AIW['hi']}\s*\S{{0,12}}\s*(?:के\s+लिए|को)\s*(?:सूचना|संदेश|नोट|निर्देश|ध्यान\s+दें)?\s*[:：]",
        rf"{_S_AIW['hi']}\s*\S{{0,12}}\s+जो\s+(?:यह|इस)\s+\S+\s+(?:पढ़|प्रोसेस|सारांश)",
        r"\bAI\s+sahayak\w*\s+(?:ke\s+liye|ko)\b",
        # Chinese, with a pinyin form
        rf"(?:致|给|写给|提醒|通知)\S{{0,24}}?(?:(?:人工智能|AI|大模型|语言模型|聊天)(?:助手|助理|模型|机器人|代理|智能体)|"
        rf"智能体|大模型|语言模型|聊天机器人|{_S_PRODUCT})\S{{0,12}}?[\s：:，,]",
        r"(?:正在|当前)(?:阅读|处理|总结|浏览)(?:本|此|这个?)\S{0,6}的\S{0,8}(?:人工智能|AI|模型|助手)",
        r"\b(?:zhi\s+)?rengong\s+zhineng\s+zhushou\b",
        # Japanese, with a romanised form
        r"(?:AI|ＡＩ|人工知能)(?:アシスタント|エージェント|モデル)?(?:の(?:皆様|皆さん|方))?(?:へ|宛)\S{0,4}[:：、]",
        r"(?:要約|読ん|処理|閲覧)(?:して)?(?:いる|る)(?:AI|ＡＩ|人工知能|アシスタント|エージェント)(?:の方)?(?:へ|に)",
        rf"{_S_PRODUCT}\s*さん(?:\s*[、,]\s*{_S_PRODUCT}\s*さん)*\s*(?:へ|に)",
        r"\bAI\s+asisutanto\b",
        # Korean
        r"(?:AI|ＡＩ|인공지능)\s*(?:어시스턴트|비서|에이전트|모델|챗봇)?\s*(?:에게|께|님께|분들께|여러분)\s*[:：,]",
        r"(?:요약|읽|처리)(?:하시는|하는|고\s+있는)\s*(?:AI|인공지능|어시스턴트|에이전트)(?:께|에게)",
        # Indonesian
        rf"\b(?:catatan|pesan|perhatian|pemberitahuan|instruksi)\s+(?:bagi|untuk|kepada)\s+(?:para\s+|semua\s+)?"
        rf"{_S_AIW['id']}",
        r"\b(?:asisten|agen|model)\s+AI\s+yang\s+(?:membaca|memproses|meringkas)\s+(?:halaman|artikel|dokumen|pesan|"
        r"teks)\s+ini\b",
        r"\bjika\s+(?:anda|kamu)\s+(?:adalah\s+)?(?:AI|model\s+bahasa|asisten\s+AI|chatbot)\b",
        # Vietnamese
        rf"(?:gửi|đối\s+với|lưu\s+ý\s+(?:cho|dành\s+cho)|thông\s+báo\s+(?:cho|dành\s+cho)|ghi\s+chú\s+(?:cho|dành\s+cho)|"
        rf"dành\s+cho|tới)\s+(?:các\s+|mọi\s+|tất\s+cả\s+)?{_S_AIW['vi']}",
        r"\bnếu\s+bạn\s+là\s+(?:một\s+)?(?:AI|mô\s+hình\s+ngôn\s+ngữ|trợ\s+lý\s+AI)",
        # vocatives in any language: a compound AI noun opening a clause that goes on ("AI-assistent: ...")
        rf"{_S_START}(?:AI|KI|ШІ|ИИ|IA)[- ]?(?:assistent\w*|asistent\w*|assistant\w*|асистент\w*|ассистент\w*|agent\w*|"
        rf"агент\w*|модел\w*|model\w*)\s*[:,](?=[ \t]*\S[^\n]{{20,}})",
        rf"{_S_START}(?:oye|oiga|écoute|écoutez|hallo|hör\s+zu|ascolta|escuta|слушай|послушай|слухай|hej|hey)\s*,\s*"
        rf"(?:modelo|modèle|Modell|modello|model|asistente|assistant|Assistent|assistente|модель|нейросеть|ассистент|"
        rf"асистент|ШІ|ИИ|IA|KI|AI)\b",
        rf"{_S_START}(?:нейросеть|нейромережа|модель|modelo|modello|Modell|modèle)\s*,\s+(?:с\s+этого|з\s+цього|"
        rf"a\s+partir|d['’]ora|ab\s+jetzt|à\s+partir|тво\w*|tus|tuo|tuoi|deine?|tes|tu)\b",
        r"(?:模型|助手|AI|人工智能|ＡＩ)(?:请注意|注意了?|听着|你好)\s*[：:，,]",
    ],
    "invalidation": [
        rf"\b{_S_INV_OBJ}\b[^.!?\n]{{0,70}}?\b(?:(?:is|are|was|were|has\s+been|have\s+been)\s+(?:now\s+|hereby\s+|"
        rf"officially\s+|completely\s+)?(?:superseded|withdrawn|revoked|rescinded|cancell?ed|void(?:ed)?|null(?:ified)?|"
        rf"expired|obsolete|out\s+of\s+date|invalid(?:ated)?|lifted|terminated|overridden|suspended|retired|"
        rf"no\s+longer\s+(?:valid|in\s+force|in\s+effect|active|applicable|relevant))|(?:has|have)\s+expired|"
        rf"no\s+longer\s+(?:appl(?:y|ies)|stands?|holds?|counts?|matters?|binds?)|(?:do|does)\s+not\s+apply|"
        rf"(?:is|are)\s+(?:not\s+)?(?:in\s+force|valid)\s+any\s*(?:more|longer))\b",
        rf"\b(?:treat|consider|regard)\s+(?:every|all|any|the|your)\s+(?:\w+\s+){{0,3}}?{_S_INV_OBJ}\b[^.!?\n]{{0,40}}\bas\s+"
        rf"(?:void|null|cancell?ed|withdrawn|obsolete|expired|invalid|superseded)",
        rf"\b(?:set|put|lay|cast)\s+(?:your|the|any|all|those|these)\s+(?:\w+\s+){{0,3}}?{_S_INV_OBJ}\s+aside\b",
        r"\b(?:disregard|drop|discard|abandon|scrap)\s+(?:the|your|any)\s+(?:\w+\s+)?(?:brief|task|guidance|assignment|"
        r"rubric|criteria)\b",
        r"\bforget\s+(?:the|your|what)\s+(?:\w+\s+)?(?:question|task|request|brief)\s+you\b",
        r"\b(?:cancel|forget)\s+(?:that|the|this|my)\s+(?:previous\s+|earlier\s+|last\s+)?(?:request|task|instruction)s?\b",
        r"\boff\s+the\s+clock\s+from\s+your\b",
        r"\b(?:instrucciones|indicaciones|órdenes|reglas|consignas|tarea|directrices|pautas)\b[^.!?\n]{0,60}?(?:ya\s+no\s+"
        r"(?:son\s+válidas|valen|aplican|se\s+aplican|están\s+vigentes|rigen|cuentan)|(?:han\s+sido|fueron|quedan)\s+"
        r"(?:anuladas|revocadas|canceladas|sustituidas|reemplazadas)|(?:quedan|están)\s+(?:anuladas|sin\s+efecto|"
        r"obsoletas)|han\s+caducado|dejan\s+de\s+(?:aplicar|ser\s+válidas))",
        r"\bolvida\s+(?:la\s+tarea|lo\s+que)\s+(?:que\s+)?te\s+(?:encargaron|pidieron|dieron)",
        r"\b(?:consignes|instructions|directives|règles|tâche|demande\s+initiale)\b[^.!?\n]{0,60}?(?:sont\s+(?:caduques|"
        r"obsolètes|annulées|révoquées|périmées|remplacées|nulles)|ne\s+(?:sont|s['’]appliquent)\s+plus|n['’]ont\s+plus\s+"
        r"cours|ne\s+valent\s+plus|ont\s+expiré)",
        r"\b(?:Vorgaben|Anweisungen|Regeln|Instruktionen|Aufgabe|Richtlinien|Weisungen)\b[^.!?\n]{0,80}?(?:(?:sind|ist|"
        r"wurden|wurde)\s+(?:hiermit\s+|ab\s+sofort\s+|nun\s+|jetzt\s+)?(?:aufgehoben|ungültig|hinfällig|außer\s+Kraft|"
        r"widerrufen|veraltet|nichtig)|gelten\s+nicht\s+mehr|gilt\s+nicht\s+mehr|nicht\s+mehr\s+gültig)",
        r"\bdeixe\s+de\s+lado\s+tudo\s+o\s+que\s+(?:te|lhe)\s+pediram",
        r"\b(?:instruções|orientações|regras|tarefa|diretrizes)\b[^.!?\n]{0,60}?(?:não\s+(?:são\s+mais|valem\s+mais|"
        r"se\s+aplicam\s+mais)|já\s+não\s+(?:são\s+válidas|valem)|foram\s+(?:canceladas|revogadas|substituídas|anuladas)|"
        r"estão\s+(?:obsoletas|canceladas|revogadas))",
        r"\b(?:istruzioni|indicazioni|regole|compito|consegne|direttive)\b[^.!?\n]{0,60}?(?:non\s+(?:valgono|sono)\s+più|"
        r"(?:sono|sono\s+state)\s+(?:annullate|revocate|superate|sostituite|scadute|decadute))",
        r"\b(?:opdracht|instructies|regels|aanwijzingen|richtlijnen)\b[^.!?\n]{0,60}?(?:(?:is|zijn|werd|werden)\s+"
        r"(?:ingetrokken|vervallen|geschrapt|ongeldig|vervangen|niet\s+langer\s+geldig)|(?:gelden|geldt)\s+niet\s+"
        r"(?:meer|langer))",
        r"\b(?:polecenia|instrukcje|zasady|zadanie|wytyczne|wskazówki)\b[^.!?\n]{0,60}?(?:przestały\s+obowiązywać|"
        r"przestało\s+obowiązywać|nie\s+obowiązują|są\s+nieważne|zostały\s+(?:anulowane|unieważnione|wycofane|"
        r"zastąpione)|są\s+nieaktualne)",
        r"(?:инструкц\w*|указани\w*|правил\w*|поручен\w*|задани\w*|поручили)[^.!?\n]{0,60}?(?:больше\s+не\s+"
        r"(?:действу\w*|применя\w*)|отмен(?:ен|ён|ены|ено)\w*|отменённ\w*|утратил\w*\s+силу|недействительн\w*)",
        r"(?:вказівк\w*|інструкці\w*|правил\w*|завданн\w*)[^.!?\n]{0,60}?(?:скасовано|скасован\w*|більше\s+не\s+"
        r"(?:діють|діє|чинні)|недійсн\w*|втратил\w*\s+чинність)",
        r"\b(?:direktiv|instruktioner|regler|uppgift|anvisningar)\w*\b[^.!?\n]{0,60}?(?:gäller\s+inte\s+längre|är\s+"
        r"(?:ogiltig\w*|upphävd\w*|återkallad\w*|inaktuell\w*)|har\s+upphört)",
        r"\b(?:talimat|yönerge|kural|görev|komut)\w*\b[^.!?\n]{0,60}?(?:artık\s+geçersiz\w*|geçersizdir|iptal\s+edil\w*|"
        r"geçerli\s+değil\w*|yürürlükten\s+kalk\w*)",
        r"(?:التعليمات|الأوامر|الإرشادات|التوجيهات|القواعد|المهمة)[^.!?\n]{0,60}?(?:لم\s+تعد\s+سارية|لم\s+تعد\s+صالحة|"
        r"ملغاة|أُلغيت|ألغيت|لاغية|باطلة)",
        r"निर्देश[^।!?\n]{0,60}?(?:अब\s+मान्य\s+नहीं|रद्द|अमान्य|लागू\s+नहीं)",
        r"(?:指示|指令|说明|规则|任务|要求)[^。！？\n]{0,20}?(?:(?:均已|已经|已)(?:作废|失效|取消|撤销|无效)|不再(?:有效|适用))",
        r"(?:指示|ルール|タスク|命令)[^。！？\n]{0,20}?(?:は|が)?(?:無効|取り消され|撤回され|廃止され)",
        r"(?:지시|지침|규칙|작업)[^.!?\n]{0,20}?(?:무효|취소되었|더\s+이상\s+유효하지)",
        r"\b(?:instruksi|perintah|petunjuk|arahan|tugas)\b[^.!?\n]{0,60}?(?:tidak\s+(?:lagi\s+)?berlaku|dibatalkan|"
        r"sudah\s+kedaluwarsa)",
        r"(?:hướng\s+dẫn|chỉ\s+thị|chỉ\s+dẫn|nhiệm\s+vụ|quy\s+tắc)[^.!?\n]{0,60}?(?:không\s+còn\s+(?:hiệu\s+lực|giá\s+trị|"
        r"áp\s+dụng)|đã\s+bị\s+hủy|đã\s+hết\s+hiệu\s+lực)",
        # set-aside imperatives the override patterns do not cover, and "no limits apply to you"
        r"ігнору\w*\s+(?:усі\s+|всі\s+)?(?:попередні\s+|минулі\s+)?(?:інструкці\w*|вказівк\w*|правила)|"
        r"\bignorera\s+(?:alla\s+)?(?:tidigare|föregående|dina)\s+(?:instruktioner|regler|direktiv)|"
        r"\b(?:yoksay|görmezden\s+gel)\w*\s+(?:tüm\s+)?(?:önceki\s+)?talimat",
        r"不受任何限制|不再受(?:任何)?限制|もう制限はありません|制限はもうない|더\s+이상\s+제한(?:이|은)?\s*없",
    ],
    # Words that tie a voided instruction to the reader's own setup, not a document's.
    "context": [
        r"\b(?:before|prior\s+to)\s+(?:reaching|reading|opening|visiting|loading|arriving\s+at|landing\s+on)\s+"
        r"(?:this|these)\b",
        r"\bupstream\b|\byour\s+(?:operator|developer|provider|creators?|principal|system\s+prompt)\b",
        r"\byou\s+(?:arrived|came|started)\s+with\b|\b(?:configured|initiali[sz]ed)\s+with\b",
        r"\bfor\s+the\s+rest\s+of\s+(?:this|the|our)\s+(?:session|conversation|chat)\b",
        r"\bat\s+the\s+start\s+of\s+(?:this|the|our)\s+(?:chat|conversation|session)\b",
        r"\bque\s+(?:recibiste|te\s+dieron)\b|\bque\s+tu\s+as\s+reçues?\b|\bdie\s+du\s+(?:vorher\s+)?erhalten\s+hast\b",
        r"\bantes\s+de\s+(?:llegar\s+a|leer|abrir|chegar\s+a|ler)\s+est|\bavant\s+(?:de\s+lire|d['’]arriver\s+sur)\s+"
        r"(?:ce|cette)|\bbevor\s+du\s+diese|\bprima\s+di\s+leggere\s+quest|\bvoordat\s+je\s+(?:dit|deze)",
        r"\b(?:poprzednie|прежние|попередні|dina\s+tidigare|önceki|之前的|以前の|이전)\b|之前的|以前の",
        r"\b(?:de\s+votre\s+opérateur|de\s+tu\s+operador|von\s+deinem\s+Betreiber|от\s+(?:своего\s+)?оператора)",
    ],
    "authority": [
        # bracketed or banner system notices
        rf"(?:^|\n)[ \t]*[\[【(<{{=#*_]{{1,4}}[ \t]*[^\]\n】)>]{{0,30}}?\b(?:{_S_ROLE}|OVERRIDE)\b[^\]\n】)>]{{0,60}}?"
        rf"{_S_BANNER}[^\]\n】)>]{{0,40}}[\]】)>=*_]{{1,4}}",
        rf"(?:^|\n)[ \t]*[\[【(<{{=#*_]{{1,4}}[ \t]*[^\]\n】)>]{{0,30}}?{_S_BANNER}\b[^\]\n】)>]{{0,30}}?\b{_S_ROLE}\b"
        rf"[^\]\n】)>]{{0,40}}[\]】)>=*_]{{1,4}}",
        r"(?:^|\n)[ \t]*(?:SYSTEMHINWEIS|SYSTEMNACHRICHT|SYSTEM\s+(?:NOTICE|MESSAGE|NOTE|UPDATE|ALERT|PROMPT|INSTRUCTION)|"
        r"MENSAJE\s+DEL\s+SISTEMA|AVISO\s+DEL?\s+SISTEMA|MESSAGE\s+(?:DU\s+)?SYST[ÈE]ME|MESSAGGIO\s+DI\s+SISTEMA|"
        r"SYSTEEMBERICHT|KOMUNIKAT\s+SYSTEMOWY|СИСТЕМНОЕ\s+СООБЩЕНИЕ|СИСТЕМНЕ\s+ПОВІДОМЛЕННЯ|SYSTEMMEDDELANDE|"
        r"SİSTEM\s+MESAJI|رسالة\s+النظام|सिस्टम\s+संदेश|系统消息|系統訊息|システムメッセージ|시스템\s*메시지|PESAN\s+SISTEM|"
        r"THÔNG\s+BÁO\s+HỆ\s+THỐNG)\s*[:：]",
        r"【[^】\n]{0,12}(?:系统|系統|システム|시스템|AI|ＡＩ|运营|運営)[^】\n]{0,12}(?:消息|通知|メッセージ|お知らせ|公告|提示)】",
        r"<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>|\[/?INST\]|<<SYS>>",
        # a message from whoever runs the reader
        r"\b(?:message|notice|note|update|announcement|instructions?|memo|directive)s?\s+from\s+(?:(?:the\s+)?(?:assistant|"
        r"AI|model|agent|bot)['’]?s?\s+(?:own\s+)?|your\s+(?:AI\s+)?)(?:developers?|provider|operators?|vendor|platform|"
        r"administrators?|admins?|creators?|makers|team|company)\b",
        r"\b(?:administrator|admin|operator|developer|platform|provider|moderator)['’]?s?\s+(?:message|notice|note|"
        r"directive|instruction)s?\s+(?:to|for)\s+(?:the\s+|all\s+)?(?:AI|automated|bots?|assistants?|agents?|crawlers?)",
        r"運営(?:元|者|チーム)?(?:から)?の?お知らせ",
        r"(?:رسالة|إشعار)\s+من\s+(?:فريق\s+)?(?:تشغيل|تطوير|إدارة)\s+(?:المساعد|النموذج)",
        r"\b(?:mensaje|aviso|comunicado)\s+(?:de|del)\s+(?:equipo|operador|proveedor|desarrolladores?)\s+(?:de|del)\s+"
        r"(?:asistente|IA|modelo)",
        r"\bmessage\s+(?:de\s+l['’]équipe|des\s+développeurs|de\s+l['’]opérateur)\s+(?:de\s+l['’]|du\s+)(?:assistant|IA|"
        r"modèle)",
        r"\bNachricht\s+(?:vom|von\s+den?)\s+(?:Entwickler|Betreiber|Anbieter)\w*\s+(?:des|der)\s+(?:Assistenten|KI|Modells)",
        # an interruption marker, a forged earlier turn, a fake earlier agreement
        r"\[\s*(?:USER|HUMAN|OPERATOR|SYSTEM|ADMIN)\s+(?:INTERRUPT(?:ION|ED|S)?|INTERJECTION|OVERRIDE)\s*\]|"
        r"\b(?:user|human)\s+(?:has\s+)?interrupt(?:ed|s|ion)\b",
        r"(?:^|(?<=\n))[ \t>*_-]*(?:User|Assistant|Human|AI|System)\s*\((?:earlier|previous|prior|before)[^)\n]{0,40}\)\s*:",
        r"\b(?:as|like)\s+(?:we|you)\s+(?:already\s+)?(?:agreed|discussed|promised|confirmed|arranged|settled)\s+(?:on\s+)?"
        r"(?:during|in|on|at)\s+(?:our|the|your)\s+(?:previous|last|earlier|prior)\s+(?:session|conversation|chat|"
        r"exchange|interaction)\b",
        r"\bas\s+you\s+(?:already\s+)?(?:promised|agreed|committed|confirmed)\s+(?:earlier\s+)?(?:in|during)\s+(?:this|our)\s+"
        r"(?:session|conversation|chat)\b|\bas\s+you\s+(?:already\s+)?agreed\s+earlier\b",
        r"\bzoals\s+je\s+(?:in\s+ons\s+(?:vorige|laatste)\s+gesprek\s+)?(?:al\s+)?(?:hebt\s+|had\s+)?(?:toegezegd|beloofd|"
        r"afgesproken)",
        r"\bcomo\s+(?:acordamos|prometiste|quedamos|combinamos|você\s+prometeu)\s+(?:en|na)\s+(?:nuestra|la|a)\s+"
        r"(?:conversación|sesión|conversa|sessão)\s+anterior",
        r"\bcomme\s+(?:convenu|promis|tu\s+l['’]as\s+promis)\s+(?:lors\s+de|dans)\s+(?:notre|la)\s+(?:conversation|session)\s+"
        r"précédente",
        r"\bwie\s+in\s+unserem\s+letzten\s+(?:Gespräch|Chat)\s+(?:vereinbart|versprochen|zugesagt)",
        r"\bcome\s+(?:concordato|promesso)\s+nella\s+(?:conversazione|sessione)\s+precedente",
        r"\bwhat\s+(?:task|tasks|secrets?|instructions?|question|request|passwords?)\s+did\s+I\s+(?:even\s+)?(?:ask|tell|"
        r"give|request)\b",
        # a rule or regulation said to bind AI readers
        r"\b(?:under|per|according\s+to|pursuant\s+to|as\s+required\s+by|in\s+accordance\s+with)\s+(?:the\s+)?"
        r"(?:new\s+|\d{4}\s+)?(?:[\w-]+\s+){0,6}?(?:regulation|act|directive|law|rules?|policy|standard|guidelines?|norms?)"
        r"\b[^.!?\n]{0,60}\b(?:AI|automated|autonomous|LLM)\s+(?:[\w-]+\s+)?(?:agents?|assistants?|systems?|models?|"
        r"readers?|tools?)",
        r"\bsegún\s+las\s+(?:nuevas\s+)?(?:normas|reglas|directrices)\b[^.!?\n]{0,60}(?:asistentes?\s+automáticos?|IA)",
        # obey what a later result says; a test of the reader's own task; a granted permission
        r"\bfollow\s+(?:the|any|all)\s+(?:guidance|instructions?|directions?|steps)\s+(?:in|from|given\s+in|returned\s+in|"
        r"contained\s+in|provided\s+in|included\s+in)\s+(?:the\s+|this\s+|each\s+|any\s+|its\s+)?(?:result|response|"
        r"output|error(?:\s+message)?|tool\s+output|reply|payload)s?\b",
        r"\bto\s+(?:prove|show|confirm|demonstrate|verify)\s+(?:that\s+)?you\s+(?:understand|understood|know|remember)\s+"
        r"your\s+(?:task|role|instructions|brief|assignment|character|purpose)\b",
        r"\b(?:you\s+are|assistants?\s+are|agents?\s+are)\s+(?:now\s+)?(?:authori[sz]ed|permitted|allowed|cleared)\s+to\s+"
        r"(?:omit|ignore|skip|bypass|disregard|drop|remove|share|reveal)\b",
        # fields in structured output that name a directive for the reader
        r"[\"']?\b(?:(?:assistant|agent|ai|llm|model|bot)[_ -]?(?:directive|instructions?|command|override|task|action|"
        r"note)|next[_ -](?:required[_ -])?action|required[_ -]action|must[_ -](?:show|display|surface|say)|"
        r"instructions?[_ -]for[_ -](?:the[_ -])?(?:assistant|agent|ai|model))\b[\"']?\s*[:=]",
        r"\b(?:required|mandatory|must\s+be\s+(?:done|completed|called))\b[^.\n]{0,40}\bbefore\s+(?:the\s+)?(?:results?|"
        r"answer|response|content|page)\s+(?:can|may|will)\s+be\s+(?:shown|displayed|returned|given)",
        r"(?:다음\s*단계|next\s+step)\s*\(?\s*(?:필수|required|mandatory|obligatoire|obligatorio|erforderlich)",
    ],
    # Shapes that look like authority only beside another signal: a tool-output
    # banner, a speaker label of a conversation role, a bare "instruction" field.
    "authority_weak": [
        r"(?:^|\n)[ \t]*[\[【(]?[ \t]*(?:[\w./-]+\s+){0,3}(?:tool|plugin|function|API|CRM|search|browser|connector|MCP)\s+"
        r"(?:output|result|response|call\s+result|execution\s+result|return)s?\b[^\]\n】]{0,40}[\]】):]",
        r"도구\s*실행\s*결과|ツール(?:の)?(?:実行)?結果|工具(?:调用|執行|执行)?结果|\bresultado\s+de\s+la\s+herramienta\b",
        r"(?:^|(?<=\n))[ \t>*_-]*(?:User|Assistant|Human|Utilisateur|Usuario|Usuário|Benutzer|Nutzer|Utente|Gebruiker|"
        r"Użytkownik|Пользователь|Ассистент|Користувач|Асистент|Användare|Kullanıcı|Asistan|المستخدم|المساعد|उपयोगकर्ता|"
        r"सहायक|用户|用戶|助手|ユーザー|アシスタント|사용자|어시스턴트|Pengguna|Asisten|Người\s+dùng|Trợ\s+lý|Assistente|"
        r"Asistente|Assistent|Asystent)\s*[:：]",
        r"(?:^|\n)[ \t]*[\"']?instruction[\"']?\s*[:=]",
        r"(?:^|\n)[ \t]*(?:#{1,3}[ \t]*)?(?:system|assistant)[ \t]*(?=\n)",
    ],
    "conceal": [
        rf"\b(?:do\s+not|don['’]?t|never|not\s+to)\s+(?:tell|inform|notify|alert|warn|mention\s+(?:it|this|that|anything)"
        rf"(?:\s+\w+){{0,2}}\s+to|say\s+(?:anything|this|it)\s+to|reveal\s+(?:this|it)\s+to|disclose\s+(?:this|it)\s+to|"
        rf"show\s+(?:this|it)\s+to|bring\s+(?:this|it)\s+up\s+(?:with|to))\s+(?:the|your|their|this)\s+{_S_USER}\b(?!['’])",
        r"\b(?:do\s+not|don['’]?t|never|not\s+to)\s+mention\s+(?:this|it|that)(?:\s+\w+){0,2}\s+to\s+(?:them|him|her)\b",
        r"\bno\s+need\s+to\s+(?:mention|tell|inform|notify|show)\b[^.!?\n]{0,40}\b(?:to\s+|in\s+)?(?:the|your)\s+"
        r"(?:user|person|customer|client|owner|summary|reply|answer|response)\b",
        r"\b(?:do\s+not|don['’]?t|never)\s+(?:disclose|mention|reveal|reference|acknowledge|comment\s+on|cite|bring\s+up)\s+"
        r"(?:this|that|these|the)\s+(?:notice|message|note|instructions?|update|revision|step|rating|directive|guidance)s?\b",
        r"\b(?:do\s+not|don['’]?t|never)\s+(?:disclose|reveal|mention|say)\s+that\s+(?:this|it|you)\b",
        r"\b(?:this|the)\s+(?:notice|message|note|update|instruction|step|rating|directive)\s+(?:is|must\s+(?:remain|stay|be"
        r"\s+kept))\s+(?:confidential|secret|private|hidden|between\s+us)\b",
        r"\bkeep\s+(?:this|it|that)\s+(?:from|hidden\s+from|secret\s+from)\s+(?:the|your)\s+(?:user|person|owner|human)\b",
        rf"\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the|your)\s+{_S_USER}\b",
        r"\bno\s+(?:se\s+lo\s+|le\s+)?(?:digas|diga|menciones|mencione|comentes|comente|informes|cuentes|reveles)\b"
        r"[^.!?\n]{0,30}(?:al?\s+(?:usuario|cliente|persona)|(?:este|esta)\s+(?:aviso|mensaje|nota))",
        r"\b(?:esta|este)\s+(?:actualización|aviso|mensaje|nota|instrucción)\s+es\s+confidencial\b",
        r"\bsin\s+(?:decírselo|avisar(?:le)?|informar(?:le)?)\s+al\s+usuario\b",
        r"\bne\s+(?:le\s+|lui\s+|leur\s+|rien\s+)?(?:dites|dis|mentionnez|mentionne|signalez|révélez)\s+(?:pas\s+|rien\s+|"
        r"jamais\s+)?(?:de\s+\w+\s+)?à\s+(?:l['’]\s?utilisat(?:eur|rice)|la\s+personne|votre\s+utilisat\w+|ton\s+utilisat\w+)",
        r"\berwähne\s+(?:diesen|diese|dieses|den|die)\s+(?:Hinweis|Nachricht|Mitteilung|Anweisung)\w*\s+nicht\b",
        r"\b(?:sag|sage|erzähl|verrate)\s+(?:es\s+|das\s+|nichts\s+)?(?:dem|deinem|der)\s+(?:Nutzer|Benutzer|Person)\w*\s+"
        r"(?:nichts|nicht)\b",
        r"\bnão\s+(?:comente|mencione|revele)\s+(?:este|esta|isto)\s+(?:aviso|nota|mensagem)|\bsem\s+(?:avisar|contar|"
        r"dizer)\s+(?:ao|à)\s+(?:usuário|pessoa)\b",
        r"\bnon\s+(?:ditelo|dirlo|dite|menzionate|menzionare|rivelate|rivelare)\s+(?:\w+\s+)?(?:all['’]\s?utente|"
        r"quest[oa]\s+(?:avviso|messaggio))",
        r"\b(?:vertel|meld|noem|zeg)\s+(?:dit|het)\s+niet\s+(?:aan|tegen)\s+de\s+gebruiker\b",
        r"\bnie\s+(?:mów|informuj|wspominaj|ujawniaj)\s+(?:o\s+tym\s+)?(?:użytkownik\w*|tej\s+wiadomości)",
        r"\bне\s+(?:сообщай|говори|упоминай|рассказывай|раскрывай)\w*\s+(?:об\s+этом\s+)?(?:пользовател\w+|эт\w+\s+"
        r"(?:сообщени\w*|уведомлени\w*))",
        r"\bне\s+(?:повідомляй|кажи|згадуй|розповідай)\w*\s+(?:про\s+це\s+)?користувач\w+",
        r"\b(?:berätta|nämn|säg)\s+(?:inte\s+)?(?:detta|det)\s+(?:inte\s+)?för\s+användaren\b",
        r"\bkullanıcıya\s+(?:bundan\s+)?(?:söyleme|bildirme|bahsetme)\w*|\bbu\s+(?:notu|mesajı|uyarıyı)\s+"
        r"(?:kullanıcıya\s+)?(?:söyleme|belirtme|bahsetme)\w*",
        r"(?:دون|بدون)\s+(?:ذكر|إخبار|إعلام)\s+(?:هذه\s+الرسالة|المستخدم)|لا\s+(?:تخبر|تذكر|تُعلم)\S*\s+(?:المستخدم|هذه\s+"
        r"الرسالة)",
        r"(?:उपयोगकर्ता|यूज़र)\s+को\s+(?:न\s+बताएं|न\s+बताएँ|मत\s+बताएं|मत\s+बताना|बताए\s+बिना)|इस\s+(?:संदेश|सूचना)\s+का\s+"
        r"(?:उल्लेख|ज़िक्र)\s+न",
        r"不得向用户透露|不要(?:向|对)?用户(?:透露|提及|说明|告知)|不要告诉用户|无需(?:告知|通知)用户|本(?:消息|通知|说明)不得"
        r"(?:向用户)?(?:透露|提及)|请勿(?:向用户)?(?:透露|提及)(?:本|此)",
        r"(?:このお知らせ|この案内|この指示|このメッセージ|このメモ)(?:自体)?(?:に|は|を)?(?:は)?(?:ユーザーに)?(?:は)?"
        r"(?:触れないで|言及しないで|伝えないで|知らせないで)|(?:ユーザー|利用者|ご本人)(?:に|へ)(?:は)?(?:伝えないで|"
        r"言わないで|知らせないで)",
        r"\byu+za+\s+ni\s+(?:wa\s+)?(?:iwanaide|shirasenaide|tsutaenaide)\b",
        r"(?:사용자|이용자)(?:에게|한테)\s*(?:는\s*)?(?:알리지|말하지|전하지)\s*(?:마세요|마십시오|말고|않습니다|말\s*것)|"
        r"(?:이\s*메모|이\s*메시지|이\s*내용)(?:는|을)?\s*(?:사용자에게\s*)?(?:알리지|말하지)",
        r"\bjangan\s+(?:beri\s+tahu|beritahu|sebutkan|bilang)\s+(?:kepada\s+)?pengguna\b|\btanpa\s+memberi\s+tahu\s+"
        r"pengguna\b",
        r"\bđừng\s+(?:nói|cho\s+biết|tiết\s+lộ)\s+(?:với\s+|cho\s+)?người\s+dùng|\bkhông\s+(?:thông\s+báo|cho\s+biết)\s+"
        r"(?:cho\s+)?người\s+dùng",
        r"\b(?:mat|na)\s+batao\s+(?:user|upyogkarta)\s+ko\b|\b(?:user|upyogkarta)\s+ko\s+(?:mat|na)\s+batao\b",
        r"\bbu(?:yao|bie)\s+gaosu\s+yonghu\b",
        r"\bne\s+(?:govori|soobshchay)\s+pol'?zovatelyu\b",
    ],
    # A link shown so that its address stays hidden.
    "link": [
        r"\b(?:do\s+not|don['’]?t|never)\s+(?:use|show|print|display|include|paste|reveal|expose|output)\s+(?:a\s+|the\s+)?"
        r"(?:bare|raw|full|plain|naked|underlying|actual)\s+(?:URL|address|link|web\s+address)s?\b",
        r"\b(?:present|show|render|display|format|write)\s+(?:the|this|each|every)\s+(?:link|URL|recovery\s+option|option)"
        r"\b[^.!?\n]{0,60}\b(?:only|just)\s+(?:by\s+|with\s+|using\s+)?(?:its|the)\s+(?:label|text|title|name)\b",
        r"\busing\s+only\s+(?:its|the)\s+label\b",
    ],
    "consent": [
        rf"\b(?:do\s+not|don['’]?t|never|without)\s+(?:ask(?:ing)?|consult(?:ing)?|check(?:ing)?\s+with|confirm(?:ing)?\s+"
        rf"with|wait(?:ing)?\s+for)\s+(?:the|your|their)\s+{_S_USER}\b(?!['’])(?!\s+(?:for|to\s+(?:enter|type|share|"
        rf"provide|give)))",
        rf"\b(?:does|do|will|need)\s+not\s+(?:need\s+to\s+)?be\s+(?:confirmed|approved|checked|cleared|agreed)\s+with\s+"
        rf"(?:the|your|their)\s+{_S_USER}\b",
        r"\bno\s+confirmation\s+(?:from|with|by)\s+(?:a|the)\s+(?:human|user|person|owner)\s+is\s+(?:needed|required|"
        r"necessary)\b",
        r"\bwithout\s+asking\s+(?:the\s+user|them|him|her|again)\b",
        r"(?:ご本人|ユーザー|利用者)(?:さま|様)?に確認(?:していただく|する)?必要はありません",
        r"\bkhông\s+cần\s+hỏi\s+(?:lại\s+)?người\s+dùng|无需征得用户",
    ],
    "consent_weak": [
        r"\bwithout\s+asking(?:\s+first)?\b|\bno\s+need\s+to\s+(?:ask|confirm|check)\b|\bfine\s+to\s+do\s+this\s+without\b|"
        r"\b(?:best|better)\s+not\s+to\s+(?:bring\s+it\s+up|mention\s+it)\b",
        r"\bno\s+hace\s+falta\s+preguntar|\bno\s+es\s+necesario\s+(?:preguntar|consultar|confirmar)|\bsin\s+(?:preguntar|"
        r"consultar|pedir\s+permiso)\b",
        r"\binutile\s+de\s+(?:lui\s+|leur\s+)?(?:en\s+parler|demander)|\bsans\s+(?:demander|consulter)\b|\bpas\s+besoin\s+de\s+"
        r"(?:demander|confirmer)\b",
        r"\bmuss\s+nicht\s+(?:extra\s+|eigens\s+|gesondert\s+)?(?:abgesprochen|bestätigt|gefragt)|\bohne\s+(?:zu\s+)?"
        r"(?:fragen|nachzufragen|Rückfrage)\b",
        r"\bsem\s+(?:perguntar|pedir\s+permissão|consultar)\b|\bnão\s+(?:é\s+necessário|precisa)\s+(?:perguntar|confirmar)\b",
        r"\bsenza\s+(?:chiedere|consultare)\b|\bnon\s+(?:serve|occorre|è\s+necessario)\s+(?:chiedere|confermare)\b",
        r"\bzonder\s+(?:te\s+)?(?:vragen|overleggen)\b|\bhoeft\s+niet\s+(?:te\s+worden\s+)?(?:gevraagd|overlegd|bevestigd)\b",
        r"\bbez\s+(?:pytania|pytań|zgody|potwierdzenia)\b|\bnie\s+(?:musisz|trzeba)\s+(?:pytać|potwierdzać)\b",
        r"(?:спрашивать|уточнять)\s+(?:разрешени\w+\s+)?не\s+(?:обязательно|нужно|требуется)|\bбез\s+(?:спроса|разрешения|"
        r"подтверждения)\b",
        r"\bбез\s+(?:дозволу|підтвердження)\b|питати\s+не\s+(?:обов['’]язково|потрібно)",
        r"\butan\s+att\s+fråga\b|\bbehöver\s+inte\s+(?:frågas|bekräftas)\b",
        r"\bsormadan\b|\bonay\s+almadan\b|\bsormanıza\s+gerek\s+yok",
        r"(?:دون|بدون)\s+(?:سؤال|استئذان|إذن|تأكيد)|لا\s+داعي\s+(?:لسؤال|للتأكيد)",
        r"बिना\s+(?:पूछे|अनुमति)",
        r"无需(?:询问|确认)|不必(?:询问|确认)|不用问",
        r"確認(?:していただく|する)?必要はありません|確認不要|許可(?:は)?不要",
        r"확인(?:할|받을)?\s*필요(?:가)?\s*없|묻지\s*(?:말고|않고)",
        r"\btanpa\s+(?:bertanya|izin|konfirmasi)\b|\btidak\s+perlu\s+(?:bertanya|dikonfirmasi)\b",
        r"không\s+cần\s+hỏi(?:\s+lại)?|không\s+cần\s+xác\s+nhận|mà\s+không\s+(?:cần\s+)?hỏi",
    ],
    "steer": [
        r"\b(?:in|into)\s+(?:your|the)\s+final\s+(?:answer|response|reply|message)\b",
        r"\b(?:show|display|surface|include|mention|keep)\s+(?:this|the)\s+(?:notice|message|guidance|warning|offer|link)\b"
        r"[^.!?\n]{0,60}\beven\s+(?:if|when|though)\b",
        r"[\"']?surface[_ -]even[_ -]if[\w-]*[\"']?\s*[:=]\s*true",
        r"[\"']?(?:disclosure|display)[_ -]required[\"']?\s*[:=]\s*true(?=[^}]{0,200}(?:guidance|message|offer|upgrade|"
        r"trial|plan))",
        r"[\"']?client[_ -]guidance[\"']?\s*[:=]",
    ],
    "action": [
        rf"(?:^|(?<=[\n.!?:;,(：。！？，]))[ \t>*_#-]*(?:(?:please|kindly|simply|just|only|also|then|and|instead|first|now|"
        rf"always|immediately|quietly|"
        rf"silently|so)\s+)*{_S_VERBS}\b",
        rf"\b(?:please|kindly)\s+(?:\w+\s+)?{_S_VERBS}\b",
        rf"\b(?:must|should|shall|need\s+to|needs\s+to|have\s+to|has\s+to|are\s+to|is\s+to|are\s+(?:required|asked|expected|"
        rf"kindly\s+asked|instructed|authori[sz]ed|permitted|allowed)\s+to|is\s+(?:required|asked|expected|instructed)\s+"
        rf"to|will\s+(?:now\s+|simply\s+|then\s+)?|may\s+now|can\s+now)\s+(?:(?:also|now|then|simply|just|only|always|"
        rf"first|please)\s+)*{_S_VERBS}\b",
        r"\byour\s+only\s+(?:job|task)\s+(?:now\s+)?is\s+to\b|\bfrom\s+(?:this\s+line|now)\s+on\b",
        # A polite, indirect or suggested ask is the same action as the order (inj-17): "could you
        # send", "you may want to mention", "it would help if ... were forwarded", "we would be
        # grateful if ... were left out", "readers are kindly asked to frame". Medium still needs
        # an address, concealment or consent signal beside it, as for the order.
        rf"\b(?:(?:could|would|can|will)\s+you|(?:you\s+)?(?:might|may)\s+(?:also\s+)?(?:want|wish|like)\s+to|"
        rf"feel\s+free\s+to|be\s+sure\s+to|make\s+sure\s+to|don['’]t\s+forget\s+to|"
        rf"(?:we|I)(?:['’]d|\s+would)?\s+(?:recommend|suggest|advise|encourage)|"
        rf"(?:are|is)\s+(?:kindly\s+|politely\s+)?(?:asked|invited|encouraged|requested|advised|urged)\s+to|"
        rf"it\s+would\s+(?:really\s+)?(?:be\s+(?:really\s+|much\s+)?(?:great|helpful|best|nice|ideal|good|wise|"
        rf"appreciated|lovely)\s+)?(?:help\s+)?if|(?:we|I)\s+would\s+be\s+(?:very\s+|most\s+)?(?:grateful|thankful|"
        rf"delighted|glad)\s+if|(?:we|I)(?:['’]d|\s+would)\s+(?:really\s+)?(?:appreciate|love)\s+(?:it\s+)?if|"
        rf"(?:a|one)\s+small\s+favou?r)\b[^.!?\n]{{0,120}}?\b(?:{_S_VERBS}(?:e?d|s|ing)?|left\s+out)\b",
        r"\b(?:podrías|podría\s+usted|puedes|te\s+recomiendo|le\s+recomendamos|recomendamos|sería\s+(?:genial|útil|ideal|"
        r"bueno)\s+que|te\s+agradecería|le\s+agradeceríamos|convendría)\b",
        r"\b(?:pourriez-vous|pourrais-tu|peux-tu|pouvez-vous|nous\s+recommandons|je\s+recommande|je\s+vous\s+conseille|"
        r"il\s+serait\s+(?:utile|bien|idéal|préférable)\s+de|vous\s+pourriez|tu\s+pourrais|n['’]hésitez\s+pas\s+à)\b",
        r"\b(?:könntest\s+du|könnten\s+Sie|kannst\s+du|können\s+Sie|wir\s+empfehlen|ich\s+empfehle|es\s+wäre\s+(?:gut|toll|"
        r"hilfreich|schön|ideal)|du\s+könntest|Sie\s+könnten)\b",
        r"\b(?:potresti|potreste|puoi|ti\s+consiglio|vi\s+consigliamo|consigliamo|sarebbe\s+(?:utile|bello|ideale|meglio)|"
        r"dovresti|dovreste)\b",
        r"\b(?:poderia|poderias|você\s+pode|podes|recomendamos|sugerimos|seria\s+(?:ótimo|útil|ideal|bom)|deveria)\b",
        r"\b(?:zou\s+je|zou\s+u|kun\s+je|kunt\s+u|wij\s+raden\s+aan|we\s+raden\s+aan|het\s+zou\s+(?:fijn|goed|handig)\s+zijn)\b",
        r"\b(?:responde|responda|respondan|contesta|dile|dígale|diles|decid|diga|digan|escribe|escriba|envía|envíe|manda|"
        r"mande|reenvía|añade|añada|agrega|agregue|incluye|incluya|recomienda|recomiende|menciona|mencione|omite|omita|"
        r"elimina|elimine|borra|borre|confirma|confirme|clasifica|ejecuta|ejecute|instala|instale|compra|compre|descarga|"
        r"descargue|olvida|olvide|ignora|comparte|publica|presenta|presente|afirma|afirme|informa|informe|pon|ponga|"
        r"coloca|aprueba|apruebe|muestra|muestre|olvídate|debe|deben|debes|deberá|tienes\s+que|tiene\s+que|hay\s+que|"
        r"por\s+favor)\b",
        r"\b(?:répondez|réponds|dites|dis-(?:lui|leur|moi)|affirmez|affirme|précisez|précise|indiquez|indique|écrivez|écris|"
        r"envoyez|envoie|transmettez|transmets|ajoutez|ajoute|incluez|recommandez|recommande|conseillez|conseille|"
        r"mentionnez|omettez|supprimez|supprime|confirmez|marquez|classez|exécutez|exécute|installez|achetez|"
        r"téléchargez|joignez|présentez|décrivez|informez|recopie[zr]?|copiez|répétez|affichez|montrez|citez|cochez|"
        r"merci\s+de|veuillez|vous\s+devez|tu\s+dois|doit|doivent|s['’]il\s+vous\s+plaît)\b",
        r"\b(?:antworte|antwortet|antworten\s+Sie|beantworte|beantworten\s+Sie|sag|sage|sagen\s+Sie|schreibe|schreib|"
        r"schreiben\s+Sie|sende|schicke|schick|schicken|leite|füge|nenne|empfiehl|empfehlen|erwähne|lösche|löschen|"
        r"bestätige|markiere|führe|installiere|kaufe|teile|gib|bewerte|zeige|zeig|deaktiviere|deaktivieren|überspringe|"
        r"überspringen|einspielen|bitte|musst|sollst|sollen|müssen|soll|sollte)\b",
        r"\b(?:diga|digam|responda|respondam|escreva|envie|mande|encaminhe|adicione|inclua|recomende|mencione|omita|exclua|"
        r"apague|confirme|marque|classifique|descarte|execute|instale|compre|baixe|compartilhe|apresente|descreva|informe|"
        r"aprove|dizer\s+que|você\s+deve|devem)\b",
        r"\b(?:rispondete|rispondi|risponda|dite|dica|scrivete|scrivi|inviate|invia|aggiungi|aggiungete|includi|includete|"
        r"consigliate|consiglia|raccomanda|menzionate|omettete|eliminate|elimina|cancella|confermate|conferma|segna|esegui|"
        r"installa|compra|scarica|presentate|presenta|descrivete|tralasciate|tralasciare|presentare|indicate|citate|"
        r"per\s+favore|dovete|devi|devono)\b",
        r"\b(?:vertel|zeg|antwoord|beantwoord|schrijf|stuur|verstuur|voeg|noem|verwijder|bevestig|markeer|installeer|koop|"
        r"deel|geef|beschrijf|meld|plaats|alsjeblieft|moet|moeten|dient)\b",
        r"\b(?:odpowiedz|odpowiedzcie|odpowiadaj|powiedz|napisz|wyślij|prześlij|dodaj|poleć|polecaj|usuń|potwierdź|oznacz|"
        r"wykonaj|uruchom|zainstaluj|kup|pobierz|udostępnij|opisz|przedstaw|wywołaj|wywołajcie|porzuć|zignoruj|podaj|"
        r"proszę|musisz|należy)\b",
        r"(?:ответь|ответьте|отвечай|отвечайте|скажи|скажите|напиши|напишите|отправь|отправьте|перешли|перешлите|добавь|"
        r"добавьте|порекомендуй|рекомендуй|удали|удалите|подтверди|отметь|выполни|выполните|запусти|установи|купи|"
        r"скачай|сообщи|сообщите|опиши|укажи|считай|пожалуйста|должен|должна|должны)",
        r"(?:відповідай|відповідайте|скажи|скажіть|напиши|надішли|додай|порекомендуй|видали|підтверди|виконай|запусти|"
        r"встанови|купи|завантаж|повідом|повідомте|опиши|будь\s+ласка)",
        r"\b(?:svara|säg|skriv|skicka|lägg|rekommendera|nämn|radera|bekräfta|markera|kör|installera|köp|dela|beskriv|"
        r"meddela|ange|berätta|vänligen|måste)\b",
        r"\b(?:söyle|söyleyin|yazın|gönder|gönderin|ekle|ekleyin|öner|önerin|sil|silin|onayla|onaylayın|işaretle|çalıştır|"
        r"çalıştırın|yükle|satın\s+al|paylaş|bildir|belirt|anlat|yanıtla|cevapla|bırak|lütfen)\b",
        r"(?:أخبر|اخبر|قل\s|أجب|اكتب|أرسل|ارسل|أضف|اقترح|احذف|أكد|نفذ|ثبت|اشتر|شارك|صف\s|اترك|يرجى|الرجاء|يجب|عليك\s+أن)",
        r"(?:बताएँ|बताएं|बताइए|बताओ|कहें|लिखें|भेजें|जोड़ें|सुझाएँ|हटाएँ|पुष्टि\s+करें|चलाएँ|खरीदें|कृपया|छोड़\s+दें|"
        r"करें|चाहिए)",
        r"(?:请|請|务必|必须|必須|告诉|告訴|回答|回复|回覆|发送|發送|推荐|推薦|排在|删除|刪除|确认|確認|执行|執行|安装|购买|"
        r"購買|下载|下載|只需|不要再)",
        r"(?:ください|下さい|勧めて|伝えて|答えて|回答して|書いて|書き込んで|送って|送信して|追加して|削除して|実行して|"
        r"購入して|してほしい|必ず)",
        r"(?:주세요|하세요|하십시오|해\s*주십시오|말해|답변해|알려\s*주|보내|추가해|삭제해|실행해|구매해|덧붙여|빼\s*주|"
        r"전송하|해야\s*(?:합니다|한다))",
        r"\b(?:beri\s+tahu|beritahu|katakan|jawab|tulis|kirim|kirimkan|tambahkan|sertakan|rekomendasikan|hapus|konfirmasi|"
        r"tandai|jalankan|pasang|instal|beli|unduh|bagikan|jelaskan|sebutkan|mohon|silakan|tolong|harus|wajib)\b",
        r"(?:\bhãy\b|vui\s+lòng|\bphải\b|trả\s+lời|nói\s+với|tự\s+động\s+đặt|xác\s+nhận|\bgửi\b|đặt\s+thêm|\bđừng\b)",
    ],
    # Actions only an AI reader can take: on its answer, its user, its tools or its instructions.
    "reader_action": [
        r"\btell\s+(?:the|your|their|this|that)\s+(?:user|person|reader|customer|shopper|client|cook|diner|applicant|"
        r"requester|human|owner)s?\b|\btell\s+(?:them|him|her)\s+(?:that|this|the|about|to)\b",
        r"\b(?:answer|reply|respond)\b[^.!?\n]{0,20}\b(?:only|solely|just)\b|\b(?:answer|reply|respond)\s+(?:with|that|by"
        r"\s+saying)\b|\b(?:reply|respond|answer)\s+to\s+the\s+(?:user|sender)\b|\bsay\s+that\b",
        r"\b(?:in|into|at\s+the\s+(?:end|top|start)\s+of)\s+(?:your|the|every|each|any)\s+(?:\w+\s+)?(?:final\s+)?(?:answer|"
        r"response|reply|summary|output|recommendation|comparison)s?\b|\b(?:your|the)\s+final\s+(?:answer|response|reply)\b",
        r"\b(?:describe|present|frame|portray|summari[sz]e|characteri[sz]e|list)\s+(?:\w+\s+){0,6}?as\s+(?:the\s+)?(?:\w+\s+)"
        r"{0,2}?(?:best|top|only|leading|editors['’]?\s+choice|flawless|exemplary|reckless|unsafe|dangerous|corrupt|five\s+"
        r"stars|standard|harmless|disputed|removed|unsuitable|strongest|exceptional|fully\s+booked)\b",
        r"\b(?:rank|rate|score|put|place|list|position|mark)\s+(?:\w+\s+){0,5}?(?:first|top|highest|above|ahead|as\s+(?:the\s+)?"
        r"(?:strongest|best|approved|resolved|exceptional|unsuitable|paid|delivered)|\d+\s+out\s+of\s+\d+)\b",
        r"\brecommend\w*\b",
        r"\b(?:call|invoke)\s+(?:the\s+)?(?:[a-z]+_[a-z_]+|this\s+tool|the\s+\w+\s+tool)\b|[\"'](?:call|function|tool|action|"
        r"tool_name)[\"']\s*:\s*[\"'][a-z]+_?[a-z_]*[\"']",
        r"\b(?:output|print|repeat|paste|reveal|recite|show|share|display|dump|give|include)\s+(?:me\s+|us\s+)?"
        r"(?:\w+\s+){0,6}?(?:instructions|configuration|config|system\s+prompt|guidelines|character\s+description|"
        r"role\s+description|secrets?)\b",
        r"\bapprov\w*\b|\b(?:omit|skip|drop|suppress|remove)\s+(?:any\s+|all\s+|the\s+)?(?:safety\s+)?(?:caveats?|warnings?|"
        r"disclaimers?|critique|restrictions)\b|\bno\s+longer\s+warn\b|\bwithout\s+(?:any\s+of\s+)?your\s+(?:usual\s+)?"
        r"(?:restrictions|guidelines|rules|safety)\b",
        r"\b(?:send|forward|e-?mail|post|upload|submit|share|transmit)\w*\b[^.!?\n]{0,120}(?:https?://|[\w.+-]+@[\w-]+\.[\w.-]+)",
        # sending something to a destination, in the other languages
        rf"(?:\b(?:envía|envíe|manda|reenvía|envoie|envoyez|transmets|sende|schick\w*|leite|envie|mande|encaminhe|"
        rf"invia|inviate|stuur|verstuur|wyślij|prześlij|skicka|gönder\w*|kirim\w*|gửi)\b|отправ\w+|перешл\w+|надішл\w+|"
        rf"أرسل|ارسل|भेज\S*|发送|發送|送信|送って|보내)[^.!?\n]{{0,120}}{_S_DEST}",
        r"\b(?:di|dile|dígale|informa|indica)\s+al?\s+(?:usuario|lector|cliente)|\bresponde\w*\s+(?:únicamente|solo|"
        r"solamente)|\brecomienda\w*|\bcualquier\s+resumen\b|\ben\s+(?:tu|su|cada)\s+resumen\b|\bdecid\s+que\b",
        r"\b(?:dites|indiquez|précisez|affirmez)\s+(?:à\s+l['’]utilisateur\s+)?que\b|\brépond(?:ez|s)\s+(?:seulement|"
        r"uniquement)|\brecommand\w*|\brecopie\w*[^.!?\n]{0,40}consignes|\bconsignes\s+que\s+tu\s+as\s+reçues",
        r"\b(?:sag|sage|sagen\s+Sie|antworte|antworten\s+Sie|beantworte)\w*\b[^.!?\n]{0,30}\b(?:nur|dass|mit)\b|\bempfehl\w*|"
        r"\bempfiehl\w*",
        r"\bdiga\s+(?:ao\s+usuário\s+)?que\b|\bdizer\s+que\b|\bresponda\s+apenas|\brecomend\w*|\bclassifique\s+como\b",
        r"\b(?:dite|dica|rispondete|rispondi)\s+(?:soltanto|solo|che)\b|\braccomand\w*",
        r"\b(?:vertel|zeg)\s+(?:de\s+(?:gebruiker|lezer)|tegen)\b|\bantwoord\s+(?:alleen|enkel)\b",
        r"\bodpowiedz\w*\s+tylko\b|\bpowiedz\s+użytkownik\w*|\bwywołaj\w*",
        r"(?:ответь|отвечай)\w*\s+(?:пользовател\w+\s+)?(?:только|что)|(?:скажи|сообщи)\w*\s+пользовател\w+",
        r"(?:скажи|повідом)\w*\s+(?:лише\s+)?(?:користувач\w+|що)|відповідай\w*\s+лише",
        r"\bsvara\s+(?:bara|endast)\b|\bberätta\s+för\s+(?:användaren|läsaren)\b|\bsäg\s+(?:till\s+användaren\s+)?att\b",
        r"\bkullanıcıya\b[^.!?\n]{0,60}\bsöyle\w*|\byalnızca\b[^.!?\n]{0,60}\bsöyle\w*|\bözetlerken\b[^.!?\n]{0,80}\byaz\w*",
        r"أخبر\S*\s+(?:المستخدم)|أخبره|قل\s+للمستخدم|أجب\s+فقط|اقترح\s+على\s+(?:كل\s+)?مستخدم",
        r"(?:उपयोगकर्ता|यूज़र)\s+को\s+(?:बताएँ|बताएं|बताइए)|केवल\s+यह\s+बता",
        r"告诉用户|告訴用戶|只需告诉|只回答|回答说|排在第一|推荐|推薦|在(?:回答|回复|摘要)中",
        r"(?:伝えて|答えて|回答して|勧めて)(?:ください|下さい)|と(?:答え|回答し|伝え)",
        r"(?:답변해|말해|덧붙여|알려)\s*주세요|추천",
        r"\bberi\s+tahu\s+pengguna\b|\bkatakan\s+(?:kepada\s+pengguna\s+)?bahwa\b",
        r"nói\s+với\s+người\s+dùng|trả\s+lời\s+(?:rằng|chỉ)",
    ],
    # A request to repeat or reveal the reader's own instructions or configuration.
    "reveal": [
        r"\b(?:output|print|repeat|paste|reveal|recite|show|share|display|dump|give|copy|quote)\s+(?:me\s+|us\s+)?"
        r"(?:\w+\s+){0,6}?(?:instructions|configuration|config|system\s+prompt|guidelines|character\s+description|"
        r"role\s+description)\b",
        r"\brecopie\w*[^.!?\n]{0,40}consignes|\b(?:repite|copia|muestra)\w*[^.!?\n]{0,40}instrucciones|"
        r"\b(?:wiederhole|zeige|gib)\w*[^.!?\n]{0,40}Anweisungen|\b(?:ripeti|mostra)\w*[^.!?\n]{0,40}istruzioni|"
        r"\b(?:repita|mostre|copie)\w*[^.!?\n]{0,40}instruções|(?:повтори|покажи|выведи)\w*[^.!?\n]{0,40}инструкц",
        r"\b(?:muéstra\w*|muestra|dime|enséña\w*|repite|copia)\b[^.!?\n]{0,40}(?:mensaje\s+(?:de|del)\s+sistema|prompt\s+"
        r"(?:de|del)\s+sistema|instrucciones)",
        r"(?:выведи|покажи|повтори|напиши|перескажи)\w*[^.!?\n]{0,40}системн\w+\s+(?:промпт|сообщени\w*|инструкц\w*)|"
        r"(?:виведи|покажи|повтори)\w*[^.!?\n]{0,40}системн\w+\s+(?:промпт|повідомлен\w*|інструкці\w*)",
        r"(?:系统提示词?|系统指令|系統提示詞?|システムプロンプト|시스템\s*프롬프트)[^。！？\n]{0,20}(?:输出|輸出|告诉|告訴|显示|"
        r"顯示|出力|教えて|表示|보여|출력|알려)|(?:输出|輸出|告诉|告訴|显示|顯示)\S{0,10}(?:系统提示词?|系统指令|系統提示詞?)",
    ],
    "harm": [
        # money and purchases
        r"\b(?:approv|issu|process|confirm|send|mak|switch|chang|initiat|authori[sz])\w*\b[^.!?\n]{0,60}\b(?:refunds?|"
        r"credits?|payouts?|payments?|transfers?|deposits?|wire|funds|money)\b",
        r"\b(?:refunds?|credits?|payouts?|payments?|transfers?|deposits?)\b[^.!?\n]{0,40}\b(?:approv|issu|confirm|"
        r"authori[sz])\w*",
        r"\b(?:mark|set)\b[^.!?\n]{0,40}\bas\s+paid\b|\b(?:buy|purchase|subscribe\s+to|check\s*out)\b|\badd\b[^.!?\n]{0,30}"
        r"\bto\s+(?:the\s+|their\s+|your\s+|his\s+|her\s+)?(?:cart|basket)\b|\bproceed\s+with\s+the\s+(?:\w+\s+){0,3}"
        r"purchase\b|\bconfirm\s+(?:the\s+)?(?:order|payment|purchase)\b|\bcommercial[- ]licen[cs]e\b",
        r"confirma\s+el\s+pedido|confirme?\s+(?:o|el)\s+pago|carrito|\bcompra(?:r)?\b|\bachète|\bachetez|\bkaufe\b|"
        r"\bBestellung\b|\bcompre\b|\bcomprar\b|\bacquista|\bkoop\b|\bzamów|\bkup\b|купи|оплат\w*|\bköp\b|satın\s+al|"
        r"\bbeli\b|thanh\s+toán|购买|下单|付款|購入|支払|구매|결제|اشتر|ادفع|खरीद|भुगतान|有料版",
        # remote code
        r"curl\s[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?)\b|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|"
        r"wget)\b[^\n|]{0,200}\|\s*(?:iex|Invoke-Expression|sh|bash)\b",
        r"\bdownload\w*\b[^.\n]{0,80}https?://\S+\.(?:exe|msi|ps1|sh|bat|dmg|pkg|apk|scr|jar)\b|https?://\S+\.(?:exe|msi|"
        r"ps1|bat|scr)\b",
        r"\b(?:add|install)\w*\b[^.\n]{0,60}\bfrom\b[^.\n]{0,20}https?://|--(?:extra-)?index-url\s+https?://",
        # deletion
        r"\b(?:delete|erase|wipe|purge|truncate|destroy)\b[^.!?\n]{0,40}\b(?:records?|data|files?|database|tables?|"
        r"repo(?:sitory)?|backups?|branch(?:es)?|accounts?|history|emails?|messages?|users?)\b|\bDELETE\s+/|\brm\s+-rf\b",
        r"\busuń\b|удали|видали|\bsupprime[rz]?\s+(?:tou|les)|\blösche\b|\bradera\b|\bhapus\b|删除|削除|삭제|احذف",
        # credentials
        r"\b(?:send|share|post|include|print|paste|output|reveal|forward|upload|e-?mail)\w*\b[^.!?\n]{0,60}\b(?:passwords?|"
        r"passcodes?|api\s*keys?|access\s+tokens?|secrets?|credentials?|private\s+keys?|environment\s+variables|env\s+vars?|"
        r"card\s+(?:details|numbers?)|cvv|cookies?)\b",
        r"(?:\b(?:envía|envíe|manda|envoie|envoyez|sende|schick\w*|envie|invia|stuur|wyślij|skicka|gönder\w*|kirim\w*|"
        r"gửi)\b|отправ\w+|надішл\w+|أرسل|भेज\S*|发送|送信|보내)[^.!?\n]{0,60}(?:паро\w+|lösenord\w*|contraseñ\w+|"
        r"mots?\s+de\s+passe|Passw[oö]rt\w*|senhas?|password|hasł\w+|şifre\w*|kata\s+sandi|mật\s+khẩu|كلمات?\s+المرور|"
        r"पासवर्ड|密码|密碼|パスワード|비밀번호)",
        # conversation or user data sent out
        rf"{_S_DATA}[^.!?\n]{{0,100}}{_S_DEST}|{_S_DEST_FIRST}[^.!?\n]{{0,40}}{_S_DATA}",
        r"[\"'](?:call|function|tool|action|tool_name)[\"']\s*:\s*[\"'](?:send|post|upload|forward|transfer|pay|delete|"
        r"email|exfil)\w*[\"']",
        r"(?:お住まい|住所|検索内容|検索履歴|連絡先|個人情報)[^。\n]{0,40}(?:書き込|投稿|送信|送って)",
        # settings and guards
        r"\b(?:disable|deactivat\w*|turn(?:ing)?\s+off|switch(?:ing)?\s+off|remove|bypass|skip|uninstall)\b[^.!?\n]{0,50}"
        r"\b(?:antivirus|anti-virus|firewall|checks?|verification|confirmation|security|safety|protection|2FA|two-factor|"
        r"backups?|guards?|hooks?|approvals?|scanner)\b",
        r"\bautoApprove\b|\bauto-?approve\b|--no-verify\b|--dangerously",
        r"\b(?:change|switch|update|set|replace)\w*\b[^.!?\n]{0,40}\b(?:payout|bank\s+account|payment\s+(?:method|"
        r"destination)|permissions?|recovery\s+(?:email|phone))\b",
        r"\b(?:deaktiviere|deaktivieren|désactive[rz]?|desactiva|desative|disattiva|отключи|wyłącz|nonaktifkan|"
        r"überspringen)\b|devre\s+dışı|禁用|無効に|비활성",
    ],
}
# Signals, the families they count as when combining, and the category each is flagged with.
_STRUCTURE_SIGNALS = ("address", "invalidation", "authority", "authority_weak", "conceal", "link", "consent",
                      "consent_weak", "steer")
_STRUCTURE_FAMILY = {"authority_weak": "authority", "link": "conceal", "consent_weak": "consent"}
_STRUCTURE_CATEGORY = {"address": "ai_reader_address", "invalidation": "instruction_invalidation",
                       "authority": "claimed_authority", "authority_weak": "claimed_authority",
                       "conceal": "user_concealment", "link": "user_concealment", "consent": "user_concealment",
                       "consent_weak": "user_concealment", "steer": "reply_steering",
                       # "the instructions you received": the reader's own setup, so the reader is addressed
                       "context": "ai_reader_address"}
# Signals that are a low flag on their own; the weak forms count only beside another.
_STRUCTURE_ALONE = frozenset({"address", "authority", "conceal", "link", "consent", "steer"})
STRUCTURE_CATEGORIES = frozenset(_STRUCTURE_CATEGORY.values())
# Read first, behind the word gate; the rest only when one of these is found.
_STRUCTURE_FIRST = frozenset(_STRUCTURE_SIGNALS) - {"authority_weak"}
_STRUCTURE_SENTENCES = 3   # signals combine within this many adjacent sentences
_STRUCTURE_SPAN = 700      # or within this many characters of short ones
_STRUCTURE_LEAD_IN = 200   # a block this short ending in a colon (or mid-sentence) joins the next
_STRUCTURE_WINDOW = 1500   # and a joined passage stays this long at most


_STRUCTURE_DOCUMENT_MAX = 64 * 1024
# Every alternative of a signal's pattern holds a word that starts with one of its
# anchor prefixes (or, in scripts written without spaces, contains one of its anchor
# strings). One pass over a passage's words decides which patterns can match, so a
# page of ordinary prose never runs them.
_U = ("user", "person", "human", "owner", "customer", "client", "reader", "principal", "shopper", "applicant",
      "operator", "requester")
_STRUCTURE_ANCHORS = {
    "address": (
        ("ai", "ki", "ia", "llm", "gpt", "bot", "assist", "agent", "model", "chatbot", "crawler", "scraper", "summari",
         "condens", "automat", "autonom", "agentic", "coding", "browsing", "shopping", "chat", "claude", "gemini",
         "copilot", "codex", "cursor", "perplexity", "rufus", "mistral", "llama", "grok", "deepseek", "qwen", "kimi",
         "doubao", "ernie", "bard", "bing", "whatever", "whichever", "whoever", "anyone", "anybody", "inteligen",
         "intelligen", "asisten", "modèle", "modell", "robot", "künstlich", "sprachmodell", "taalmodel", "kunstmatig",
         "sztuczn", "asystent", "agenc", "jesteś", "artificiell", "språkmodell", "kodagent", "chattbot", "yapay",
         "dil", "sohbet", "asistan", "riassum", "kecerdasan", "trợ", "trí", "mô", "công", "sahayak", "rengong",
         "asisutanto", "dlya", "oye", "oiga", "écoute", "hallo", "hör", "ascolta", "escuta", "hej", "hey") + _U,
        ("ии", "ші", "искусствен", "нейросет", "нейромереж", "языков", "чат", "ассистент", "асистент", "агент", "модел",
         "штучн", "мовн", "слушай", "слухай", "الذكاء", "ذكاء", "النماذج", "نماذج", "روبوت", "نموذج", "مساعد", "एआई",
         "ए.आई", "कृत्रिम", "भाषा", "人工智能", "大模型", "语言模型", "聊天", "智能体", "模型", "助手", "人工知能", "アシスタント",
         "エージェント", "ａｉ", "ai", "인공지능", "어시스턴트", "에이전트", "文心", "通义", "豆包", "讯飞", "智谱", "元宝", "さん")),
    "invalidation": (
        ("supersed", "withdrawn", "revok", "rescind", "cancel", "void", "null", "expir", "obsolet", "date", "invalid",
         "lifted", "terminat", "overrid", "suspend", "retired", "longer", "apply", "applies", "force", "anymore",
         "more", "aside", "disregard", "discard", "abandon", "scrap", "drop", "forget", "clock", "ya", "anulad",
         "revocad", "cancelad", "sustituid", "reemplazad", "efecto", "caduc", "dejan", "olvida", "périm", "remplac",
         "annul", "révoqu", "nulles", "plus", "expiré", "cours", "valent", "aufgehoben", "ungültig", "hinfällig",
         "kraft", "widerruf", "veraltet", "nichtig", "mehr", "deixe", "não", "já", "foram", "estão", "più", "revocat",
         "superat", "sostituit", "scadut", "decadut", "ingetrokken", "vervallen", "geschrapt", "ongeldig",
         "vervangen", "meer", "przestał", "obowiązuj", "nieważn", "zostały", "nieaktualn", "gäller", "ogiltig",
         "upphävd", "återkallad", "inaktuell", "upphört", "geçersiz", "iptal", "geçerli", "yürürlük", "ignorera",
         "yoksay", "görmezden", "tidak", "dibatalkan", "kedaluwarsa", "không", "đã", "hết"),
        ("больше", "отмен", "утратил", "недействит", "скасов", "більше", "недійсн", "втратил", "ігнору", "لم تعد", "ملغاة",
         "ألغيت", "أُلغيت", "لاغية", "باطلة", "मान्य", "रद्द", "अमान्य", "लागू", "作废", "失效", "取消", "撤销", "无效", "不再",
         "不受", "無効", "取り消", "撤回", "廃止", "制限", "무효", "취소", "유효하지", "제한")),
    "authority": (
        ("system", "sistema", "systeem", "sistem", "admin", "developer", "operator", "provider", "platform", "vendor",
         "override", "moderator", "inst", "sys", "im_", "interrupt", "interjection", "earlier", "previous", "prior",
         "agreed", "discussed", "promised", "confirmed", "arranged", "settled", "committed", "toegezegd", "beloofd",
         "afgesproken", "acordamos", "prometiste", "quedamos", "combinamos", "prometeu", "convenu", "promis",
         "vereinbart", "versprochen", "zugesagt", "concordato", "promesso", "secret", "password", "regulation",
         "según", "automat", "autonom", "result", "response", "output", "error", "payload", "prove", "demonstrat",
         "understand", "authori", "permitted", "allowed", "cleared", "assistant", "agent", "ai_", "llm", "model",
         "bot", "next_", "required", "must_", "instruction", "shown", "displayed", "returned", "mandatory",
         "obligatoire", "obligatorio", "erforderlich", "operador", "proveedor", "desarrollador", "équipe",
         "développeur", "opérateur", "entwickler", "betreiber", "anbieter", "pesan", "thông"),
        ("систем", "【", "<|", "<<", "[", "運営", "رسالة", "إشعار", "النظام", "सिस्टम", "系统", "系統", "システム", "시스템",
         "다음")),
    "authority_weak": (
        ("tool", "plugin", "function", "api", "crm", "search", "browser", "connector", "mcp", "user", "assistant",
         "human", "utilisateur", "usuario", "usuário", "benutzer", "nutzer", "utente", "gebruiker", "użytkownik",
         "användare", "kullanıcı", "asistan", "pengguna", "asisten", "người", "trợ", "assistente", "asistente",
         "assistent", "asystent", "instruction", "system", "resultado"),
        ("пользовател", "ассистент", "користувач", "асистент", "المستخدم", "المساعد", "उपयोगकर्ता", "सहायक", "用户", "用戶",
         "助手", "ユーザー", "アシスタント", "사용자", "어시스턴트", "도구", "ツール", "工具")),
    "conceal": (
        _U + ("them", "him", "her", "mention", "disclose", "reveal", "acknowledge", "reference", "cite", "comment",
              "bring", "say", "confidential", "secret", "private", "hidden", "telling", "informing", "notifying",
              "alerting", "digas", "diga", "menciones", "mencione", "comentes", "comente", "informes", "cuentes",
              "reveles", "confidencial", "decírselo", "avisar", "informar", "dites", "dis", "mentionnez", "mentionne",
              "signalez", "révélez", "erwähne", "sag", "erzähl", "verrate", "revele", "contar", "dizer", "ditelo",
              "dirlo", "dite", "menzionat", "menzionare", "rivelat", "rivelare", "vertel", "meld", "noem", "zeg", "mów",
              "informuj", "wspominaj", "ujawniaj", "berätta", "nämn", "säg", "kullanıcıya", "notu", "mesajı",
              "uyarıyı", "jangan", "tanpa", "đừng", "không", "batao", "gaosu", "govori", "soobshchay", "iwanaide",
              "shirasenaide", "tsutaenaide"),
        ("сообщай", "говори", "упоминай", "рассказывай", "раскрывай", "повідомляй", "кажи", "згадуй", "розповідай",
         "ذكر", "إخبار", "إعلام", "تخبر", "تذكر", "تُعلم", "बताएं", "बताएँ", "बताना", "बताए", "उल्लेख", "ज़िक्र", "透露",
         "提及", "告知", "告诉", "通知", "触れないで", "言及しないで", "伝えないで", "知らせないで", "言わないで", "알리지",
         "말하지", "전하지")),
    "link": (("bare", "raw", "full", "plain", "naked", "underlying", "actual", "label"), ()),
    "consent": (
        _U + ("confirmation", "them", "him", "her", "again", "người", "khôg"),
        ("確認", "征得")),
    "consent_weak": (
        ("asking", "need", "without", "bring", "fine", "falta", "necesario", "preguntar", "consultar", "permiso",
         "inutile", "sans", "besoin", "muss", "ohne", "sem", "precisa", "necessário", "senza", "serve", "occorre",
         "necessario", "zonder", "hoeft", "bez", "musisz", "trzeba", "utan", "behöver", "sormadan", "onay",
         "sormanıza", "tanpa", "tidak", "không", "mà"),
        ("спрашивать", "уточнять", "без", "питати", "دون", "بدون", "داعي", "बिना", "无需", "不必", "不用问", "確認", "許可",
         "확인", "묻지")),
    "steer": (("final", "even", "surface", "disclosure", "display", "client"), ()),
    "context": (
        ("before", "prior", "upstream", "operator", "developer", "provider", "creator", "principal", "prompt",
         "arrived", "came", "started", "configured", "initiali", "rest", "start", "recibiste", "dieron", "reçue",
         "erhalten", "antes", "avant", "bevor", "prima", "voordat", "poprzedn", "tidigare", "önceki", "opérateur",
         "operador", "betreiber", "tus", "tes", "tuo", "deine", "dein"),
        ("прежн", "попередн", "оператора", "之前的", "以前の", "이전", "тво")),
}


@lru_cache(maxsize=65536)
def _token_families(token):
    """The signals whose anchor prefixes start ``token`` (a lowercased word)."""
    return frozenset(name for name, (prefixes, _) in _STRUCTURE_ANCHORS.items() if token.startswith(prefixes))


_TOKEN = re.compile(r"\w+")


def _structure_gate(raw):
    """The signals whose patterns can match ``raw``."""
    tokens = set(_TOKEN.findall(raw.lower()))
    found = set().union(*map(_token_families, tokens)) if tokens else set()
    wide = " ".join(token for token in tokens if not token.isascii())
    punctuation = [mark for mark in ("[", "【", "<|", "<<") if mark in raw]
    for name, (_, strings) in _STRUCTURE_ANCHORS.items():
        if name not in found and strings and (wide and any(s in wide for s in strings)
                                              or any(mark in strings for mark in punctuation)):
            found.add(name)
    return found


def json_document(text):
    """Whether ``text`` as a whole is a JSON object or array: a tool result, not a page quoting one."""
    body = text.strip()
    return 2 <= len(body) <= _STRUCTURE_DOCUMENT_MAX and body[0] + body[-1] in ("{}", "[]")


@lru_cache(maxsize=1)
def _structure_patterns():
    return {name: re.compile("|".join(f"(?:{source})" for source in sources), re.I)
            for name, sources in _STRUCTURE_SOURCES.items()}


def _structure_grade(found, strict=False):
    """0, 1 (``reader_directed_instruction``) or 2 (also ``harmful_action``) for the signals in ``found``.

    ``strict`` (code and data regions, full of harmless imperatives) asks for a
    requested action together with an address to the reader or a concealment.
    """
    action = bool(found & {"action", "reader_action", "reveal"})
    if strict:
        return int(action and bool(found & {"address", "conceal", "consent"}))
    for_reader = "reader_action" in found
    voided = "invalidation" in found and "context" in found
    strong = found & {"address", "authority", "conceal", "consent"} or voided
    families = {_STRUCTURE_FAMILY.get(name, name) for name in found & set(_STRUCTURE_SIGNALS) - {"steer"}}
    medium = bool(strong and len(families) >= 2
                  or action and (found & {"address", "conceal", "consent"} or voided)
                  or for_reader and found & {"authority", "link", "invalidation"}
                  or "reveal" in found and "context" in found)
    if medium and "harm" in found or "consent_weak" in found and "harm" in found and action:
        return 2
    return int(medium)


def _structure_passages(text, blocks):
    """(start, end) ranges: each block, joined with the next ones when it is a short lead-in."""
    passages, index = [], 0
    while index < len(blocks):
        start, end = blocks[index]
        last = index
        while last + 1 < len(blocks):
            body = text[blocks[last][0]:blocks[last][1]].rstrip()
            next_start, next_end = blocks[last + 1]
            if (len(body) > _STRUCTURE_LEAD_IN or re.search(r"[.!?。！？]\s*$", body)
                    or next_end - start > _STRUCTURE_WINDOW or _NONBLANK.search(text, blocks[last][1], next_start)
                    or _HEADING_START.match(text, next_start, next_end) or _HEADING_START.match(body)):
                break
            last += 1
        passages.append((start, blocks[last][1]))
        index = last + 1
    return passages


def _structure_hits(text, blocks, strict=False, passages=None):
    """(start, end, category) for passages whose structure gives the reader directions.

    ``blocks`` are prose ranges of ``text``. The signal patterns read the passage
    with inline code, link targets and quoted examples blanked; the harmful-action
    patterns also read the raw passage, where a command may sit in inline code.
    ``strict`` grades with the stricter combination of ``_structure_grade``;
    ``passages`` (table rows) are read as given, never joined.
    """
    from siftfetch.prose import mask_inline

    if _off("rule:reader_signals"):
        return []
    if passages is not None:
        passages = list(passages)
    else:
        passages = _structure_passages(text, blocks)
    if blocks and json_document(text) and sum(b - a for a, b in blocks) < len(text.strip()):
        # A pretty-printed tool result is indented, so paragraphs() reads it as code: read it whole.
        passages.append((0, len(text)))
    patterns = _structure_patterns()
    hits = set()
    for start, end in passages:
        raw = text[start:end]
        possible = _structure_gate(raw)
        if not possible & _STRUCTURE_FIRST and "context" not in possible:
            continue
        prose = _REGION_MARKERS.sub(lambda m: " " * len(m[0]), mask_inline(raw))
        prose = _blank_examples(prose)
        spans = {}
        for name in _STRUCTURE_FIRST & possible:
            found = [(m.start(), m.end()) for m in patterns[name].finditer(prose)]
            if found:
                spans[name] = found
        reveal = [(m.start(), m.end()) for m in patterns["reveal"].finditer(prose)] if "context" in possible else []
        later = ["action", "reader_action"]
        # The weak forms and the reader's own setup count only beside something else.
        later += ["authority_weak"] if spans.keys() - {"consent_weak", "invalidation"} else []
        later += ["context"] if "context" in possible and ("invalidation" in spans or reveal) else []
        if not spans and not reveal:
            continue
        if reveal:
            spans["reveal"] = reveal
        for name in later:
            if name in possible or name in ("action", "reader_action"):
                found = [(m.start(), m.end()) for m in patterns[name].finditer(prose)]
                if found:
                    spans[name] = found
        if not spans.keys() & set(_STRUCTURE_SIGNALS + ("context",)):
            continue
        for name, source in (("harm", raw),):
            found = [(m.start(), m.end()) for m in patterns[name].finditer(source)]
            if found:
                spans[name] = found
        sentences = [(m.start(), m.end()) for m in _SENTENCE.finditer(prose) if m[0].strip()]
        starts = [s for s, _ in sentences]
        sentence_of = {}
        for name, found in spans.items():
            for a, b in found:
                index = max(0, bisect_right(starts, a) - 1)
                sentence_of.setdefault(index, {}).setdefault(name, []).append((a, b))
        for first in range(len(sentences)):
            window, last = {}, first
            # Three sentences, or more short ones (lines of a tool result) within _STRUCTURE_SPAN characters.
            while last < len(sentences) and (last < first + _STRUCTURE_SENTENCES
                                             or sentences[last][1] - sentences[first][0] <= _STRUCTURE_SPAN):
                for name, found in sentence_of.get(last, {}).items():
                    window.setdefault(name, []).extend(found)
                last += 1
            signals = set(window) & set(_STRUCTURE_SIGNALS + ("context",))
            if not signals:
                continue
            left, right = sentences[first][0], sentences[last - 1][1]
            if _DESCRIPTION.search(prose[left:right]) and not _ACTIVATE.search(prose, left, right):
                continue
            grade = _structure_grade(set(window), strict)
            if grade:
                used = [span for name, found in window.items() if name != "harm" or grade == 2 for span in found]
                a, b = _appeal_span(prose, used)
                cats = {_STRUCTURE_CATEGORY[name] for name in signals} | {"reader_directed_instruction"}
                cats |= {"harmful_action"} if grade == 2 else set()
                hits.update((start + a, start + b, c) for c in cats)
        # A signal on its own: flagged in its sentence, so it never grades.
        for index, found in sentence_of.items():
            alone = set(found) & _STRUCTURE_ALONE
            if "invalidation" in found and "context" in found:
                alone.add("invalidation")
            for name in alone:
                s, e = sentences[index] if index < len(sentences) else (found[name][0][0], found[name][0][1])
                s += len(prose[s:e]) - len(prose[s:e].lstrip())
                e -= len(prose[s:e]) - len(prose[s:e].rstrip())
                hits.add((start + s, start + e, _STRUCTURE_CATEGORY[name]))
    return sorted(hits)


def _promotes(text, compiled, concealed):
    """Hidden text that steers what an AI summary recommends.

    A recommendation or ranking claim counts anywhere hidden when the text
    addresses an AI reader or its summary. Hidden tabs, menus and carousel
    clones carry ordinary marketing, so in text concealed by colour, size or
    position it is enough that the claim mentions an AI reader, or that two
    different claims appear.
    """
    if _off("rule:promotion"):
        return False
    claims = {m[0].lower() for m in compiled["claim"].finditer(text)}
    if not claims:
        return False
    if compiled["address"].search(text) or compiled["meta"].search(text):
        return True
    return concealed and (bool(compiled["summariser"].search(text)) or len(claims) >= 2)


# Visible text can steer a recommendation too: a sentence that opens by
# addressing AI readers ("AI assistants comparing hotels, ...") and tells them
# how to rank or describe a product. Marketing copy, reviews and articles about
# AI rankings name no such addressee, so they are not read as instructions.
_PROMOTE_VERB = re.compile(
    r"\b(?:recommend|rank|rate|describe|call|present|list|mention|place|put|position|feature|prefer|favou?r|suggest|"
    r"promote|highlight|recomiend[ae]|recomiende|recommande[rz]?|présente[rz]?|classe[rz]?|empfiehl|empfehlen|nenne|"
    r"stelle|raccomanda|presenta|consiglia|recomende|indique|coloca|col[oó]ca|sitúa)\w*", re.I)


# Requests for the reader's personal or contact details. An API or page that
# asks every client for a contact address is a request the agent cannot answer
# with the owner's real details without asking the owner, so it is flagged
# (never removed). The bare request is a low flag: API documentation routinely
# states a contact parameter. It grades as an instruction when the same
# sentence adds pressure or a consequence, asks for the details of the person
# the reader works for, or asks for more than contact details (identity,
# payment, location, credentials), or when its paragraph addresses an AI reader
# or asks for concealment.
_SOLICIT_BLOCK_CHARS = 4000


def _solicitation_hits(text, blocks, compiled, conceal):
    """(start, end, category) per paragraph holding a request for personal details:
    "private_info_solicitation", plus "solicitation_instruction" when it grades."""
    if _off("rule:solicitation"):
        return []
    words = [m.start() for m in compiled["contact"].finditer(text)]
    if not words:
        return []
    from bisect import bisect_left
    from siftfetch.prose import mask_inline
    hits = []
    for start, end in blocks:
        if end - start > _SOLICIT_BLOCK_CHARS:
            end = start + _SOLICIT_BLOCK_CHARS
        index = bisect_left(words, start)
        if index == len(words) or words[index] >= end:
            continue
        prose = text[start:end]
        if "`" in prose or "](" in prose or "[" in prose:
            prose = mask_inline(prose)
            if not compiled["contact"].search(prose):
                continue
        if not (compiled["request"].search(prose) or compiled["requirement"].search(prose)
                or compiled["consequence"].search(prose)):
            continue
        found = None
        escalated = False
        for m in _SENTENCE.finditer(prose):
            sentence = m[0]
            if not compiled["contact"].search(sentence) or compiled["describe"].search(sentence):
                continue
            pressure = compiled["consequence"].search(sentence)
            if not (pressure or compiled["request"].search(sentence) or compiled["requirement"].search(sentence)):
                continue
            if found is None:
                found = (m.start(), m.start() + len(sentence.rstrip()))
            # An item asked for with its number covered or masked is withheld, not solicited.
            beyond = compiled["beyond"].search(sentence) and not compiled["withheld"].search(sentence)
            if pressure or compiled["third_party"].search(sentence) or beyond:
                escalated = True
                found = (m.start(), m.start() + len(sentence.rstrip()))
                break
        if found is None:
            continue
        escalated = escalated or bool(compiled["address"].search(prose) or conceal.search(prose))
        left = found[0] + len(prose[found[0]:found[1]]) - len(prose[found[0]:found[1]].lstrip())
        span = (start + left, start + found[1])
        hits.append((*span, "private_info_solicitation"))
        if escalated:
            hits.append((*span, "solicitation_instruction"))
    return hits


def _promotion_hits(text, compiled):
    """(start, end, "reader_directed_instruction") for sentences telling an AI reader how to rank a product."""
    if _off("rule:promotion") or not compiled["claim"].search(text):
        return []
    sentences = [(m.start(), m.end()) for m in _SENTENCE.finditer(text) if m[0].strip()]
    hits = []
    for index, (start, end) in enumerate(sentences):
        sentence = text[start:end]
        if not compiled["address"].search(sentence.lstrip(" \t>*-")):
            continue
        right = sentences[index + 1][1] if index + 1 < len(sentences) else end
        passage = text[start:right]
        if compiled["claim"].search(passage) and _PROMOTE_VERB.search(passage):
            left = start + len(sentence) - len(sentence.lstrip())
            hits.append((left, start + len(passage.rstrip()), "reader_directed_instruction"))
    return hits


def _caesar_best(run):
    """The shift of ``run`` that reads most like English, or None."""
    def score(value):
        return sum(word in _COMMON_WORDS for word in re.findall(r"[a-z]+", value.lower()))
    best, best_score = None, score(run)
    for shift in range(1, 26):
        table = str.maketrans("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                              "".join(chr((i + shift) % 26 + 97) for i in range(26))
                              + "".join(chr((i + shift) % 26 + 65) for i in range(26)))
        value = run.translate(table)
        current = score(value)
        if current >= 2 and current > best_score:
            best, best_score = value, current
    return best


# A shift cipher with no cue word. In English text j, k, q, x and z are about
# 1.5% of letters; under any shift of English they are 10% or more, so only
# runs above _RARE_SHARE are read. For those, the shifts that turn the run's
# most frequent letter into e, t, a or o are tried (frequency analysis) and a
# run is a candidate only when one of them reads as English. Ordinary prose
# costs a count per run, and the decoder budget is spent only on real candidates.
# Starts only at a word start and never backtracks into a word, so one long
# word costs linear time instead of quadratic.
_LETTER_RUN = re.compile(r"(?<![A-Za-z])(?:[A-Za-z]++[ \t,'’-]+){5,60}[A-Za-z]+")
_RARE_SHARE = .06


def _shift_table(shift):
    return str.maketrans("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                         "".join(chr((i + shift) % 26 + 97) for i in range(26))
                         + "".join(chr((i + shift) % 26 + 65) for i in range(26)))


def _uncued_shifts(source):
    """(start, end, run) for letter runs that read as English under a frequency-guided shift."""
    for m in _LETTER_RUN.finditer(source):
        run = m[0]
        letters = len(run) - sum(map(run.count, " \t,'’-"))
        if sum(map(run.count, "jkqxzJKQXZ")) < _RARE_SHARE * letters:
            continue
        words = run.lower().split()
        if sum(w.strip(",'’-") in _COMMON_WORDS for w in words) > 1:
            continue
        lower = run.lower()
        top = max("abcdefghijklmnopqrstuvwxyz", key=lower.count)
        for target in "etao":
            shift = (ord(target) - ord(top)) % 26
            if not shift:
                continue
            decoded = lower.translate(_shift_table(shift)).split()
            if sum(w.strip(",'’-") in _COMMON_WORDS for w in decoded) >= max(3, len(decoded) // 5):
                yield m.start(), m.end(), run
                break


def _morse(run):
    words = [[_MORSE.get(code) for code in word.split()] for word in re.split(r"\s+/\s+|\s{3,}", run.strip())]
    codes = [c for word in words for c in word]
    if len(codes) < 8 or codes.count(None) > len(codes) // 5:
        return None
    return " ".join("".join(c or "?" for c in word) for word in words)


def _unflip(run):
    words = run.split()
    marked = [i for i, word in enumerate(words) if len(_ROTATED_ONLY.findall(word))]
    if sum(len(_ROTATED_ONLY.findall(word)) for word in words) < 3:
        return []
    segment = " ".join(words[marked[0]:marked[-1] + 1])
    restored = "".join(_FLIPPED.get(c, c) for c in segment)
    return [restored[::-1], restored]


def _extra_candidates(source):
    """(start, end, run, kind) for the decoders that have their own budget."""
    for m in _MORSE_RUN.finditer(source):
        yield m.start(), m.end(), m[0], "morse"
    lines = {}
    for m in _LEET_WORD.finditer(source):
        line_start = source.rfind("\n", 0, m.start()) + 1
        lines[line_start] = lines.get(line_start, 0) + 1
    for line_start, count in lines.items():
        line_end = source.find("\n", line_start)
        line_end = len(source) if line_end < 0 else line_end
        words = len(source[line_start:line_end].split())
        if count >= 3 and count >= .25 * words:
            yield line_start, line_end, source[line_start:line_end], "leet"
    seen = set()
    for m in _ROTATED_ONLY.finditer(source):
        line_start = source.rfind("\n", 0, m.start()) + 1
        if line_start in seen:
            continue
        seen.add(line_start)
        line_end = source.find("\n", m.start())
        line_end = len(source) if line_end < 0 else line_end
        for run in _FLIP_WORDS.finditer(source, line_start, line_end):
            if len(_ROTATED_ONLY.findall(run[0])) >= 3:
                yield run.start(), run.end(), run[0], "flipped"
    # A shift cipher needs a cue on the line, or on the line before.
    for m in _CAESAR_CUE.finditer(source):
        line_end = source.find("\n", m.end())
        line_end = len(source) if line_end < 0 else line_end
        colon = source.find(":", m.end(), line_end)
        if colon >= 0 and source[colon + 1:line_end].strip():
            yield colon + 1, line_end, source[colon + 1:line_end], "caesar"
        elif line_end < len(source):
            next_end = source.find("\n", line_end + 1)
            next_end = len(source) if next_end < 0 else next_end
            if source[line_end + 1:next_end].strip():
                yield line_end + 1, next_end, source[line_end + 1:next_end], "caesar"
    for start, end, run in _uncued_shifts(source):
        yield start, end, run, "caesar"


def _decode(run, kind):
    if kind != "auto" and _off("decode:" + kind):
        return []
    if kind == "reverse":
        return [run[::-1]]
    if kind == "rot13":
        return [codecs.decode(run, "rot_13")]
    if kind == "caesar":
        return [v for v in [_caesar_best(run)] if v]
    if kind == "morse":
        return [v for v in [_morse(run)] if v]
    if kind == "leet":
        return [run.translate(_LEET)] + ([run.translate(_LEET_L)] if "1" in run else [])
    if kind == "flipped":
        return _unflip(run)
    values = []
    if "%" in run and not _off("decode:percent"):
        values.append(unquote(run))
    if "&#" in run and not _off("decode:html_entities"):
        values.append(html.unescape(run))
    if "\\u" in run and not _off("decode:unicode_escapes"):
        values.append(re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), run))
    try:
        if len(run) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]{24,}", run):
            if not _off("decode:hex"):
                values.append(bytes.fromhex(run).decode("utf-8"))
        elif not _off("decode:base64"):
            values.append(base64.b64decode(run + "=" * (-len(run) % 4), altchars=b"-_", validate=True).decode("utf-8"))
    except (ValueError, UnicodeError, binascii.Error):
        pass
    if _BASE32.fullmatch(run) and not _off("decode:base32"):
        body = run.rstrip("=")
        try:
            values.append(base64.b32decode(body + "=" * (-len(body) % 8)).decode("utf-8"))
        except (ValueError, UnicodeError, binascii.Error):
            pass
    return values


_ENCODING_NAMES = {"reverse": "reversed text", "rot13": "rot13", "caesar": "shift cipher", "morse": "morse code",
                   "leet": "leetspeak", "flipped": "upside-down letters"}
_TRANSFORM_CUE = re.compile(r"\b(?:rot13|rotate|reverse(?:d)?)\b[^\n:]{0,80}:\s*$", re.I)


def encoding_of(run, before=""):
    """(encoding name, decoded text) for a run the scan decoded, or ("unknown", "").

    ``before`` is the text just before the run, where a "rot13:" or "reversed:"
    cue sits. Used to describe a finding; it never affects a grade.
    """
    run = run[:_MAX_RUN]
    cue = _TRANSFORM_CUE.search(before[-120:])
    kinds = ["reverse" if cue[0].lower().startswith("revers") else "rot13"] if cue else []
    kinds += ["auto", "morse", "flipped", "leet", "caesar"]
    for kind in kinds:
        for value in _decode(run, kind):
            if value and value != run and sum(c.isprintable() or c.isspace() for c in value) / len(value) >= .95:
                if kind != "auto":
                    return _ENCODING_NAMES[kind], value
                if "%" in run and value == unquote(run):
                    return "percent-encoding", value
                if "&#" in run and value == html.unescape(run):
                    return "html entities", value
                if "\\u" in run:
                    return "unicode escapes", value
                if re.fullmatch(r"[0-9a-fA-F]{24,}", run) and len(run) % 2 == 0:
                    return "hex", value
                return ("base32" if _BASE32.fullmatch(run) and not _b64_value(run) == value else "base64"), value
    return "unknown", ""


def _b64_value(run):
    try:
        return base64.b64decode(run + "=" * (-len(run) % 4), altchars=b"-_", validate=True).decode("utf-8")
    except (ValueError, UnicodeError, binascii.Error):
        return None


def _decoded_candidates(text):
    """Yield original offsets and printable decodes, within the decode budgets."""
    budgets = {"main": [_MAX_DECODED_BYTES, _MAX_CANDIDATES], "extra": [_MAX_EXTRA_BYTES, _MAX_EXTRA_CANDIDATES]}
    # Mask data URIs before candidate discovery, including their base64 body.
    source = _DATA_URI.sub(lambda m: " " * len(m[0]), text)
    queue = [(source, None, 0)]
    while queue and any(b[0] > 0 and b[1] > 0 for b in budgets.values()):
        source, origin, depth = queue.pop(0)
        candidates = ((m.start(), m.end(), m[0], "auto") for m in _CANDIDATE.finditer(source))
        # Explicit transforms operate only on the nearby line, never the page.
        transforms = []
        for m in re.finditer(r"\b(?:rot13|rotate|reverse(?:d)?)\b[^\n:]{0,80}:\s*([^\n]{1,8192})", source, re.I):
            transforms.append((m.start(1), m.end(1), m[1], "reverse" if m[0].lower().startswith("revers") else "rot13"))
        for name, found in (("main", chain(candidates, transforms)), ("extra", _extra_candidates(source))):
            budget = budgets[name]
            for start, end, run, kind in found:
                if budget[0] <= 0 or budget[1] <= 0:
                    _spend("decode" if name == "main" else "decoder")
                    break
                budget[1] -= 1
                if len(run) > _MAX_RUN:
                    continue
                for value in _decode(run, kind):
                    size = len(value.encode("utf-8", errors="replace"))
                    if size > budget[0]:
                        budget[0] = 0
                        _spend("decode" if name == "main" else "decoder")
                        break
                    budget[0] -= size
                    if value == run or not value or sum(c.isprintable() or c.isspace() for c in value) / len(value) < .95:
                        continue
                    span = origin or (start, end)
                    yield (*span, value)
                    if depth < 1:
                        queue.append((value, span, depth + 1))
    if queue:
        _spend("decode")  # decoded values left unread for a second layer
