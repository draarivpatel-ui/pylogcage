"""Detection views: a text as a reader sees it, with the way back to the original.

Terminal codes and invisible characters can stand in front of a secret or
inside it. The detectors read views without them. Each character of a view
knows its place in the original text, so a match is replaced there, together
with the codes inside it, and everything around it stays.
"""
from __future__ import annotations

import re
from typing import List, NamedTuple, Pattern, Sequence, Tuple

from .sanitizer import (
    is_sequence_start_c1,
    is_unsafe_control_or_format_char,
    scan_escape_sequence,
    scan_c1_sequence,
)

# A damaged code can be read in more than one way, so a reading says how much of it goes.
WHOLE = 0  # up to where strip_terminal_sequences ends it, even if that is far into the text
PARAMETERS = 1  # its start and its numbers
START = 2  # its start only

# Values in ``ends`` for a space that is in the view but not in the text.
START_HINT = -1
END_HINT = -2


class View(NamedTuple):
    """A text and, for each character, where it starts and ends in the original."""

    text: str
    starts: Sequence[int]
    ends: Sequence[int]
    marks: Sequence[Tuple[int, bool]]
    removed: bool


# Codes that programs write to colour text, clear a line or move the cursor.
_STYLE_CODE_RE = re.compile(r"[?<=>]?[0-9]{0,4}(?:[;:][0-9]{0,4}){0,31}[mKJHGhl]")
# The number in front of the content of a title (0;) or a link (8;;).
_STRING_PARAMETER_RE = re.compile(r"[0-9]{1,4};{1,2}")
# Digits and semicolons, a sign such as ? at the start, and a colon between digits. Another sign belongs to the text.
_PARAMETER_RE = re.compile(r"[<-?]?(?:[0-9;]|:(?=[0-9]))*")
# Colour codes after a log system has dropped the escape character, or shows it as ^[.
_BARE_STYLE_CODE_RE = re.compile("(?:\\^\\[|\u241b)?" + r"\[[0-9]{1,3}(?:;[0-9]{1,3}){0,15}[mK]")
# Characters written as text, for example \n or \u001b in a JSON string.
_ESCAPE_TEXT_RE = re.compile(
    r"\\+(?:U([0-9A-Fa-f]{8})|u\{0{0,8}([0-9A-Fa-f]{1,6})\}|u([0-9A-Fa-f]{4})|x([0-9A-Fa-f]{2})|(033|[eE](?=\[))|[abfnrtv0])"
)
_PERCENT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_ENCODED_TEXT_RE = re.compile(r"%3[ad]|%20", re.IGNORECASE)
_NAMED_TEXT_RE = re.compile(r"%40|token|secret|passw|pwd|key|session|ssn|card|cookie|authorization|bearer|basic", re.IGNORECASE)
_DECODED_SCAN_RE = re.compile(r"%(?:[2-6][0-9A-Fa-f]|7[0-9A-Ea-e]|0[9AaDd])|[\x00-\x20&<>\"+]")
_BACKSLASHES_RE = re.compile(r"\\+")
_SPECIAL_RE = re.compile(r"[^\t\n\r\x20-\x24\x26-\x5a\x5d\x5f-\x7e]")
_VIEW_NEEDED_RE = re.compile(r"[^\t\n\r\x20-\x24\x26-\x5b\x5d-\x7e]|\[[0-9]{1,3}[;mK]")
_WORD_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_DIGITS = frozenset("0123456789")
_LINE_BREAKS = "\x85\u2028\u2029"
_VALUE_END_RE = re.compile(r"[\x00-\x20,;&\"']")
_FIXED_LENGTH_TOKENS = (
    (20, re.compile(r"(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\Z")),
    (39, re.compile(r"AIza[A-Za-z0-9_-]{35}\Z")),
)


def view_needed(text: str) -> bool:
    """Return whether a view of text can differ from text."""
    return _VIEW_NEEDED_RE.search(text) is not None


def _string_terminator_re(allow_bel: bool) -> Pattern[str]:
    return re.compile("\x9c|\x1b\\\\" + ("|\x07" if allow_bel else ""))


_TERMINATORS = {True: _string_terminator_re(True), False: _string_terminator_re(False)}


class _Builder:
    def __init__(self, text: str, reading: int) -> None:
        self.text = text
        self.reading = reading
        self.index = 0
        self.size = 0
        self.chunks = []  # type: List[str]
        self.starts = []  # type: List[int]
        self.ends = []  # type: List[int]
        self.marks = []  # type: List[Tuple[int, bool]]
        self.removed = False
        self.code_start = -1
        self.payload_end = -1
        self.next_terminator = {}  # type: dict

    def keep(self, end: int, shown: str = "") -> None:
        """Copy text up to end, or show other characters of the same length there."""
        start = self.index
        if end <= start:
            return
        self.chunks.append(shown or self.text[start:end])
        self.starts.extend(range(start, end))
        self.ends.extend(range(start + 1, end + 1))
        if self.code_start >= 0:
            self.starts[self.size] = self.code_start
            self.code_start = -1
        self.size += end - start
        self.index = end

    def mark(self, is_cut: bool) -> None:
        if self.marks and self.marks[-1][0] == self.size:
            is_cut = is_cut or self.marks.pop()[1]
        self.marks.append((self.size, is_cut))

    def drop(self, end: int) -> None:
        self.removed = True
        self.index = end
        self.mark(True)

    def drop_start(self, body_start: int, parameter_end: int) -> None:
        """Drop only the start of a code, and its parameters if this reading says so.

        A match right behind it also replaces the start, so no half code is left over.
        """
        start = self.index
        self.drop(parameter_end if self.reading == PARAMETERS else body_start)
        self.code_start = start
        if self.index < parameter_end:
            self.keep(parameter_end)
            self.mark(True)
            self.code_start = start
        following = self.text[self.index:self.index + 1]
        if following in _WORD_CHARACTERS and following not in "_-":
            self.keep(self.index + 1)
            self.mark(True)

    def separate(self) -> None:
        self.chunks.append(" ")
        self.starts.append(self.index)
        self.ends.append(END_HINT)
        self.size += 1

    def drop_string_start(self, body_start: int, allow_bel: bool) -> None:
        """Read the content of a link or title apart from the text around it.

        If the code never ends, its content is read as part of the text.
        """
        end = self.next_terminator.get(allow_bel, 0)
        if 0 <= end <= body_start:
            match = _TERMINATORS[allow_bel].search(self.text, body_start)
            end = match.end() if match else -1
            self.next_terminator[allow_bel] = end
        if end < 0:
            parameters = _STRING_PARAMETER_RE.match(self.text, body_start)
            self.drop_start(body_start, parameters.end() if parameters else body_start)
            return
        self.separate()
        self.drop(body_start)
        self.payload_end = max(self.payload_end, end)

    def drop_code(self, body_start: int) -> None:
        style = _STYLE_CODE_RE.match(self.text, body_start)
        if style:
            self.drop(style.end())
        else:
            self.drop_start(body_start, _PARAMETER_RE.match(self.text, body_start).end())

    def escape(self) -> None:
        text, index = self.text, self.index
        following = text[index + 1:index + 2]
        if self.reading == WHOLE:
            self.drop(scan_escape_sequence(text, index))
        elif following == "[":
            self.drop_code(index + 2)
        elif following == "\\":
            self.drop(index + 2)
        elif text[index + 1:index + 3] in ("(B", "(0"):
            self.drop(index + 3)
        elif following and following in "]PX^_":
            self.drop_string_start(index + 2, following == "]")
        elif following == "(":
            self.drop_start(index + 2, index + 2)
        else:
            self.drop_start(index + 1, index + 1)

    def backslash(self) -> None:
        text = self.text
        match = _ESCAPE_TEXT_RE.match(text, self.index)
        if match is None:
            self.keep(_BACKSLASHES_RE.match(text, self.index).end())
            return
        end = match.end()
        digits = match.group(1) or match.group(2) or match.group(3) or match.group(4)
        cp = 0x1B if match.group(5) else int(digits, 16) if digits else 0x0A
        if cp == 0x9B:
            self.drop_code(end)
        elif cp == 0x1B and text.startswith("[", end):
            self.drop_code(end + 1)
        elif cp == 0x1B and text.startswith("(B", end):
            self.drop(end + 2)
        elif cp <= 0x10FFFF and is_unsafe_control_or_format_char(chr(cp)) and chr(cp) not in "\t\n\r" + _LINE_BREAKS:
            self.drop(end)
        else:
            self.keep(end)
            self.mark(False)

    def build(self) -> View:
        text = self.text
        length = len(text)
        while self.index < length:
            index = self.index
            if 0 <= self.payload_end <= index:
                self.separate()
                self.payload_end = -1
            special = _SPECIAL_RE.search(text, index)
            stop = special.start() if special else length
            if self.payload_end > index:
                stop = min(stop, self.payload_end)
            if stop > index:
                self.keep(stop)
                continue
            ch = text[index]
            cp = ord(ch)
            if ch == "\x1b":
                self.escape()
            elif is_sequence_start_c1(cp):
                if self.reading == WHOLE:
                    self.drop(scan_c1_sequence(text, index))
                elif cp == 0x9B:
                    self.drop_code(index + 1)
                else:
                    self.drop_string_start(index + 1, cp == 0x9D)
            elif ch == "\\":
                self.backslash()
            elif ch == "%":
                match = _PERCENT_RE.match(text, index)
                self.keep(index + 3 if match else index + 1)
                if match:
                    self.mark(False)
            elif ch in "[^\u241b":
                match = _BARE_STYLE_CODE_RE.match(text, index)
                if match:
                    self.drop(match.end())
                else:
                    self.keep(index + 1)
            elif ch in _LINE_BREAKS:
                self.keep(index + 1, "\n")
            elif is_unsafe_control_or_format_char(ch):
                self.drop(index + 1)
            else:
                self.keep(index + 1)
        return View("".join(self.chunks), self.starts, self.ends, self.marks, self.removed)


def build_view(text: str, reading: int = WHOLE) -> View:
    """Build a view of text without codes and invisible characters. Line breaks and tabs stay."""
    return _Builder(text, reading).build()


def has_encoded_text(text: str) -> bool:
    """Return whether text is percent-encoded and can hold a secret with a name."""
    return _ENCODED_TEXT_RE.search(text) is not None and _NAMED_TEXT_RE.search(text) is not None


def build_decoded_view(text: str) -> View:
    """Build a view of percent-encoded text, for example an address inside another one.

    A character that ends an encoded value is shown as a line break, so a match
    cannot go on into the text around it.
    """
    chunks = []  # type: List[str]
    starts = []  # type: List[int]
    ends = []  # type: List[int]
    cursor = 0
    for match in _DECODED_SCAN_RE.finditer(text):
        index = match.start()
        chunks.append(text[cursor:index])
        starts.extend(range(cursor, index + 1))
        ends.extend(range(cursor + 1, index + 1))
        cursor = match.end()
        ends.append(cursor)
        found = match.group(0)
        chunks.append(chr(int(found[1:], 16)) if len(found) == 3 else " " if found == "+" else "\n")
    chunks.append(text[cursor:])
    starts.extend(range(cursor, len(text)))
    ends.extend(range(cursor + 1, len(text) + 1))
    return View("".join(chunks), starts, ends, (), False)


def add_boundary_hints(view: View, secret_start: Pattern[str], hint_digits: bool) -> View:
    """Mark where a removed code, or a written line break, also ends a word.

    In ``\\npassword=...`` the view gets a space where a secret starts right after
    the break. A match that ends at such a space goes on to the end of the word,
    because the code could also have been inside one longer secret.
    """
    text = view.text
    hints = []  # type: List[Tuple[int, int]]
    for at, is_cut in view.marks:
        if at == 0 or at >= len(text) or text[at - 1] not in _WORD_CHARACTERS or text[at] not in _WORD_CHARACTERS:
            continue
        if secret_start.match(text, at) or (hint_digits and text[at] in _DIGITS and text[at - 1] not in _DIGITS):
            hints.append((at, START_HINT))
        elif is_cut and any(at >= size and shape.match(text[at - size:at]) for size, shape in _FIXED_LENGTH_TOKENS):
            hints.append((at, END_HINT))
    if not hints:
        return view

    word_ends = []  # type: List[int]
    word_end = -1
    for at, _kind in hints:
        if word_end < at:
            match = _VALUE_END_RE.search(text, at)
            word_end = match.start() if match else len(text)
        word_ends.append(word_end)

    chunks = []  # type: List[str]
    starts = []  # type: List[int]
    ends = []  # type: List[int]
    cursor = 0
    for (at, kind), word_end in zip(hints, word_ends):
        chunks.extend((text[cursor:at], " "))
        starts.extend(view.starts[cursor:at])
        ends.extend(view.ends[cursor:at])
        starts.append(view.ends[word_end - 1])
        ends.append(kind)
        cursor = at
    chunks.append(text[cursor:])
    starts.extend(view.starts[cursor:])
    ends.extend(view.ends[cursor:])
    return View("".join(chunks), starts, ends, (), view.removed)


def original_span(view: View, start: int, end: int) -> Tuple[int, int]:
    """Map a half-open span of a view back to the original text."""
    first, last = start, end - 1
    while first < last and view.ends[first] < 0:
        first += 1
    while last > first and view.ends[last] < 0:
        last -= 1
    original_end = view.ends[last]
    if last + 1 < len(view.ends) and view.ends[last + 1] == START_HINT:
        original_end = max(original_end, view.starts[last + 1])
    return view.starts[first], original_end
