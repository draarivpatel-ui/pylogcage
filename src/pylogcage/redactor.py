"""Secret and optional PII redaction with control-obfuscation resistance."""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .errors import LogCageInputError, invalid_options
from .sanitizer import (
    DEFAULT_REPLACEMENT,
    is_unsafe_control_or_format_char,
    terminal_free_positions,
    validate_marker,
)
from .views import (
    PARAMETERS,
    START,
    WHOLE,
    View,
    add_boundary_hints,
    build_decoded_view,
    build_view,
    has_encoded_text,
    original_span,
    view_needed,
)

MAX_EXTRA_SECRETS = 64
MAX_EXTRA_SECRET_LENGTH = 4096

Span = Tuple[int, int, str]


@dataclass(frozen=True)
class PIIFlags:
    email: bool = False
    luhn_card: bool = False
    ssn: bool = False
    ipv4: bool = False


@dataclass(frozen=True)
class SecretValue:
    text: str
    data: bytes


def validate_replacement(value: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 128:
        raise invalid_options("replacement must be a string of 1 to 128 characters", "replacement")
    for ch in value:
        if is_unsafe_control_or_format_char(ch):
            raise invalid_options("replacement contains an unsafe control or format character", "replacement")
    return value


def normalize_pii(redact_pii: bool = False, pii: Optional[Dict[str, bool]] = None) -> PIIFlags:
    if not isinstance(redact_pii, bool):
        raise invalid_options("redact_pii must be a boolean", "redact_pii")
    values = {
        "email": redact_pii,
        "luhn_card": redact_pii,
        "ssn": redact_pii,
        "ipv4": redact_pii,
    }
    if pii is not None:
        if not isinstance(pii, dict):
            raise invalid_options("pii must be a dict", "pii")
        for key, value in pii.items():
            if key not in values:
                raise invalid_options("pii contains an unknown key", "pii")
            if not isinstance(value, bool):
                raise invalid_options("pii values must be booleans", "pii")
            values[key] = value
    return PIIFlags(values["email"], values["luhn_card"], values["ssn"], values["ipv4"])


def _secret_to_value(secret: object) -> SecretValue:
    if isinstance(secret, str):
        if not 1 <= len(secret) <= MAX_EXTRA_SECRET_LENGTH:
            raise invalid_options("extra_secrets entries must be non-empty strings within the length limit", "extra_secrets")
        data = secret.encode("utf-8", "surrogatepass")
        return SecretValue(secret, data)
    if isinstance(secret, (bytes, bytearray)):
        data = bytes(secret)
        if not 1 <= len(data) <= MAX_EXTRA_SECRET_LENGTH:
            raise invalid_options("extra_secrets byte entries must be non-empty within the length limit", "extra_secrets")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("latin-1")
        return SecretValue(text, data)
    raise invalid_options("extra_secrets entries must be str, bytes, or bytearray", "extra_secrets")


def normalize_extra_secrets(extra_secrets: Optional[Iterable[object]]) -> Tuple[SecretValue, ...]:
    if extra_secrets is None:
        return ()
    if isinstance(extra_secrets, (str, bytes, bytearray)):
        raise invalid_options("extra_secrets must be an iterable of secrets, not one scalar secret", "extra_secrets")
    try:
        values = list(extra_secrets)
    except TypeError:
        raise invalid_options("extra_secrets must be an iterable", "extra_secrets")
    if len(values) > MAX_EXTRA_SECRETS:
        raise invalid_options("extra_secrets exceeds the count limit", "extra_secrets")
    return tuple(_secret_to_value(item) for item in values)


def _is_ascii_alpha(cp: int) -> bool:
    return 65 <= cp <= 90 or 97 <= cp <= 122


def _is_ascii_digit(cp: int) -> bool:
    return 48 <= cp <= 57


def _is_ascii_alnum(cp: int) -> bool:
    return _is_ascii_alpha(cp) or _is_ascii_digit(cp)


def _ascii_lower(ch: str) -> str:
    cp = ord(ch)
    if 65 <= cp <= 90:
        return chr(cp + 32)
    return ch


def _starts_case_insensitive(text: str, index: int, needle: str) -> bool:
    if index + len(needle) > len(text):
        return False
    for pos, ch in enumerate(needle):
        if _ascii_lower(text[index + pos]) != _ascii_lower(ch):
            return False
    return True


def _word_boundary_before(text: str, index: int) -> bool:
    if index <= 0:
        return True
    cp = ord(text[index - 1])
    return not _is_ascii_alnum(cp) and cp != 95


def _merge_overlapping_spans(spans: Iterable[Span]) -> List[Span]:
    ordered = sorted((span for span in spans if span[0] < span[1]), key=lambda item: (item[0], item[1]))
    merged = []  # type: List[Span]
    for start, end, kind in ordered:
        if not merged or start > merged[-1][1]:
            merged.append((start, end, kind))
        else:
            old_start, old_end, old_kind = merged[-1]
            merged[-1] = (old_start, max(old_end, end), old_kind)
    return merged


def _apply_spans(text: str, spans: Sequence[Span], replacement: str, positions: Sequence[int]) -> str:
    """Return the characters of text at positions, with the replacement for every span.

    A span without any of these positions is inside a removed code and gets no
    replacement. ``positions`` comes from the original text, so a replacement
    cannot turn a rest of a code into another one, or bring back what it hid.
    """
    out = []  # type: List[str]
    cursor = 0
    count = len(positions)
    for start, end, _kind in _merge_overlapping_spans(spans):
        while cursor < count and positions[cursor] < start:
            out.append(text[positions[cursor]])
            cursor += 1
        if cursor < count and positions[cursor] < end:
            out.append(replacement)
            while cursor < count and positions[cursor] < end:
                cursor += 1
    out.extend(text[index] for index in positions[cursor:])
    return "".join(out)


def _plain_view(text: str, positions: Sequence[int], line_break: str = "\n", other: str = "") -> View:
    """Build a view of the characters at positions.

    ``line_break`` is shown for line breaks, or a space for them and for every
    other unsafe character, or nothing. Line breaks and tabs are syntax for the
    detectors, but they can also stand inside a secret. Without them a secret in
    two pieces is one again. With a space in their place, a caller secret or an
    authorization scheme keeps its separator.
    """
    chars = []  # type: List[str]
    starts = []  # type: List[int]
    for index in positions:
        ch = text[index]
        if is_unsafe_control_or_format_char(ch):
            if ch not in "\t\n\r\x85\u2028\u2029":
                ch = other
            elif line_break != "\n" or ch in "\x85\u2028\u2029":
                ch = line_break
            if not ch:
                continue
        chars.append(ch)
        starts.append(index)
    return View("".join(chars), starts, [index + 1 for index in starts], (), False)


def _detection_views(text: str, positions: Sequence[int], hint_digits: bool, include_raw: bool) -> List[Tuple[View, bool]]:
    """Return the views to search, each with whether its lines are still apart."""
    views = []  # type: List[Tuple[View, bool]]
    everything = range(len(text))
    for places in (positions, everything) if include_raw and len(positions) < len(text) else (positions,):
        views.append((_plain_view(text, places), True))
        if any(is_unsafe_control_or_format_char(text[index]) for index in places):
            views.append((_plain_view(text, places, " ", " "), False))
            views.append((_plain_view(text, places, ""), False))
    if include_raw and view_needed(text):
        views.append((View(text, everything, range(1, len(text) + 1), (), False), True))
    if not view_needed(text):
        return views
    for reading in (WHOLE, PARAMETERS, START):
        view = build_view(text, reading)
        for candidate in (view, add_boundary_hints(view, _SECRET_START_RE, hint_digits)):
            if not any(lines_apart and other.text == candidate.text for other, lines_apart in views):
                views.append((candidate, True))
        if not view.removed:
            break
    if has_encoded_text(text):
        views.append((build_decoded_view(text), True))
    return views


def _is_pem_label_char(cp: int) -> bool:
    return _is_ascii_alnum(cp) or cp == 32


def detect_pem_spans(text: str) -> List[Span]:
    spans = []  # type: List[Span]
    search = 0
    prefix = "-----BEGIN "
    while True:
        index = text.find(prefix, search)
        if index < 0:
            return spans
        cursor = index + len(prefix)
        label_start = cursor
        while cursor < len(text) and text[cursor] != "-" and text[cursor] not in "\r\n" and cursor - label_start <= 64:
            if not _is_pem_label_char(ord(text[cursor])):
                break
            cursor += 1
        label = text[label_start:cursor]
        valid = (
            0 < len(label) <= 64
            and label.endswith("PRIVATE KEY")
            and text.startswith("-----", cursor)
        )
        if not valid:
            search = index + 1
            continue
        body_start = cursor + 5
        end_marker = "-----END " + label + "-----"
        end_at = text.find(end_marker, body_start)
        if end_at >= 0:
            end = end_at + len(end_marker)
        else:
            end = len(text)
        spans.append((index, end, "pem_private_key"))
        search = max(end, index + 1)


def _is_scheme_char(cp: int) -> bool:
    return _is_ascii_alnum(cp) or cp in (43, 45, 46)


def _is_authority_terminator(ch: str) -> bool:
    cp = ord(ch)
    return cp <= 0x20 or cp == 0x7F or ch in "/?#\"'<>" or ch == "\\" or ch.isspace()


def detect_url_userinfo_spans(text: str) -> List[Span]:
    spans = []  # type: List[Span]
    n = len(text)
    search = 0
    while True:
        separator = text.find("://", search)
        if separator < 0:
            return spans
        scheme_start = -1
        cursor = separator - 1
        while cursor >= 0 and separator - cursor <= 33 and _is_scheme_char(ord(text[cursor])):
            if _is_ascii_alpha(ord(text[cursor])):
                scheme_start = cursor
                break
            cursor -= 1
        if scheme_start < 0:
            search = separator + 3
            continue
        authority_start = separator + 3
        authority_end = authority_start
        while authority_end < n and not _is_authority_terminator(text[authority_end]):
            authority_end += 1
        at = text.rfind("@", authority_start, authority_end)
        if at > authority_start:
            spans.append((authority_start, at, "url_userinfo"))
        search = separator + 3
    return spans


_AUTH_PROSE_TERMS = frozenset((
    "authentication", "authorization", "credentials", "header", "headers",
    "protocol", "protocols", "scheme", "schemes", "security", "securities",
    "token", "tokens", "certificate", "certificates", "debenture", "debentures",
    "instrument", "instruments", "obligation", "obligations", "responsibility",
))


def _is_auth_prose_term(token: str) -> bool:
    return token.lower() in _AUTH_PROSE_TERMS


def _looks_like_token_shape(token: str, allow_alpha: bool = False) -> bool:
    if len(token) < 8:
        return False
    if len(token) >= 24:
        return True
    has_digit = False
    has_symbol = False
    for ch in token:
        cp = ord(ch)
        if _is_ascii_digit(cp):
            has_digit = True
        elif not _is_ascii_alpha(cp):
            has_symbol = True
    return has_digit or has_symbol or (allow_alpha and not _is_auth_prose_term(token))


def _has_canonical_auth_scheme_case(text: str, index: int, scheme_length: int) -> bool:
    return text[index:index + scheme_length] in ("Bearer", "BEARER", "Basic", "BASIC")


def _has_authorization_header_context(text: str, index: int) -> bool:
    cursor = index - 1
    while cursor >= 0 and text[cursor] in " \t":
        cursor -= 1
    if cursor < 0 or text[cursor] != ":":
        return False
    cursor -= 1
    while cursor >= 0 and text[cursor] in " \t":
        cursor -= 1
    word = "authorization"
    start = cursor - len(word) + 1
    if start < 0 or not _starts_case_insensitive(text, start, word):
        return False
    return _word_boundary_before(text, start)


_AUTH_SCHEME_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_])(?:bearer|basic)[ \t]", re.IGNORECASE | re.ASCII)


# Some servers use other signs too, for example 12|abc. They count between two parts of the token.
_BEARER_TOKEN_RE = re.compile(r"[A-Za-z0-9._~+/=-]+(?:[!#$%()*:<>?@\[\]^`{|}]+[._~+/=-]*[A-Za-z0-9][A-Za-z0-9._~+/=-]*)*")
_PLAIN_TOKEN_RE = re.compile(r"[A-Za-z0-9._~+/=-]+")
_NUMBERED_TOKEN_RE = re.compile(r"[0-9]+\|")
_PLACEHOLDER_RE = re.compile(r"[<{][A-Za-z _-]*[>}]")


def detect_auth_scheme_spans(text: str) -> List[Span]:
    spans = []  # type: List[Span]
    n = len(text)
    for match in _AUTH_SCHEME_CANDIDATE_RE.finditer(text):
        index = match.start()
        scheme_length = 6 if _starts_case_insensitive(text, index, "bearer") else 5
        cursor = index + scheme_length
        while cursor < n and text[cursor] in " \t":
            cursor += 1
        opening = _OPENING_QUOTE_RE.match(text, cursor)
        if opening is not None:
            cursor = opening.end()
        token_start = cursor
        found = _BEARER_TOKEN_RE.match(text, cursor)
        if found is None:
            continue
        cursor = found.end()
        token = found.group(0)
        authorization_context = _has_authorization_header_context(text, index)
        if not authorization_context and "](" in token:
            # The rest is the address of a link: [Basic Tutorial](https://a.test/1).
            token = token[:token.index("](")]
            cursor = token_start + len(token)
        canonical_scheme = opening is None and _has_canonical_auth_scheme_case(text, index, scheme_length)
        # Without a header the first part must look like a token: [basic setup](https://a.test/1) is none.
        first_part = token if _NUMBERED_TOKEN_RE.match(token) else _PLAIN_TOKEN_RE.match(token).group(0)
        if authorization_context or _looks_like_token_shape(first_part, allow_alpha=canonical_scheme):
            if opening is not None:
                cursor = _quoted_value_end(text, token_start, len(opening.group(1)), opening.group(2))[0]
            spans.append((token_start, cursor, "authorization_token"))
    return spans


def _cookie_name_length(text: str, index: int) -> int:
    if _starts_case_insensitive(text, index, "set-cookie"):
        return len("set-cookie")
    if _starts_case_insensitive(text, index, "cookie"):
        return len("cookie")
    return 0


def _loose_cookie_name_pattern(name: str) -> str:
    return r"[\t\r\n]*".join(re.escape(ch) for ch in name)


_COOKIE_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:" + _loose_cookie_name_pattern("set-cookie") + "|" + _loose_cookie_name_pattern("cookie") + r")(?![A-Za-z0-9_-])",
    re.IGNORECASE | re.ASCII,
)


_WRITTEN_BREAK_RE = re.compile(r"\\[nr]")


def detect_cookie_spans(text: str, replacement: str = "") -> List[Span]:
    spans = []  # type: List[Span]
    n = len(text)
    covered_through = -1
    for match in _COOKIE_CANDIDATE_RE.finditer(text):
        index = match.start()
        if index < covered_through:
            continue
        name_length = len(match.group(0))
        cursor = index + name_length
        separator = _COOKIE_SEPARATOR_RE.match(text, cursor)
        if separator is None:
            continue
        opening = _OPENING_QUOTE_RE.match(text, separator.end())
        if opening is not None:
            value_start = opening.end()
            cursor, resume = _quoted_value_end(text, value_start, len(opening.group(1)), opening.group(2))
            # The quotes must wrap the whole header: in Cookie: ""; id=x they do not.
            if cursor == value_start or not _AFTER_HEADER_VALUE_RE.match(text, resume):
                opening = None
        if opening is None:
            cursor = value_start = separator.end()
            # A line that was masked and escaped before, by the filter in front of the formatter, ends there.
            if replacement and text.startswith(replacement, cursor) and _WRITTEN_BREAK_RE.match(text, cursor + len(replacement)):
                cursor += len(replacement)
            else:
                line_end = _LINE_END_RE.search(text, cursor)
                cursor = line_end.start() if line_end else n
        if cursor > value_start:
            spans.append((value_start, cursor, "cookie_header"))
            covered_through = cursor
    return spans


_LINE_END_RE = re.compile(r"[\r\n]")
# A line break or tab, also when it is written out as text, and blanks with at most one of them.
_LINE_BREAK = r"(?:\r\n?|\n|(?:\\+[rnt])+)"
_LINE_GAP = r"[ \t]*(?:" + _LINE_BREAK + r"[ \t]*)?"
_NEXT_LINE_RE = re.compile(r"[ \t]*" + _LINE_BREAK + r"[ \t]*")
# A field of its own, for example the next header or the next line of YAML.
_FIELD_RE = re.compile(r"(?:\\*[\"'])?[A-Za-z][A-Za-z0-9_.-]{0,64}(?:\\*[\"'])?[ \t]*(?::|=(?![=\s]|\Z))")
_COOKIE_SEPARATOR_RE = re.compile(r"(?:\\*[\"'])?[ \t\r\n]*(?:=>|:)[ \t\r\n]*(?:[bBuU]{1,2}(?=\\*[\"']))?")
_AFTER_HEADER_VALUE_RE = re.compile(r"(?![\\\"' \t]*;)[ \t]*(?=[,}\]):\\\"'\r\n]|\Z)")
_AUTH_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9])authorization(?:\\*[\"'])?\]?" + _LINE_GAP + r"(?:=>|:=|[:=])[ \t]*(?P<gap>" + _LINE_BREAK + r"[ \t]*)?"
    r"(?P<bracket>[\[(]?)(?:[bBuU]{1,2}(?=\\*[\"']))?",
    re.IGNORECASE | re.ASCII,
)
_AUTH_SCHEME_RE = re.compile(r"([A-Za-z][A-Za-z0-9-]*)[ \t]+")
_AUTH_CREDENTIAL_RE = re.compile(r"[^\s\"',;\\]+")
# A name with a value behind it: id: x or id = x.
_AUTH_NAME_RE = re.compile(r"[A-Za-z]{1,24}(?:[_-][A-Za-z]{1,24}){0,4}(?:[ \t]*[:=])+(?=[ \t]*[^\s,;:=])")
_AUTH_LONE_SCHEME_RE = re.compile(r"(?:bearer|basic|token|api-?key|key|jwt|dpop|negotiate|ntlm|bot)[ \t]*", re.IGNORECASE)
_AUTH_FOLDED_PARAMETER_RE = re.compile(r"(?:\r\n?|\n|(?:\\+[rn])+)[ \t]+[A-Za-z][A-Za-z0-9_-]{0,64}[ \t]*=")
_ALNUM_RE = re.compile(r"[A-Za-z0-9]")
# Words that are no credential although they hold a symbol.
_ORDINARY_WORD_RE = re.compile(r"[A-Za-z]*|[A-Z]?[a-z]+-[A-Z]?[a-z]+")
_BRACKETS = {"[": "]", "(": ")", "{": "}", "<": ">"}
_AUTH_TOKEN_SCHEMES = frozenset((
    "token", "apikey", "api-key", "key", "jwt", "dpop", "negotiate", "ntlm", "hmac", "bot",
    "sso-key", "splunk", "sharedkey", "sharedkeylite", "sharedaccesssignature", "privatetoken",
))
_AUTH_PARAMETER_SCHEMES = frozenset(("digest", "oauth", "hawk", "signature", "mac", "vapid", "mutual", "scram-sha-1", "scram-sha-256", "aws4-hmac-sha256"))


_AUTH_QUOTED_PARAMETER_RE = re.compile(r"[A-Za-z0-9_-]+[ \t]*=[ \t]*\\*[\"']")
_HEADER_END_SCAN_RE = re.compile(r"[\r\n\"]|\\+[nr]?")


def _header_value_end(text: str, start: int) -> int:
    """Return the end of an unquoted header value: a line break, or a written one outside quotes."""
    quoted = False
    for match in _HEADER_END_SCAN_RE.finditer(text, start):
        found = match.group(0)
        if found == '"':
            quoted = not quoted
        elif found in "\r\n" or (not quoted and found[-1] in "nr"):
            return match.start()
    return len(text)


def _parameter_list_end(text: str, end: int) -> int:
    """Return the end of a parameter list that can go on in the next line, which then starts with a blank."""
    while True:
        last = end - 1
        while last >= 0 and text[last] in " \t":
            last -= 1
        following = _AUTH_FOLDED_PARAMETER_RE.match(text, end) if last >= 0 and text[last] == "," else None
        if following is None:
            return end
        end = _header_value_end(text, following.end())


def _is_credential(word: str) -> bool:
    """Stricter than the token shape, for text that is not directly behind the header name or a known scheme."""
    if not _looks_like_token_shape(word):
        return False
    word = word[:4096].rstrip("!(),.:;?[]{}")
    return len(word) >= 24 or not _ORDINARY_WORD_RE.fullmatch(word)


def _next_line_value(text: str, index: int) -> int:
    """Return where a value on the next line starts, or -1. In doubt a word there is no value."""
    gap = _NEXT_LINE_RE.match(text, index)
    if gap is None or _FIELD_RE.match(text, gap.end()):
        return -1
    if _OPENING_QUOTE_RE.match(text, gap.end()):
        return gap.end()
    word = _AUTH_CREDENTIAL_RE.match(text, gap.end())
    return gap.end() if word and _is_credential(word.group(0)) else -1


def _header_credential_spans(text: str, start: int, end: int, known: bool, names: bool,
                             replacement: str) -> List[Tuple[int, int]]:
    """Return the credential at start. Signs and names in front of it are passed over.

    ``known`` says that a known scheme is in front of it, so any word counts.
    ``names`` is off in a view where a name could come from another line.
    """
    spans = []  # type: List[Tuple[int, int]]
    # A name in the row that is redacted if no credential follows: one that looks like a credential, or the first.
    fallback = None  # type: Optional[Tuple[int, int]]
    fallback_is_credential = False
    looked_at = -1
    word_end = -1
    found = False
    cursor = start
    while cursor < end:
        if replacement and text.startswith(replacement, cursor):
            found = True
            break
        opening = _OPENING_QUOTE_RE.match(text, cursor, end)
        if opening is not None:
            value_start = opening.end()
            value_end = min(_quoted_value_end(text, value_start, len(opening.group(1)), opening.group(2))[0], end)
            first = _AUTH_CREDENTIAL_RE.match(text, value_start, value_end)
            if known:
                found = first is not None and _ALNUM_RE.search(first.group(0)) is not None
            else:
                found = any(_is_credential(word.group(0)) for word in _AUTH_CREDENTIAL_RE.finditer(text, value_start, value_end))
            if found:
                spans.append((value_start, value_end))
            break
        if cursor >= word_end:
            word = _AUTH_CREDENTIAL_RE.match(text, cursor, end)
            if word is None:
                break
            word_end = word.end()
        if text[cursor] in ":=" and names:
            cursor += 2 if text.startswith("=>", cursor) else 1
        else:
            name = _AUTH_NAME_RE.match(text, cursor, end) if names else None
            if name is not None:
                if looked_at != word_end and not fallback_is_credential:
                    looked_at = word_end
                    fallback_is_credential = _looks_like_token_shape(text[cursor:word_end])
                    if fallback is None or fallback_is_credential:
                        fallback = (cursor, word_end)
                cursor = name.end()
            else:
                found = _looks_like_token_shape(text[cursor:word_end])
                if not known and not found:
                    break
                spans.append((cursor, word_end))
                if found:
                    fallback = None
                # In x: y the first word can be a name that is unclear, so look at the second one too.
                following = word_end
                if text[word_end - 1] not in ":=":
                    while following < end and text[following] in " \t":
                        following += 1
                    if following == word_end or text[following:following + 1] not in (":", "="):
                        break
                if not names or following >= end:
                    break
                known = found = False
                cursor = following
        while cursor >= word_end and cursor < end and text[cursor] in " \t":
            cursor += 1
    if not found and fallback is not None and (known or fallback_is_credential):
        spans.append(fallback)
    return spans


def detect_authorization_header_spans(text: str, line_breaks_kept: bool = True, replacement: str = "") -> List[Span]:
    """Find credentials in an authorization header for schemes other than Bearer and Basic.

    Digest and similar schemes carry parameters up to the end of the line. In a
    view without line breaks that end is unknown, so the rule is left out there.
    """
    spans = []  # type: List[Span]
    covered_through = -1
    for match in _AUTH_HEADER_RE.finditer(text):
        start = match.end()
        if match.start() < covered_through:
            continue
        bracket = match.group("bracket")
        bracket_at = match.start("bracket")
        if replacement and text.startswith(replacement, bracket_at):
            continue
        if match.group("gap") and _FIELD_RE.match(text, bracket_at):
            continue
        opening = _OPENING_QUOTE_RE.match(text, start)
        if opening is not None:
            start = opening.end()
            end, _resume = _quoted_value_end(text, start, len(opening.group(1)), opening.group(2))
        else:
            end = _header_value_end(text, start)
        covered_through = end

        def add(credentials: Sequence[Tuple[int, int]]) -> None:
            for first, last in credentials:
                if opening is None and bracket and last - 1 > first and text[last - 1] == _BRACKETS[bracket]:
                    # [x] goes as a whole, because the mask itself can have brackets.
                    whole = bracket == "[" and first == bracket_at + 1
                    first, last = (bracket_at, last) if whole else (first, last - 1)
                spans.append((first, last, "authorization_token"))

        scheme = _AUTH_SCHEME_RE.match(text, start, end)
        name = scheme.group(1).lower() if scheme else ""
        if line_breaks_kept and (scheme is None or scheme.end() == end):
            if opening is None and text[start:min(end, start + 32)].strip().lower() in _AUTH_PARAMETER_SCHEMES:
                folded = _AUTH_FOLDED_PARAMETER_RE.match(text, end)
                if folded is not None:
                    covered_through = _parameter_list_end(text, _header_value_end(text, folded.end()))
                    spans.append((_NEXT_LINE_RE.match(text, end).end(), covered_through, "authorization_token"))
                    continue
            elif _AUTH_LONE_SCHEME_RE.fullmatch(text, start, end):
                value_start = _next_line_value(text, end)
                if value_start >= 0:
                    quoted = _OPENING_QUOTE_RE.match(text, value_start)
                    if quoted is not None:
                        value_start = quoted.end()
                        value_end = _quoted_value_end(text, value_start, len(quoted.group(1)), quoted.group(2))[0]
                    else:
                        value_end = _AUTH_CREDENTIAL_RE.match(text, value_start).end()
                    spans.append((value_start, value_end, "authorization_token"))
                    continue
        if name in ("bearer", "basic"):
            if opening is not None and scheme.end() < end:
                spans.append((scheme.end(), end, "authorization_token"))
            elif text[scheme.end():scheme.end() + 1] in _BRACKETS and not _PLACEHOLDER_RE.match(text, scheme.end()):
                add(_header_credential_spans(text, scheme.end(), end, False, line_breaks_kept, replacement))
            continue
        if (line_breaks_kept or opening is not None) and scheme and (
            (name in _AUTH_PARAMETER_SCHEMES and text.find("=", scheme.end(), end) >= 0)
            or _AUTH_QUOTED_PARAMETER_RE.match(text, scheme.end(), end)
        ):
            if opening is None:
                covered_through = _parameter_list_end(text, end)
            spans.append((scheme.end(), covered_through, "authorization_token"))
            continue
        if scheme:
            credentials = _header_credential_spans(text, scheme.end(), end, name in _AUTH_TOKEN_SCHEMES, line_breaks_kept, replacement)
            if credentials or (replacement and text.startswith(replacement, scheme.end())):
                add(credentials)
                continue
        elif opening is not None:
            spans.append((start, end, "authorization_token"))
            continue
        add(_header_credential_spans(text, start, end, False, line_breaks_kept, replacement))
    return spans


_GENERIC_SECRET_KEYS = tuple(sorted((
    "awssecretaccesskey", "secretaccesskey", "encryptionkey", "sessionkey",
    "accesstoken", "refreshtoken", "clientsecret", "privatekey", "csrftoken",
    "xsrftoken", "sessionid", "creditcard", "accesskey", "password", "passwd",
    "apikey", "secret", "token", "ssn", "pwd",
), key=lambda item: (-len(item), item)))


# What a detector needs a word boundary in front of.
_SECRET_START_RE = re.compile(
    r"[_-]{0,8}(?:" + "|".join("[_-]{0,8}".join(key) for key in _GENERIC_SECRET_KEYS) + r")[\\\"'\]]{0,8}[ \t]{0,64}[:=]"
    r"|(?:proxy-)?authorization|(?:set-)?cookie|(?:bearer|basic)[ \t]"
    r"|A[A-Z]{3}[A-Z0-9]{16}|gh[pousr]_|github_pat_|glpat-|[sr]k_(?:live|test)_|whsec_|xox[baprs]-|xapp-|sk-|npm_|pypi-"
    r"|AIza|dop_v1_|[0-9]{8,10}:|eyJ",
    re.IGNORECASE | re.ASCII,
)


_GENERIC_KEYS_BY_FIRST = {}
for _canonical_key in _GENERIC_SECRET_KEYS:
    _GENERIC_KEYS_BY_FIRST.setdefault(_canonical_key[0], []).append(_canonical_key)


# Text often holds a value that was quoted by JSON inside JSON, by a Python repr
# or by a Ruby or PHP dump: {\\"password\\":\\"x\\"}, b'password': b'x', "password"=>"x".
_STRING_PREFIX = r"(?:[bBuUrRfF]{1,2}(?=\\*[\"']))?"
_ANY_SEPARATOR = r"(?:\\*[\"'])?\]?" + _LINE_GAP + r"(?:=>|:=|={1,3}|:)[ \t]*"
_KEY_VALUE_SEPARATOR_RE = re.compile(
    _ANY_SEPARATOR + r"(?P<list>[\[(][ \t]*(?=(?:[bBuUrRfF]{1,2})?\\*[\"']))?" + _STRING_PREFIX
)
_OPENING_QUOTE_RE = re.compile(r"(\\*)([\"'])")
_NEXT_LIST_ITEM_RE = re.compile(r"[ \t]*,[ \t]*" + _STRING_PREFIX)
_QUOTED_SCAN_RE = re.compile(r"\\+|[\"'\r\n]")


def _quoted_value_end(text: str, start: int, level: int, quote: str) -> Tuple[int, int]:
    """Return (value end, resume index) of a quoted value.

    ``level`` is the number of backslashes before the opening quote. It is 0 for
    plain quotes, 1 for JSON inside a JSON string, and 3 one layer deeper.
    """
    cursor = start
    while True:
        match = _QUOTED_SCAN_RE.search(text, cursor)
        if match is None:
            return len(text), len(text)
        found = match.group(0)
        if found in "\r\n":
            return match.start(), match.start()
        if found == quote:
            return match.start(), match.end()
        cursor = match.end()
        if found[0] != "\\":
            continue
        run = len(found)
        if text[cursor:cursor + 1] == quote:
            if run < level:
                return match.start(), cursor + 1
            if run % (2 * (level + 1)) == level:
                return cursor - level, cursor + 1
            cursor += 1
        elif run % 2:
            cursor += 1


# An unquoted value. A closing bracket ends it only where the text around it goes on: f(password=x).then()
_UNQUOTED_VALUE_RE = re.compile(
    r"\$\{[^\x00-\x20,;&\"'}]*"
    r"|(?:[^\x00-\x20,;&\"'\[)\]}>]+|\[(?![\"'])|[)\]}>]+(?![\x00-\x20,;&\"'.:$`|\\(\[{<)\]}>]|\Z)(?!(?<=\})@))+"
)
_SIGN_AHEAD_RE = re.compile(r"[ \t]*[:=]")


def _resume_after_value(text: str, start: int, end: int, resume: int) -> int:
    """Return where to go on behind a value. If a sign follows, its last word is a key name, so it is read again."""
    if text[end - 1] in ":=":
        end -= 1
    elif not _SIGN_AHEAD_RE.match(text, resume):
        return resume
    index = end
    while index > start and (_is_ascii_alnum(ord(text[index - 1])) or text[index - 1] in "_-"):
        index -= 1
    return index


def _match_generic_secret_key(text: str, index: int) -> Optional[int]:
    first_index = index
    while first_index < len(text) and text[first_index] in "_-":
        first_index += 1
    if first_index >= len(text):
        return None
    first = _ascii_lower(text[first_index])
    for canonical in _GENERIC_KEYS_BY_FIRST.get(first, ()):
        ti = first_index + 1
        ki = 1
        while ki < len(canonical):
            while ti < len(text) and text[ti] in "_-":
                ti += 1
            if ti >= len(text) or _ascii_lower(text[ti]) != canonical[ki]:
                break
            ti += 1
            ki += 1
        if ki == len(canonical):
            if ti < len(text):
                cp = ord(text[ti])
                if _is_ascii_alnum(cp):
                    continue
            return ti
    return None


_GENERIC_KEY_LETTER_RE = re.compile(r"[asercptx]", re.IGNORECASE | re.ASCII)


def _generic_candidate_start(text: str, letter_index: int) -> Optional[int]:
    run_start = letter_index
    while run_start > 0 and text[run_start - 1] in "_-":
        run_start -= 1
    for index in range(run_start, letter_index + 1):
        if _word_boundary_before(text, index):
            return index
    if run_start < letter_index:
        # A secret name after a separator ends a longer key, as in DB_PASSWORD.
        return letter_index
    return None


def detect_generic_key_value_spans(text: str, replacement: str = "") -> List[Span]:
    spans = []  # type: List[Span]
    covered_through = -1
    for match in _GENERIC_KEY_LETTER_RE.finditer(text):
        index = _generic_candidate_start(text, match.start())
        if index is None or index < covered_through:
            continue
        key_end = _match_generic_secret_key(text, index)
        if key_end is None:
            continue
        separator = _KEY_VALUE_SEPARATOR_RE.match(text, key_end)
        if separator is None:
            continue
        cursor = separator.end()
        next_line = _next_line_value(text, cursor)
        if next_line >= 0:
            cursor = next_line
        opening = _OPENING_QUOTE_RE.match(text, cursor)
        if opening is not None:
            while opening is not None:
                value_start = opening.end()
                value_end, covered_through = _quoted_value_end(text, value_start, len(opening.group(1)), opening.group(2))
                if value_end > value_start:
                    spans.append((value_start, value_end, "generic_secret"))
                following = _NEXT_LIST_ITEM_RE.match(text, covered_through) if separator.group("list") else None
                if covered_through > value_end > value_start:
                    covered_through = _resume_after_value(text, value_start, value_end, covered_through)
                opening = _OPENING_QUOTE_RE.match(text, following.end()) if following else None
            continue
        if replacement and text.startswith(replacement, cursor):
            covered_through = cursor + len(replacement)
            continue
        value = _UNQUOTED_VALUE_RE.match(text, cursor)
        if value is None:
            continue
        value_end = value.end()
        closing = _BRACKETS.get(text[cursor])
        if closing is not None:
            # A list, an object or <a placeholder> is no value, but a secret can start with a bracket.
            word = value.group(0)[1:]
            if not _is_credential(word):
                continue
            value_end += text.startswith(closing, value_end)
        spans.append((cursor, value_end, "generic_secret"))
        covered_through = _resume_after_value(text, cursor, value_end, value_end)
    return spans


_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+\.(?:[A-Za-z0-9_-]{8,})?(?![A-Za-z0-9_-])")


def detect_jwt_spans(text: str) -> List[Span]:
    return [(match.start(), match.end(), "jwt") for match in _JWT_RE.finditer(text)]


# No upper length limit: PyPI documents that its tokens can be arbitrarily long
# (https://docs.pypi.org/api/secrets/).
_VENDOR_TOKEN_PATTERNS = tuple(re.compile(pattern) for pattern in (
    r"(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}(?![A-Z0-9])",
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_])",
    r"(?<![A-Za-z0-9_])(?:[sr]k_(?:live|test)_[A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{12,})(?![A-Za-z0-9_])",
    r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9])",
    r"(?<![A-Za-z0-9])xapp-[A-Za-z0-9-]{10,}(?![A-Za-z0-9])",
    r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])",
    r"(?<![A-Za-z0-9])sk-(?:proj-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])",
    r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{30,}(?![A-Za-z0-9_])",
    r"(?<![A-Za-z0-9_-])pypi-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])",
    r"(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])",
    r"(?<![A-Za-z0-9_])dop_v1_[a-f0-9]{64}(?![A-Za-z0-9_])",
    r"(?<![0-9])[0-9]{8,10}:[A-Za-z0-9_-]{30,80}(?![A-Za-z0-9_-])",
))


def detect_vendor_token_spans(text: str) -> List[Span]:
    spans = []  # type: List[Span]
    for pattern in _VENDOR_TOKEN_PATTERNS:
        for match in pattern.finditer(text):
            spans.append((match.start(), match.end(), "vendor_token"))
    return spans


def _percent_encoded_pattern(data: bytes) -> str:
    """Match a percent-encoded secret whatever set of characters the encoder kept.

    ``urllib.parse.quote`` keeps "/", ``encodeURIComponent`` keeps "!'()*", and
    form encoding writes a space as "+".
    """
    pieces = []  # type: List[str]
    for byte in data:
        if _is_ascii_alnum(byte):
            pieces.append(chr(byte))
            continue
        encoded = "%" + "".join(
            "[" + digit + digit.lower() + "]" if digit.isalpha() else digit for digit in "%02X" % byte
        )
        if byte == 32:
            pieces.append("(?:" + encoded + "|[+ ])")
        elif 32 < byte < 127:
            pieces.append("(?:" + encoded + "|" + re.escape(chr(byte)) + ")")
        else:
            pieces.append(encoded)
    return "".join(pieces)


def _extra_secret_raw_pattern(raw: str) -> str:
    pieces = []  # type: List[str]
    in_whitespace = False
    for ch in raw:
        if ch.isspace():
            if not in_whitespace:
                pieces.append(r"\s+")
                in_whitespace = True
        else:
            pieces.append(re.escape(ch))
            in_whitespace = False
    return "".join(pieces)


def _extra_secret_patterns(secret: SecretValue) -> List[Tuple[str, int]]:
    raw = secret.text
    data = secret.data
    standard64 = base64.b64encode(data).decode("ascii")
    url64 = base64.urlsafe_b64encode(data).decode("ascii")
    variants = [
        (_extra_secret_raw_pattern(raw), re.IGNORECASE),
        (_percent_encoded_pattern(data), 0),
        (re.escape(standard64), 0),
        (re.escape(standard64.rstrip("=")), 0),
        (re.escape(url64), 0),
        (re.escape(url64.rstrip("=")), 0),
    ]
    output = []  # type: List[Tuple[str, int]]
    seen = set()
    for pattern, flags in variants:
        key = (pattern, flags)
        if len(pattern) == 0 or key in seen:
            continue
        seen.add(key)
        output.append(key)
    return output


def detect_extra_secret_spans(text: str, secrets: Sequence[SecretValue]) -> List[Span]:
    matches = []  # type: List[Span]
    for secret in secrets:
        for pattern_text, flags in _extra_secret_patterns(secret):
            pattern = re.compile(pattern_text, flags)
            for match in pattern.finditer(text):
                matches.append((match.start(), match.end(), "extra_secret"))
    return matches


_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}(?![A-Za-z0-9._%+-])")
_SSN_RE = re.compile(r"(?<![0-9])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![0-9])")
_IPV4_RE = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")


def _valid_ssn(value: str) -> bool:
    area = int(value[0:3])
    group = int(value[4:6])
    serial = int(value[7:11])
    return area != 0 and area != 666 and area < 900 and group != 0 and serial != 0


def _valid_ipv4(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part or len(part) > 3 or not part.isdigit() or int(part) > 255:
            return False
    return True


def _luhn_valid(digits: str) -> bool:
    total = 0
    double_digit = False
    for ch in reversed(digits):
        value = ord(ch) - 48
        if double_digit:
            value *= 2
            if value > 9:
                value -= 9
        total += value
        double_digit = not double_digit
    return total % 10 == 0


def detect_luhn_card_spans(text: str) -> List[Span]:
    spans = []  # type: List[Span]
    index = 0
    n = len(text)
    while index < n:
        if not text[index].isdigit() or (index > 0 and _is_ascii_alnum(ord(text[index - 1]))):
            index += 1
            continue
        cursor = index
        digits = []  # type: List[str]
        end = index
        while cursor < n:
            ch = text[cursor]
            if ch.isdigit():
                digits.append(ch)
                cursor += 1
                end = cursor
                continue
            if ch in " -" and digits and cursor + 1 < n and text[cursor + 1].isdigit():
                cursor += 1
                continue
            break
        digit_text = "".join(digits)
        after_ok = end >= n or not _is_ascii_alnum(ord(text[end]))
        if 13 <= len(digit_text) <= 19 and after_ok and _luhn_valid(digit_text):
            spans.append((index, end, "pii_luhn_card"))
        index = max(end, index + 1)
    return spans


def detect_pii_spans(text: str, flags: PIIFlags) -> List[Span]:
    spans = []  # type: List[Span]
    if flags.email:
        for match in _EMAIL_RE.finditer(text):
            spans.append((match.start(), match.end(), "pii_email"))
    if flags.ssn:
        for match in _SSN_RE.finditer(text):
            if _valid_ssn(match.group(0)):
                spans.append((match.start(), match.end(), "pii_ssn"))
    if flags.ipv4:
        for match in _IPV4_RE.finditer(text):
            if _valid_ipv4(match.group(0)):
                spans.append((match.start(), match.end(), "pii_ipv4"))
    if flags.luhn_card:
        spans.extend(detect_luhn_card_spans(text))
    return spans


def detect_secret_spans(text: str, *, extra_secrets: Sequence[SecretValue] = (), pii: PIIFlags = PIIFlags(),
                        include_cookie: bool = True, replacement: str = "") -> List[Span]:
    """Detect secret spans in already control-normalized text.

    The returned spans can overlap. Detector regexes are fixed-shape and
    bounded; no nested quantifiers or catastrophic backtracking constructs are
    used.
    """
    spans = []  # type: List[Span]
    spans.extend(detect_pem_spans(text))
    spans.extend(detect_url_userinfo_spans(text))
    spans.extend(detect_auth_scheme_spans(text))
    spans.extend(detect_authorization_header_spans(text, include_cookie, replacement))
    if include_cookie:
        spans.extend(detect_cookie_spans(text, replacement))
    spans.extend(detect_generic_key_value_spans(text, replacement))
    spans.extend(detect_jwt_spans(text))
    spans.extend(detect_vendor_token_spans(text))
    spans.extend(detect_extra_secret_spans(text, extra_secrets))
    spans.extend(detect_pii_spans(text, pii))
    return spans


def _visible_secrets(secrets: Sequence[SecretValue]) -> Tuple[SecretValue, ...]:
    """Add caller secrets as a reader sees them. A very short rest would match too much."""
    output = list(secrets)
    for secret in secrets:
        if view_needed(secret.text):
            view = build_view(secret.text)
            if view.removed and len(view.text) >= 8:
                output.append(SecretValue(view.text, view.text.encode("utf-8", "surrogatepass")))
    return tuple(output)


def redact_control_insensitive(text: str, *, extra_secrets: Sequence[SecretValue] = (),
                               pii: PIIFlags = PIIFlags(), replacement: str = DEFAULT_REPLACEMENT,
                               codes_stay: bool = False) -> str:
    """Redact secrets even when codes or unsafe characters interrupt them.

    Detection runs on views of the text without terminal codes and invisible
    characters. Matches are then mapped back to the original string, so the
    redaction consumes the codes along with the secret instead of leaking
    fragments. Codes elsewhere are removed too, unless ``codes_stay`` is set.
    """
    replacement = validate_replacement(replacement)
    hint_digits = pii.email or pii.luhn_card or pii.ssn or pii.ipv4
    include_raw = codes_stay or any(view_needed(secret.text) for secret in extra_secrets)
    extra_secrets = _visible_secrets(extra_secrets)
    original_spans = []  # type: List[Span]
    positions = terminal_free_positions(text)
    for view, lines_apart in _detection_views(text, positions, hint_digits, include_raw):
        for start, end, kind in detect_secret_spans(view.text, extra_secrets=extra_secrets, pii=pii,
                                                    include_cookie=lines_apart, replacement=replacement):
            if start < end:
                original_start, original_end = original_span(view, start, end)
                original_spans.append((original_start, original_end, kind))
    # Every span counts in full. Dropping one that overlaps another would leave a part of it readable.
    return _apply_spans(text, original_spans, replacement, range(len(text)) if codes_stay else positions)


def redact_secrets(text: str, *, extra_secrets: Optional[Iterable[object]] = None,
                   redact_pii: bool = False, pii: Optional[Dict[str, bool]] = None,
                   replacement: str = DEFAULT_REPLACEMENT, strip_terminal: bool = True) -> str:
    """Redact common secrets and caller-supplied secrets from text.

    Terminal escape sequences do not hide a secret, and they are stripped from
    the result by default. This function is a redactor, not a
    full CWE-117 sanitizer; use :func:`pylogcage.sanitize_log_line` for log
    output.
    """
    if not isinstance(text, str):
        raise LogCageInputError("text must be a str")
    replacement = validate_replacement(replacement)
    secrets = normalize_extra_secrets(extra_secrets)
    flags = normalize_pii(redact_pii, pii)
    return redact_control_insensitive(text, extra_secrets=secrets, pii=flags, replacement=replacement, codes_stay=not strip_terminal)


def secret_finding_kinds(text: str) -> List[str]:
    """Return secret finding type names without exposing any secret content."""
    kinds = set()
    for view, lines_apart in _detection_views(text, terminal_free_positions(text), False, False):
        kinds.update(kind for _start, _end, kind in detect_secret_spans(view.text, include_cookie=lines_apart))
    return sorted(kinds)
