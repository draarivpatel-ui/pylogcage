"""Secret and optional PII redaction with control-obfuscation resistance."""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Match, Optional, Sequence, Tuple

from .errors import LogCageInputError, invalid_options
from .sanitizer import (
    DEFAULT_REPLACEMENT,
    is_unsafe_control_or_format_char,
    terminal_free_positions,
    validate_marker,
)
from .views import PARAMETERS, START, START_HINT, WHOLE, View, add_boundary_hints, build_decoded_view, build_view, has_encoded_text, original_span, view_needed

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


def _put_masks(text: str, spans: Sequence[Span], replacement: str, positions: Sequence[int]) -> Tuple[str, List[int]]:
    """Return the characters of text at positions, with the replacement for every span, and the place of each in text.

    The characters of a mask have the place -1. A mask that is replaced by itself stays what it is.

    A span without any of these positions is inside a removed code and gets no
    replacement. ``positions`` comes from the original text, so a replacement
    cannot turn a rest of a code into another one, or bring back what it hid.
    """
    out = []  # type: List[str]
    places = []  # type: List[int]
    cursor = 0
    count = len(positions)
    for start, end, _kind in _merge_overlapping_spans(spans) + [(len(text), len(text), "end")]:
        first = cursor
        while cursor < count and positions[cursor] < start:
            cursor += 1
        out.extend(text[index] for index in positions[first:cursor])
        places.extend(positions[first:cursor])
        first = cursor
        while cursor < count and positions[cursor] < end:
            cursor += 1
        if cursor > first:
            out.append(replacement)
            is_whole_mask = cursor - first == len(replacement) and text[start:end] == replacement
            places.extend(positions[first:cursor] if is_whole_mask else [-1] * len(replacement))
    return "".join(out), places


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
    views = _views_of_text(text, positions, hint_digits, include_raw)
    if has_encoded_text(text):
        views.append((build_decoded_view(text), True))
    return views


def _views_of_text(text: str, positions: Sequence[int], hint_digits: bool, include_raw: bool) -> List[Tuple[View, bool]]:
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


def _is_bearer_token_char(cp: int) -> bool:
    return _is_ascii_alnum(cp) or cp in (45, 46, 95, 126, 43, 47, 61)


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


def detect_auth_scheme_spans(text: str) -> List[Span]:
    spans = []  # type: List[Span]
    n = len(text)
    for match in _AUTH_SCHEME_CANDIDATE_RE.finditer(text):
        index = match.start()
        scheme_length = 6 if _starts_case_insensitive(text, index, "bearer") else 5
        cursor = index + scheme_length
        while cursor < n and text[cursor] in " \t":
            cursor += 1
        token_start = cursor
        while cursor < n and _is_bearer_token_char(ord(text[cursor])):
            cursor += 1
        token = text[token_start:cursor]
        authorization_context = _has_authorization_header_context(text, index)
        canonical_scheme = _has_canonical_auth_scheme_case(text, index, scheme_length)
        if token and (authorization_context or _looks_like_token_shape(token, allow_alpha=canonical_scheme)):
            spans.append((token_start, cursor, "authorization_token"))
    return spans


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
_COOKIE_SEPARATOR_RE = re.compile(r"(?:\\*[\"'])?[ \t\r\n]*(?:=>|:)[ \t\r\n]*(?:[bBuU]{1,2}(?=\\*[\"']))?")
_AFTER_HEADER_VALUE_RE = re.compile(r"(?![\\\"' \t]*;)[ \t]*(?=[,}\]):\\\"'\r\n]|\Z)")
_AUTH_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9])authorization(?:\\*[\"'])?\]?[ \t]*(?:=>|:=|[:=])[ \t]*[\[(]?(?:[bBuU]{1,2}(?=\\*[\"']))?",
    re.IGNORECASE | re.ASCII,
)
_AUTH_SCHEME_RE = re.compile(r"([A-Za-z][A-Za-z0-9-]*)[ \t]+")
_AUTH_CREDENTIAL_RE = re.compile(r"[^\s\"',;\\]+")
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


def detect_authorization_header_spans(text: str, line_breaks_kept: bool = True) -> List[Span]:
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
        opening = _OPENING_QUOTE_RE.match(text, start)
        if opening is not None:
            start = opening.end()
            end, _resume = _quoted_value_end(text, start, len(opening.group(1)), opening.group(2))
        else:
            end = _header_value_end(text, start)
        covered_through = end
        scheme = _AUTH_SCHEME_RE.match(text, start, end)
        name = scheme.group(1).lower() if scheme else ""
        if name in ("bearer", "basic"):
            if opening is not None and scheme.end() < end:
                spans.append((scheme.end(), end, "authorization_token"))
            continue
        if (line_breaks_kept or opening is not None) and scheme and (
            (name in _AUTH_PARAMETER_SCHEMES and text.find("=", scheme.end(), end) >= 0)
            or _AUTH_QUOTED_PARAMETER_RE.match(text, scheme.end(), end)
        ):
            spans.append((scheme.end(), end, "authorization_token"))
            continue
        credential = _AUTH_CREDENTIAL_RE.match(text, scheme.end(), end) if scheme else None
        if credential and (name in _AUTH_TOKEN_SCHEMES or _looks_like_token_shape(credential.group(0))):
            spans.append((credential.start(), credential.end(), "authorization_token"))
            continue
        if scheme is None and opening is not None:
            spans.append((start, end, "authorization_token"))
            continue
        credential = _AUTH_CREDENTIAL_RE.match(text, start, end)
        if credential and _looks_like_token_shape(credential.group(0)):
            spans.append((credential.start(), credential.end(), "authorization_token"))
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
_ANY_SEPARATOR = r"(?:\\*[\"'])?\]?[ \t]*(?:=>|:=|={1,3}|:)[ \t]*"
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


def detect_generic_key_value_spans(text: str) -> List[Span]:
    spans = []  # type: List[Span]
    n = len(text)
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
        opening = _OPENING_QUOTE_RE.match(text, cursor)
        if opening is not None:
            while opening is not None:
                value_start = opening.end()
                value_end, covered_through = _quoted_value_end(text, value_start, len(opening.group(1)), opening.group(2))
                if value_end > value_start:
                    spans.append((value_start, value_end, "generic_secret"))
                following = _NEXT_LIST_ITEM_RE.match(text, covered_through) if separator.group("list") else None
                opening = _OPENING_QUOTE_RE.match(text, following.end()) if following else None
            continue
        value_start = cursor
        value_end = value_start
        while value_end < n:
            ch = text[value_end]
            cp = ord(ch)
            if cp <= 32 or ch in ",;&\"')]}<>[":
                break
            value_end += 1
        if value_end > value_start:
            spans.append((value_start, value_end, "generic_secret"))
            covered_through = value_end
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
    spans.extend(detect_authorization_header_spans(text, include_cookie))
    if include_cookie:
        spans.extend(detect_cookie_spans(text, replacement))
    spans.extend(detect_generic_key_value_spans(text))
    spans.extend(detect_jwt_spans(text))
    spans.extend(detect_vendor_token_spans(text))
    spans.extend(detect_extra_secret_spans(text, extra_secrets))
    spans.extend(detect_pii_spans(text, pii))
    return spans


# Added detectors.
#
# They read the same views as the detectors above and only add spans to them. No
# detector above depends on them, so they cannot make a value readable that was
# masked without them.

_ADDED_HINT_RE = re.compile(r"authorization|bearer|basic|passw|pwd|secret|token|key|ssn|session|card|cookie", re.IGNORECASE | re.ASCII)
_SECRET_NAME = (
    r"(?:(?:aws[_-]?)?secret[_-]?access[_-]?key|(?:access|refresh|csrf|xsrf)[_-]?token|client[_-]?secret|session[_-]?(?:id|key)|"
    r"(?:private|access|encryption|api)[_-]?key|credit[_-]?card|pass[_-]?word|passwd|pwd|secret|token|ssn)"
)
# A name, also as the end of a longer one (DB_PASSWORD), its sign, and at most one line break behind the sign.
_NAMED_VALUE_RE = re.compile(
    r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))" + _SECRET_NAME + r"(\\*[\"'])?(\])?[ \t]*(=>|:=|:(?!:)|=(?!=))[ \t]*"
    r"((?:\r\n?|\n|(?:\\+[rnt])+)[ \t]*)?([\[(][ \t]*(?=(?:[bBuUrRfF]{1,2})?\\*[\"']))?" + _STRING_PREFIX,
    re.IGNORECASE | re.ASCII,
)
_NEXT_ITEM_RE = re.compile(r"[ \t]*,[ \t]*" + _STRING_PREFIX + r"(?=\\*[\"'])")
# A closing bracket ends a value only where the text around it goes on: connect(pwd=x)
_UNQUOTED_VALUE_RE = re.compile(
    r"(?:[^\x00-\x20,;&\"')\]}>]+|[)\]}>]+(?![\x00-\x20,;&\"'.:$`|\\(\[{<)\]}>]|(?<=\})@|\Z))+"
)
_NAME_AS_VALUE_RE = re.compile(r"(?:[A-Za-z0-9_-]*[_-])?" + _SECRET_NAME + r"\Z", re.IGNORECASE | re.ASCII)
# What follows a quote that ends the text around a name: {"prompt":"PWD:","ok":true}
_BEHIND_CLOSING_QUOTE_RE = re.compile(r"[ \t]*(?:[,;:}\])\r\n]|\\+[nr\"']|\Z)")
_NO_SECRET_RE = re.compile(
    r"(?:true|false|null|none|nil|undefined|yes|no|str|string|bytes|int|number|bool|boolean|any|-?[0-9]{1,2}|<[A-Za-z ._-]*>?|"
    r"\$[({].*|[A-Za-z_][A-Za-z_.]*\(\))\Z", re.IGNORECASE | re.ASCII | re.DOTALL,
)
_ONLY_SIGNS_RE = re.compile(r"[\[\](){}<>\\|.*?+:=-]*\Z")
_CALL_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*\(")
_SPACED_EQUALS_RE = re.compile(r"[ \t]=[ \t]+\Z")
_JSON_NUMBER_RE = re.compile(r"-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\Z")
_FOLDER_RE = re.compile(r"[\\/~]|[A-Za-z]:[\\/]")
_BACKSLASHES_RE = re.compile(r"\\*")
_BLANKS_RE = re.compile(r"[ \t]*")
_CLOSING_BRACKETS = {"[": "]", "(": ")", "{": "}"}
_TWO_WORDS_RE = re.compile(r"[A-Z]?[a-z]+-[A-Z]?[a-z]+\Z")
_CODE_NAME_RE = re.compile(r"[A-Za-z_]+(?:\??\.[A-Za-z_]+)+\Z")
_CODE_WORD_RE = re.compile(
    r"(?:^|\.)(?:req|request|res|response|headers?|config|options|env|ctx|context|event|process|this|self)(?:\??\.|\Z)"
)


def _names_a_secret(word: str) -> bool:
    if len(word) > 24 or not re.match(r"[A-Za-z_-]+\Z", word):
        return False
    starts = [0] + [match.end() for match in re.finditer("-", word)]
    return any(_match_generic_secret_key(word, index) == len(word) for index in starts)


def _next_character(text: str, index: int) -> str:
    end = _BLANKS_RE.match(text, index).end()
    return text[end:end + 1]


def _looks_like_credential(text: str, start: int, stop: int) -> bool:
    """Stricter than the shape of a token. Everything unclear counts as a credential."""
    token = text[start:stop]
    if not _looks_like_token_shape(token):
        return False
    word = token.rstrip("!(),.:;?[]{}")
    if len(word) > 64:
        return True
    if _names_a_secret(word) and _next_character(text, stop) in (":", "="):
        return False
    if _CODE_NAME_RE.match(word) and _CODE_WORD_RE.search(word):
        return False
    return len(word) >= 24 or not (re.match(r"[A-Za-z]*\Z", word) or _TWO_WORDS_RE.match(word))


def _credential_end(text: str, index: int, end: int) -> int:
    match = _AUTH_CREDENTIAL_RE.match(text, index, end) if index < end else None
    return match.end() if match else -1


def _has_credential(text: str, start: int, end: int) -> bool:
    return any(_looks_like_credential(text, match.start(), match.end()) for match in _AUTH_CREDENTIAL_RE.finditer(text, start, end))


def _added_quoted_end(text: str, opening: Match[str]) -> int:
    """Return the end of a quoted value, or -1 if the quote ends the text around it."""
    start = opening.end()
    if _BEHIND_CLOSING_QUOTE_RE.match(text, start):
        return -1
    end, _resume = _quoted_value_end(text, start, len(opening.group(1)), opening.group(2))
    if opening.group(2) == "'":
        # A single quote in a JSON string does not go on into the next string.
        at = text.find('"', start, end)
        while at >= 0:
            if text[at - 1] != "\\" and _BEHIND_CLOSING_QUOTE_RE.match(text, at + 1):
                return at
            at = text.find('"', at + 1, end)
    return end


def _is_no_secret(text: str, start: int, end: int, quoted_name: bool) -> bool:
    """Return whether an unquoted value is a list, an object, a variable, a yes or no, or another name."""
    value = text[start:min(end, start + 256)]
    if _NO_SECRET_RE.match(value) or _ONLY_SIGNS_RE.match(value):
        return True
    if quoted_name and _JSON_NUMBER_RE.match(value):
        return True
    following = _next_character(text, end)
    if value[-1] in ":=":
        if following in ("'", '"', "\\") or _NAME_AS_VALUE_RE.match(value[:-1]):
            return True
    elif following in (":", "=") and _NAME_AS_VALUE_RE.match(value):
        return True
    closing = _CLOSING_BRACKETS.get(value[0])
    return (closing is not None and text[end:end + 1] != closing and closing not in value
            and not _looks_like_credential(text, start + 1, end))


def _named_value_spans(text: str, replacement: str) -> List[Span]:
    spans = []  # type: List[Span]
    covered = 0
    for match in _NAMED_VALUE_RE.finditer(text):
        start = match.end()
        if start < covered:
            continue
        name_quote, bracket, sign, line_break, is_list = match.groups()
        opening = _OPENING_QUOTE_RE.match(text, start)
        is_folder = match.group(0)[:4].lower().startswith("pwd") and _FOLDER_RE.match(text, opening.end() if opening else start)
        if is_folder or (replacement and text.startswith(replacement, start)):
            continue
        if opening is not None:
            while opening is not None:
                end = _added_quoted_end(text, opening)
                behind = _BACKSLASHES_RE.match(text, end).end() + 1 if end >= 0 else -1
                # The next line can hold a name of its own: "name": "x"
                if end <= opening.end() or (line_break and _next_character(text, behind) in (":", "=")):
                    break
                spans.append((opening.end(), end, "generic_secret"))
                following = _NEXT_ITEM_RE.match(text, behind) if is_list else None
                opening = _OPENING_QUOTE_RE.match(text, following.end()) if following else None
            continue
        value = None if line_break else _UNQUOTED_VALUE_RE.match(text, start)
        if value is None:
            continue
        end = covered = value.end()
        while end > start and text[end - 1] == "\\":
            end -= 1
        if end == start or _is_no_secret(text, start, end, name_quote in ('"', '\\"')):
            continue
        # In code, a call stands behind an equals sign with blanks: a_token = next(x)
        if sign == "=" and _SPACED_EQUALS_RE.search(match.group(0)) and _CALL_RE.match(text, start, end + 1):
            continue
        # In code, => and := stand in front of all kinds of things.
        if len(sign) == 2 and not name_quote and not bracket and (
            "(" in text[start:end] or not _looks_like_credential(text, start, end)
        ):
            continue
        if text[end:end + 1] == _CLOSING_BRACKETS.get(text[start]):
            end += 1
        spans.append((start, end, "generic_secret"))
    return spans


# A line break inside a header. The next line then starts with a blank.
_FOLD = r"(?:\r\n?|\n|(?:\\+[rn])+)[ \t]+"
_ADDED_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9])authorization(?:\\*[\"'])?\]?[ \t]*(?:=>|:=|[:=])[ \t]*(" + _FOLD + r")?(?:[bu]{1,2}(?=\\*[\"']))?",
    re.IGNORECASE | re.ASCII,
)
_ADDED_SCHEME_RE = re.compile(r"([A-Za-z][A-Za-z0-9-]*)(?:(" + _FOLD + r")|[ \t]+)")
_FOLDED_PARAMETER_RE = re.compile(_FOLD + r"[A-Za-z][A-Za-z0-9_-]{0,64}[ \t]*=")
_BRACKETED_VALUE_RE = re.compile(r"\[[^\s\"',;\\\[\]]+\]|\([^\s\"',;\\()]+\)")
# A name with a value behind it: id: x, id = x or id=x.
_HEADER_FIELD_RE = re.compile(r"[A-Za-z][A-Za-z0-9]{0,23}(?:[_-][A-Za-z0-9]{1,24}){0,4}(?:[ \t]*:[ \t]*|[ \t]+=[ \t]*|=)(?![:=\s])")
_DATE_OR_NUMBER_RE = re.compile(r"[0-9.:/+TZ-]+\Z")


def _parameter_list_end(text: str, line_end: int) -> int:
    """Return the end of parameters, which can go on in the next line if that starts with a blank."""
    end = line_end
    while True:
        last = end - 1
        while last >= 0 and text[last] in " \t":
            last -= 1
        following = _FOLDED_PARAMETER_RE.match(text, end) if text[last:last + 1] == "," else None
        if following is None:
            return end
        end = _header_value_end(text, following.end())


def _added_header_spans(text: str, replacement: str, plain: List[Span]) -> List[Span]:
    """Return the header values. Those behind Bearer or Basic are added to plain as well."""
    spans = []  # type: List[Span]
    covered = 0
    line_end = -1

    def is_mask(index: int) -> bool:
        return bool(replacement) and text.startswith(replacement, index)

    for match in _ADDED_HEADER_RE.finditer(text):
        start = match.end()
        if start < covered or is_mask(start):
            continue
        bracketed = _BRACKETED_VALUE_RE.match(text, start)
        if bracketed and not match.group(1) and _looks_like_credential(text, start + 1, bracketed.end() - 1):
            spans.append((start, bracketed.end(), "authorization_token"))
            continue
        outer = _OPENING_QUOTE_RE.match(text, start)
        if outer is not None:
            start = outer.end()
            end, _resume = _quoted_value_end(text, start, len(outer.group(1)), outer.group(2))
        else:
            if start >= line_end:
                line_end = _header_value_end(text, start)
            end = line_end
        scheme = _ADDED_SCHEME_RE.match(text, start)
        name = scheme.group(1).lower() if scheme else ""
        is_plain_scheme = name in ("bearer", "basic")
        is_known = is_plain_scheme or name in _AUTH_TOKEN_SCHEMES or name in _AUTH_PARAMETER_SCHEMES
        is_folded = bool(match.group(1) or (scheme and scheme.group(2)))
        if is_folded and not is_known:
            continue
        cursor = scheme.end() if scheme else start
        if cursor > end:
            if outer is not None:
                continue
            end = _header_value_end(text, cursor)
        if is_mask(cursor):
            continue
        if name in _AUTH_PARAMETER_SCHEMES:
            if outer is not None:
                continue
            list_end = _parameter_list_end(text, end)
            if list_end > end or (is_folded and "=" in text[cursor:end]):
                spans.append((cursor, list_end, "authorization_token"))
                covered = list_end
            continue
        has_field = False
        for _count in range(0 if is_plain_scheme else 3):
            field = _HEADER_FIELD_RE.match(text, cursor)
            if field is None or field.end() >= end:
                break
            has_field = True
            cursor = field.end()
        opening = None if is_plain_scheme else _OPENING_QUOTE_RE.match(text, cursor)
        if opening is not None and opening.end() < end:
            value_start = opening.end()
            stop = min(_added_quoted_end(text, opening), end)
            if (stop > value_start and not text[value_start].isspace() and not is_mask(value_start)
                    and (is_known or _has_credential(text, value_start, stop))):
                spans.append((value_start, stop, "authorization_token"))
            continue
        if not has_field and not is_folded:
            continue
        stop = _credential_end(text, cursor, end)
        if stop >= 0 and _looks_like_credential(text, cursor, stop) and not _DATE_OR_NUMBER_RE.match(text[cursor:min(stop, cursor + 64)]):
            spans.append((cursor, stop, "authorization_token"))
            covered = stop
            if is_plain_scheme:
                plain.append(spans[-1])
    return spans


_PLAIN_SCHEME_RE = re.compile(r"(?<![A-Za-z0-9_])(?:bearer|basic)[ \t]+", re.IGNORECASE | re.ASCII)
# Some servers use other signs too, for example 12|abc. They count between two parts of the token.
_LONG_TOKEN_RE = re.compile(
    r"[A-Za-z0-9._~+/=-]+(?:[!#$%()*:<>?@\[\]^`{|}]+(?!(?:bearer|basic)[ \t])[._~+/=-]*[A-Za-z0-9][A-Za-z0-9._~+/=-]*)*",
    re.IGNORECASE | re.ASCII,
)
_NUMBERED_TOKEN_RE = re.compile(r"[0-9]+\|")
_OTHER_SIGN_RE = re.compile(r"[^A-Za-z0-9._~+/=|-]")
_HEADER_IN_FRONT_RE = re.compile(r"(?<![A-Za-z0-9_])authorization[\"']?[ \t]*:[ \t]*[\"']?\Z", re.IGNORECASE | re.ASCII)
_PLACEHOLDER_RE = re.compile(r"<[A-Za-z ._-]*>?\Z")
# Everything attached to a Bearer or Basic value belongs to it. A field like ,name=value stays.
# A name has at most two digits. Inside the name a sign and a letter stand behind them, as in http2_stream.
# An address such as ::1 and two like quotes are values too, if nothing else is attached to them.
# Unlike quotes are no empty value: in "\"token=\"" the second one ends the text around the first.
_VALUE_END = r"(?=[.:!?]?(?:[\s\x00-\x1f\x85\"'\\,;&|<>()\[\]{}]|$))"
_ATTACHED_STOP_RE = re.compile(
    r"[\s\x00-\x1f\x85\"'\\<()\[\]{}]|(?<!-)>"
    r"|[,;&|](?!(?:[A-Za-z_.-]{0,32}[0-9]){3})[A-Za-z_](?:[A-Za-z_.-]|[0-9](?=[0-9]?[_.-][A-Za-z])){0,31}[0-9]{0,2}[=:]"
    r"(?=(?:\\*[\"'])?(?:[^\s\x00-\x1f\x85\"'\\,;&|=:.!?<>)\]}]"
    r"|::(?:(?:[0-9A-Fa-f]{1,4}:){0,6}(?:[0-9A-Fa-f]{1,4}|[0-9]{1,3}(?:\.[0-9]{1,3}){3}))?" + _VALUE_END + ")"
    r"|(\\*[\"'])\1" + _VALUE_END + ")"
)
ATTACHED = "attached"  # the kind of such a place
_SENTENCE_SIGNS = ".,;:!?`\u2026\u201c\u201d\u2018\u2019\u00bb\u3001\u3002"


def _is_header_scheme(text: str, index: int) -> bool:
    """Return whether an authorization header, also a quoted one, stands in front of index."""
    return _HEADER_IN_FRONT_RE.search(text, max(0, index - 80), index) is not None


def _attached_spans(text: str, values: Iterable[Span], ends: Sequence[int]) -> List[Span]:
    """Return the Bearer and Basic values up to where they really end. Sentence signs at the very end stay.

    ``ends`` comes from the view and tells a blank that is only a hint from a real one.
    The values are read in the order of their ends, so the text is searched only once for all of them.
    """
    spans = []  # type: List[Span]
    stops = (match.start() for match in _ATTACHED_STOP_RE.finditer(text) if ends[match.start()] != START_HINT)
    stop = last = -1
    for start, end, _kind in sorted(values, key=lambda span: span[1]):
        if stop < end:
            while stop < end:
                stop = next(stops, len(text))
            last = stop
            while last > 0 and text[last - 1] in _SENTENCE_SIGNS:
                last -= 1
        spans.append((start, max(end, last), ATTACHED))
    return spans


def _added_scheme_spans(text: str, replacement: str) -> List[Span]:
    spans = []  # type: List[Span]
    for match in _PLAIN_SCHEME_RE.finditer(text):
        start = match.end()
        in_header = _is_header_scheme(text, match.start())
        opening = _OPENING_QUOTE_RE.match(text, start)
        value_start = opening.end() if opening else start
        value = _LONG_TOKEN_RE.match(text, value_start)
        if value is None:
            if not in_header or opening or text[start:start + 1] not in ("[", "(", "<", "{") or (replacement and text.startswith(replacement, start)):
                continue
            stop = _credential_end(text, start, len(text))
            if stop > start + 1 and _looks_like_credential(text, start + 1, stop) and not _PLACEHOLDER_RE.match(text[start:stop]):
                spans.append((start, stop, "authorization_token"))
            continue
        token = value.group(0)
        if not in_header and not (_looks_like_token_shape(token) and (
            not _OTHER_SIGN_RE.search(token) if opening else _NUMBERED_TOKEN_RE.match(token)
        )):
            continue
        end = _added_quoted_end(text, opening) if opening else value.end()
        if end > value_start:
            spans.append((value_start, end, "authorization_token"))
    return spans


_COOKIE_PAIR_RE = re.compile(r"([\"'])(?:set-)?cookie\1[ \t]*=>[ \t]*(?=[\"'])", re.IGNORECASE | re.ASCII)


def detect_added_spans(text: str, replacement: str = "", ends: Optional[Sequence[int]] = None) -> List[Span]:
    if not _ADDED_HINT_RE.search(text):
        return []
    spans = _named_value_spans(text, replacement)
    plain = []  # type: List[Span]
    spans.extend(_added_header_spans(text, replacement, plain))
    schemes = _added_scheme_spans(text, replacement)
    spans.extend(schemes)
    if ends is not None:
        spans.extend(_attached_spans(text, plain + schemes + detect_auth_scheme_spans(text), ends))
    for match in _COOKIE_PAIR_RE.finditer(text):
        opening = _OPENING_QUOTE_RE.match(text, match.end())
        end = _added_quoted_end(text, opening)
        if end > opening.end():
            spans.append((opening.end(), end, "cookie_header"))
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


_NEXT_LINE_WORD_RE = re.compile(r"[\r\n]+([A-Za-z][A-Za-z0-9-]*:|[^\s\"',;\\]*)")
_PARAMETER_SCHEME_IN_FRONT_RE = re.compile(
    r"authorization[^A-Za-z0-9]{1,16}(?:" + "|".join(sorted(_AUTH_PARAMETER_SCHEMES)) + r")[ \t]+\Z", re.IGNORECASE | re.ASCII
)


def _is_masked_list(text: str, start: int, end: int, replacement: str) -> bool:
    """Return whether a span is a list of Digest parameters, masked in an earlier pass, and one word of the next line.

    Such a mask stands for the whole list, so a header name or an ordinary word is
    not a part of it. What looks like a credential still counts.
    """
    if not text.startswith(replacement, start) or not _PARAMETER_SCHEME_IN_FRONT_RE.search(text, max(0, start - 80), start):
        return False
    following = _NEXT_LINE_WORD_RE.match(text, start + len(replacement))
    if following is None or end > following.end(1):
        return False
    return (following.group(1).endswith(":") or not _looks_like_credential(text, following.start(1), following.end(1)))


def _whole_masks(text: str, spans: Sequence[Span], replacement: str) -> List[Span]:
    """Return the masks from an earlier pass that a span covers only in part."""
    masks = []  # type: List[Span]
    merged = _merge_overlapping_spans(spans)
    at = text.find(replacement)
    index = 0
    while at >= 0:
        end = at + len(replacement)
        while index < len(merged) and merged[index][1] <= at:
            index += 1
        if index < len(merged) and merged[index][0] < end:
            masks.append((at, end, "mask"))
        at = text.find(replacement, end)
    return masks


def _shown_places(length: int, passes: Sequence[Sequence[int]]) -> Sequence[int]:
    """Return the place in the first text of each character of the result, and -1 for the characters of a mask.

    Each pass gives the places in the text that it read, so a character is followed by its place, not by what it says.
    """
    places = range(length)  # type: Sequence[int]
    for step in passes:
        places = [place if place < 0 else places[place] for place in step]
    return places


def _hide_places(result: str, hidden: Sequence[bool], replacement: str) -> str:
    """Return result with one mask for every run of hidden characters, joined with a mask right beside it."""
    pieces = [""]
    start = 0
    for end in range(1, len(result) + 1):
        if end < len(result) and hidden[end] == hidden[start]:
            continue
        piece = replacement if hidden[start] else result[start:end]
        start = end
        if pieces[-1].endswith(replacement) and piece.startswith(replacement):
            piece = piece[len(replacement):]
        if piece:
            pieces.append(piece)
    return "".join(pieces)


def redact_control_insensitive(text: str, *, extra_secrets: Sequence[SecretValue] = (),
                               pii: PIIFlags = PIIFlags(), replacement: str = DEFAULT_REPLACEMENT,
                               codes_stay: bool = False) -> str:
    """Redact secrets, and with the default mask repeat until nothing changes.

    So a text that was redacted before stays as it is. Each pass only masks more.
    A mask of the caller can look like a secret itself, so it gets one pass.

    What is attached to a Bearer or Basic value can be the clue for a later pass.
    So the text is also redacted without that rule. If this hides any place that
    the first result shows, the result shows only the places that both show.
    """
    def run(attached: bool) -> Tuple[str, List[List[int]], bool]:
        output = text
        passes = []  # type: List[List[int]]
        changed = False
        for count in range(9 if replacement == DEFAULT_REPLACEMENT else 1):
            last = output
            if count and not (replacement in last or has_encoded_text(last)):
                break
            output, places, found = _redact_once(last, extra_secrets=extra_secrets, pii=pii, replacement=replacement, codes_stay=codes_stay, attached=attached)
            passes.append(places)
            changed = changed or found
            if output == last:
                break
        return output, passes, changed

    output, passes, changed = run(True)
    if not changed:
        return output
    before, passes_before, _changed = run(False)
    shown = {-1, *_shown_places(len(text), passes)}
    places = _shown_places(len(text), passes_before)
    if shown <= {-1, *places}:
        return output
    return _hide_places(before, [place not in shown for place in places], replacement)


def _redact_once(text: str, *, extra_secrets: Sequence[SecretValue], pii: PIIFlags, replacement: str, codes_stay: bool,
                 attached: bool) -> Tuple[str, List[int], bool]:
    """Redact secrets even when codes or unsafe characters interrupt them.

    Detection runs on views of the text without terminal codes and invisible
    characters. Matches are then mapped back to the original string, so the
    redaction consumes the codes along with the secret instead of leaking
    fragments. Codes elsewhere are removed too, unless ``codes_stay`` is set.
    Also returns the place of each character, and whether something attached was hidden.
    """
    replacement = validate_replacement(replacement)
    hint_digits = pii.email or pii.luhn_card or pii.ssn or pii.ipv4
    include_raw = codes_stay or any(view_needed(secret.text) for secret in extra_secrets)
    extra_secrets = _visible_secrets(extra_secrets)
    original_spans = []  # type: List[Span]
    positions = terminal_free_positions(text)
    for view, lines_apart in _detection_views(text, positions, hint_digits, include_raw):
        spans = detect_secret_spans(view.text, extra_secrets=extra_secrets, pii=pii, include_cookie=lines_apart, replacement=replacement)
        if lines_apart:
            spans.extend(detect_added_spans(view.text, replacement, view.ends if attached else None))
        for start, end, kind in spans:
            if start < end:
                original_start, original_end = original_span(view, start, end)
                if not lines_apart and kind == "authorization_token" and _is_masked_list(text, original_start, original_end, replacement):
                    continue
                original_spans.append((original_start, original_end, kind))
    original_spans.extend(_whole_masks(text, original_spans, replacement))
    # Every span counts in full. Dropping one that overlaps another would leave a part of it readable.
    output, places = _put_masks(text, original_spans, replacement, range(len(text)) if codes_stay else positions)
    return output, places, any(kind == ATTACHED for _start, _end, kind in original_spans)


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
        spans = detect_secret_spans(view.text, include_cookie=lines_apart)
        if lines_apart:
            spans.extend(detect_added_spans(view.text))
        kinds.update(kind for _start, _end, kind in spans)
    return sorted(kinds)
