import io
import json
import logging
import time
import unittest

from pylogcage import LogCage, LogCageFilter, SafeJsonFormatter, SafeTextFormatter
from pylogcage import format_safe_json_log, redact_secrets, sanitize_log_line, sanitize_record
from pylogcage.audit import audit_stream

E = "\x1b"
PART = "a1B2"
TOKEN = "ghp_" + PART * 9
LONG = PART * 8
R = "[REDACTED]"
EXTRA = "zz-" + LONG

SECRETS = (
    TOKEN,
    "eyJ" + PART * 5 + "." + PART * 6 + "." + PART * 8,
    "sk-ant-" + PART * 10,
    "AIza" + PART * 8 + "a1B",
    "Bearer " + LONG,
    "Authorization: Basic " + LONG + "==",
    "password=" + PART * 3,
    '"api_key":"' + LONG + '"',
    "Cookie: sid=" + LONG,
    "https://user:" + LONG + "@example.test/x",
    'Proxy-Authorization: Digest username="u", response="' + LONG + '"',
    "-----BEGIN RSA PRIVATE KEY-----\n" + LONG + "\n-----END RSA PRIVATE KEY-----",
    EXTRA,
)

CODES = {
    "colour": E + "[31m", "reset": E + "[0m", "short": E + "[m", "rgb": E + "[38;2;255;100;0m", "clear": E + "[K",
    "cursor": E + "[2A", "position": E + "[12;40H", "shape": E + "[0 q", "charset": E + "(B", "save": E + "7",
    "colour8bit": "\x9b32m", "link": E + "]8;;https://e.test/" + E + "\\", "link_bel": E + "]8;;https://e.test/\x07",
    "title": E + "]0;title\x07", "link8bit": "\x9d8;;https://e.test\x9c", "device": E + "Pq#0" + E + "\\",
    "zero_width": "\u200b", "bom": "\ufeff", "bidi": "\u202e", "nul": "\0", "tag": "\U000e0041", "filler": "\u3164",
    "written": "\\u001b[32m", "written_hex": "\\x1b[1;31m", "written_octal": "\\033[0m", "written_twice": "\\\\u001b[0m",
    "caret": "^[[32m", "without_escape": "[32m", "several": E + "[1m\u200b\x9b0m",
    "half_start": E + "[", "half_link": E + "]8;;",
}

BREAKS = ("\\n", "\\t", "\\r", "\\r\\n", "\\\\n", "\\u000a", "\n", "\r\n", "\t", "%0A")


def core_outputs(text):
    return (
        redact_secrets(text, strip_terminal=False, extra_secrets=[EXTRA]),
        redact_secrets(text, extra_secrets=[EXTRA]),
        sanitize_log_line(text, mode="strip", extra_secrets=[EXTRA]),
    )


def outputs(text):
    options = {"extra_secrets": [EXTRA]}
    cage = LogCage(**options)
    record = logging.makeLogRecord({"msg": text, "levelname": "INFO", "name": "app"})
    filtered = logging.makeLogRecord({"msg": text, "levelname": "INFO", "name": "app"})
    LogCageFilter(cage=cage).filter(filtered)
    return (
        redact_secrets(text, **options),
        redact_secrets(text, strip_terminal=False, **options),
        cage.redact(text),
        sanitize_log_line(text, **options),
        sanitize_log_line(text, mode="strip", **options),
        sanitize_log_line(text, max_length=40, **options),
        str(sanitize_record({"a": [text], text: 1}, **options)),
        format_safe_json_log("INFO", text, {"a": text}, **options),
        SafeTextFormatter("%(message)s", cage=cage).format(record),
        SafeJsonFormatter(cage=cage).format(record),
        filtered.getMessage(),
    )


class TerminalCodeTests(unittest.TestCase):
    def assertHidden(self, text, everywhere=True):
        for number, output in enumerate(outputs(text) if everywhere else core_outputs(text)):
            self.assertNotIn(PART, output, (number, text))

    def test_secrets_around_codes(self):
        for name, code in CODES.items():
            with self.subTest(name):
                for secret in SECRETS:
                    at = len(secret) * 7 // 10
                    everywhere = secret == TOKEN
                    self.assertHidden("x\n" + code + secret + " y", everywhere)
                    self.assertHidden("INFO" + code + secret + code + " y", everywhere)
                    self.assertHidden("x " + secret[:at] + code + secret[at:] + code + " y", everywhere)
                    self.assertHidden("INFO" + code + secret[:at] + code + secret[at:] + " y", everywhere)

    def test_secrets_after_written_and_real_breaks(self):
        for text in BREAKS:
            with self.subTest(text):
                for secret in SECRETS:
                    self.assertHidden("first" + text + secret)
                    self.assertHidden('{"msg":"first' + text + secret)

    def test_codes_stay_only_when_asked(self):
        text = "x\n" + E + "[32m" + TOKEN + E + "[0m y"
        self.assertEqual(redact_secrets(text), "x\n" + R + " y")
        self.assertEqual(redact_secrets(text, strip_terminal=False), "x\n" + E + "[32m" + R + E + "[0m y")
        self.assertEqual(redact_secrets("x " + E + "[31" + TOKEN), "x " + R)
        link = E + "]8;;https://e.test" + E + "\\" + TOKEN + E + "]8;;" + E + "\\"
        self.assertEqual(redact_secrets(link, strip_terminal=False), link.replace(TOKEN, R))

    def test_ordinary_coloured_text_is_unchanged(self):
        for text, escaped, stripped in (
            (E + "[32mINFO" + E + "[0m user bob logged in\n", "INFO user bob logged in\\n", "INFO user bob logged in"),
            ("\x9b1mDone\x9b0m in 5s", "Done in 5s", "Done in 5s"),
            (E + "]8;;https://e.test/a?b=1" + E + "\\docs" + E + "]8;;" + E + "\\ ok", "docs ok", "docs ok"),
            ("50%\r100%" + E + "[K", "50%\\r100%", "50%100%"),
            ("C:\\new\\temp\\notes.txt [31m", "C:\\new\\temp\\notes.txt [31m", "C:\\new\\temp\\notes.txt [31m"),
            ("zero\u200bwidth \\u001b[1mbold", "zero\\u200bwidth \\u001b[1mbold", "zerowidth \\u001b[1mbold"),
            ("half " + E + "[31", "half ", "half "),
        ):
            self.assertEqual(sanitize_log_line(text), escaped)
            self.assertEqual(sanitize_log_line(text, mode="strip"), stripped)
            self.assertEqual(redact_secrets(text, strip_terminal=False), text)

    def test_sensitive_key_names_with_codes(self):
        for key in (E + "[31mpass\u200bword" + E + "[0m", "\\u001b[31mpassword", "db_pass" + E + "[1mword\u200b"):
            for mode in ("escape", "strip"):
                self.assertNotIn(PART, str(sanitize_record({key: PART}, mode=mode)), key)
        self.assertEqual(list(sanitize_record({"us\u200ber" + E + "[0m": PART}, redact_paths=["user"]).values()), [R])
        self.assertEqual(sanitize_record({E + "[1mdrop\u200bme": PART}, drop_keys=["dropme"]), {})

    def test_overlapping_matches_leave_no_part(self):
        self.assertEqual(sanitize_log_line("x 1-one-two-three y", extra_secrets=["1-one-two", "two-three"]), "x " + R + " y")
        self.assertEqual(sanitize_log_line("password=abcx def", extra_secrets=["x def"]), "password=" + R)

    def test_caller_secret_with_invisible_characters(self):
        secret = "my\u200bown" + PART + "\tvalue"
        for text in ("x" + E + "[1m" + secret, secret[:8] + E + "[1m" + secret[8:], secret.replace("\u200b", "")):
            self.assertNotIn(PART, sanitize_log_line(text, extra_secrets=[secret]), text)
        self.assertEqual(sanitize_log_line("banana\u200b", extra_secrets=["a\u200b"]), "banan" + R)

    def test_pii_behind_codes(self):
        text = "card" + E + "[1m4111 1111 1111 1111" + E + "[0m\\nssn" + E + "[1m123-45-6789 ip\\t10.0.0.7 b" + E + "[1mob@example.test"
        output = sanitize_log_line(text, redact_pii=True)
        for value in ("4111", "6789", "10.0", "example"):
            self.assertNotIn(value, output)

    def test_text_after_a_written_break_behind_a_digest_header_is_kept(self):
        line = json.dumps('Proxy-Authorization: Digest username="A\\b", response="' + LONG + '"\r\nHost: a=b')
        output = sanitize_log_line(line)
        self.assertNotIn(PART, output)
        self.assertTrue(output.endswith('\\r\\nHost: a=b"'), output)
        self.assertEqual(sanitize_log_line(output), output)

    def test_lines_after_a_cookie_header_survive_filter_and_formatter(self):
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.addFilter(LogCageFilter())
        handler.setFormatter(SafeTextFormatter("%(levelname)s %(message)s"))
        logger = logging.Logger("codes")
        logger.addHandler(handler)
        logger.warning("GET /\nCookie: sid=" + LONG + "\nHost: a")
        self.assertEqual(stream.getvalue(), "WARNING GET /\\nCookie: " + R + "\\nHost: a\n")

    def test_a_mask_does_not_bring_back_text_after_an_open_code(self):
        for start in ("\x9d", E + "]", E + "P"):
            self.assertEqual(sanitize_log_line("a " + start + TOKEN + " hidden"), "a ")
            self.assertEqual(sanitize_log_line("a " + TOKEN[:20] + start + TOKEN[20:] + " hidden"), "a " + R)

    def test_audit_reports_secrets_behind_codes(self):
        for text in ("INFO" + E + "[0m" + TOKEN, "x\\n" + TOKEN, "x " + E + "[31" + TOKEN):
            self.assertEqual(audit_stream(io.BytesIO(text.encode())).counts["secret_leak"], 1, text)

    def test_time_stays_near_linear(self):
        for unit in (E + "[31m", E + "[", E + "]8;;", "\x9d", "\\", "\\n", E + "[m_", "authorization: x\n", "\\npassword=x"):
            started = time.monotonic()
            output = redact_secrets((unit * 100000)[:100000] + " " + TOKEN, strip_terminal=False)
            self.assertNotIn(PART, output, unit)
            self.assertLess(time.monotonic() - started, 12.0, unit)


if __name__ == "__main__":
    unittest.main()
