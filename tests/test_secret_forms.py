import io
import json
import logging
import time
import unittest
from collections import namedtuple
from urllib.parse import quote, quote_plus

from pylogcage import LogCageFilter, sanitize_log_line, sanitize_record
from pylogcage.audit import audit_stream

SECRET = "hunter2zz"


class SecretFormTests(unittest.TestCase):
    def assertHidden(self, line, **options):
        result = sanitize_log_line(line, **options)
        self.assertNotIn(SECRET, result, line)
        self.assertIn("[REDACTED]", result)
        return result

    def test_quoted_forms_of_other_languages(self):
        for line in (
            json.dumps({"body": json.dumps({"password": SECRET})}),
            json.dumps(json.dumps({"body": json.dumps({"password": SECRET})})),
            repr({b"password": SECRET.encode()}), "password=b'hunter2zz'",
            '{"password"=>"hunter2zz"}', '{:password=>"hunter2zz"}', "[password] => hunter2zz",
            'password := "hunter2zz"', '{"password": ["hunter2zz"]}', "{'password': ('x', 'hunter2zz')}",
        ):
            self.assertHidden(line)

    def test_text_after_a_nested_value_is_kept(self):
        line = json.dumps({"body": json.dumps({"password": SECRET, "user": "bob"}), "level": "info"})
        body = json.loads(self.assertHidden(line))
        self.assertEqual(json.loads(body["body"]), {"password": "[REDACTED]", "user": "bob"})
        self.assertEqual(body["level"], "info")
        self.assertEqual(sanitize_log_line('password="a\\"b" next=1'), 'password="[REDACTED]" next=1')

    def test_authorization_schemes(self):
        for value in ("Token hunter2zz", "ApiKey hunter2zz", "hunter2zz", 'Digest username="m", response="hunter2zz"', 'OAuth oauth_token="hunter2zz"'):
            self.assertHidden("Authorization: " + value)
            self.assertHidden("Proxy-Authorization: " + value)
            self.assertHidden(json.dumps({"Authorization": value}))

    def test_ordinary_authorization_text_is_kept(self):
        for line in ("Authorization: required for this endpoint", "authorization failed for user bob", "Token refreshed successfully",
                     "authorization: denied", "the password was changed", "cookies => none set", "a := b", "x => y"):
            self.assertEqual(sanitize_log_line(line), line)

    def test_quoted_cookie_headers(self):
        self.assertHidden('{"Cookie": "session=hunter2zz"}')
        self.assertHidden("{'Set-Cookie': 'sid=hunter2zz; Path=/'}")

    def test_a_cookie_header_that_only_starts_with_a_quote(self):
        for line in ('Cookie: ""; session=hunter2zz', "Cookie: ''; session=hunter2zz", 'Cookie: "a=1"; session=hunter2zz',
                     'Set-Cookie: "theme"; sid=hunter2zz', 'Cookie: "\\"""; sid=hunter2zz'):
            self.assertHidden(line)

    def test_a_mapping_under_a_secret_key_keeps_its_key_names(self):
        line = '{"password": {"type": "string"}}'
        self.assertNotIn('{"[REDACTED]"', sanitize_log_line(line))

    def test_long_vendor_tokens(self):
        for token in ("pypi-AgEIcHlwaS5vcmcC" + "aB3_" * 45 + SECRET, "sk-" + "aB3d" * 40 + SECRET):
            self.assertHidden("using " + token)

    def test_extra_secret_in_any_percent_encoding(self):
        secret = "p/ss! (x)&y"
        for form in (quote(secret), quote(secret, safe=""), quote_plus(secret), quote(secret, safe="!'()*~"), quote(secret, safe="").lower()):
            self.assertEqual(sanitize_log_line("v " + form + " w", extra_secrets=[secret]), "v [REDACTED] w")

    def test_numbers_and_named_tuples_in_records(self):
        record = sanitize_record({"card": 4111111111111111, "pin": 12345678, "n": 7}, redact_pii=True, extra_secrets=["12345678"])
        self.assertEqual(record, {"card": "[REDACTED]", "pin": "[REDACTED]", "n": 7})
        login = namedtuple("Login", "user password")("bob", SECRET)
        self.assertEqual(sanitize_record({"c": login})["c"], ["bob", "[REDACTED]"])

    def test_filter_applies_key_names_to_extra_fields(self):
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.addFilter(LogCageFilter())
        handler.setFormatter(logging.Formatter("%(message)s %(password)s %(user)s"))
        logger = logging.Logger("secret-forms")
        logger.addHandler(handler)
        fields = {"msg": "hi", "levelno": logging.WARNING, "password": SECRET, "user": "bob"}
        logger.handle(logging.makeLogRecord(fields))
        self.assertEqual(stream.getvalue(), "hi [REDACTED] bob\n")

    def test_time_stays_near_linear(self):
        for unit in ("\\", '\\"', 'password="\\', "authorization: ", "authorization:x ", "password=[\"", "password=['a',"):
            started = time.monotonic()
            sanitize_log_line((unit * 200000)[:200000])
            self.assertLess(time.monotonic() - started, 6.0, unit)

    def test_lines_after_a_digest_header_are_kept(self):
        result = sanitize_log_line('Authorization: Digest username="m", response="hunter2zz"\nHost: example.com\nGET /ok')
        self.assertNotIn(SECRET, result)
        self.assertTrue(result.endswith("Host: example.com\\nGET /ok"), result)

    def test_timestamps_are_not_card_numbers(self):
        for value in range(1766500000000, 1766500000100):
            self.assertEqual(sanitize_record({"ts": value}, redact_pii=True), {"ts": value})

    def test_filter_paths_may_start_inside_the_extra_value_or_at_its_name(self):
        for path in ("session", "auth.session"):
            record = logging.makeLogRecord({"msg": "hi", "auth": {"session": SECRET, "ok": 1}})
            LogCageFilter(redact_paths=[path]).filter(record)
            self.assertEqual(record.auth, {"session": "[REDACTED]", "ok": 1})

    def test_invisible_characters_do_not_split_a_key(self):
        for cp in (0x034F, 0x115F, 0x1160, 0x17B4, 0x180B, 0x3164, 0xFFA0):
            self.assertHidden("pass" + chr(cp) + "word=hunter2zz")

    def test_windows_line_endings_are_line_endings(self):
        self.assertEqual(audit_stream(io.BytesIO(b"one\r\ntwo\r\n")).findings, ())
        self.assertNotEqual(audit_stream(io.BytesIO(b"one\rtwo\r\n")).findings, ())


if __name__ == "__main__":
    unittest.main()
