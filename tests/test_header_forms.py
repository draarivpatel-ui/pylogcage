import json
import time
import unittest

from pylogcage import redact_secrets, sanitize_log_line

R = "[REDACTED]"
V = "Xq7mW2p9Zv8Q"



class HeaderFormTests(unittest.TestCase):
    def check(self, *cases, **options):
        """Each line is checked as text and as a log line, and again after a second pass."""
        for line, expected in cases:
            with self.subTest(line=line):
                output = redact_secrets(line, **options)
                self.assertEqual(output, expected)
                self.assertEqual(redact_secrets(output, **options), expected)
                if "\n" not in line:
                    self.assertEqual(sanitize_log_line(line, **options), expected)

    def assertKept(self, *lines):
        self.check(*((line, line) for line in lines))

    def test_quoted_credential_behind_a_scheme(self):
        for scheme in ("Token", "ApiKey", "Custom", "Bearer", "Basic"):
            for quote in ('"', "'", '\\"'):
                for name in ("Authorization: ", "proxy-authorization="):
                    start = name + scheme + " " + quote
                    self.check((start + V + quote + " x", start + R + quote + " x"))
        self.check(
            (json.dumps({"m": 'Authorization: Token "' + V + '"', "n": 1}), json.dumps({"m": 'Authorization: Token "' + R + '"', "n": 1})),
            ('Authorization: Token "ab cd"', 'Authorization: Token "' + R + '"'),
            ('Authorization: Custom "id ' + V + '"', 'Authorization: Custom "' + R + '"'),
            ('Authorization: Token "' + V, 'Authorization: Token "' + R),
            ('Bearer "' + V + '"', 'Bearer "' + R + '"'),
            ("Authorization: Bearer [" + V + "]", "Authorization: Bearer " + R),
        )

    def test_bearer_token_with_other_signs(self):
        self.check(
            ("Authorization: Bearer 12|" + V + " x", "Authorization: Bearer " + R + " x"),
            ("Bearer 12|" + V + ", x", "Bearer " + R + ", x"),
            ('Authorization: Bearer "12|' + V + '"', 'Authorization: Bearer "' + R + '"'),
            ('Bearer "12|' + V + '"', 'Bearer "' + R + '"'),
            ("Authorization: Basic a!b$c)d", "Authorization: Basic " + R),
            ("(Authorization: Bearer " + V + ").", "(Authorization: Bearer " + R + ")."),
        )
        self.check(('-H "Authorization: JWT ' + V + '" https://a.test/v5/profile/', '-H "Authorization: JWT ' + R + '" https://a.test/v5/profile/'))
        self.check(("[Basic Tutorial](https://a.test/basics/1)", "[Basic " + R + "](https://a.test/basics/1)"))
        self.assertKept("[basic setup](https://a.test/docs/8/basic-setup)", "Authorization: Bearer <token>`, or `x`", "Basic auth(user) is on", "bearer of: news", "Basic auth(s)")

    def test_name_behind_a_scheme(self):
        self.check(
            ("Authorization: Token user: " + V, "Authorization: Token user: " + R),
            ("Authorization: Token user = " + V, "Authorization: Token user = " + R),
            ("Authorization: Custom id = " + V, "Authorization: Custom id = " + R),
            ('Authorization: Custom x-id: "' + V + '"', 'Authorization: Custom x-id: "' + R + '"'),
            ("Authorization: Bot sig:'" + V + "', a", "Authorization: Bot sig:'" + R + "', a"),
            ("authorization: id: " + V, "authorization: id: " + R),
            ("Authorization: Token abcdefgh: invalid", "Authorization: Token " + R + " " + R),
            ("Authorization: Token abc123def: " + V, "Authorization: Token " + R + " " + R),
            ("Authorization: abc123def456: invalid", "Authorization: " + R + " invalid"),
        )

    def test_value_in_brackets(self):
        self.check(
            ("Authorization: [abc123def456]", "Authorization: " + R),
            ("Authorization: [abc123def456], x", "Authorization: " + R + ", x"),
            ("Authorization: (abc123def456)", "Authorization: (" + R + ")"),
            ("Authorization: [Token abc123def456]", "Authorization: [Token " + R + "]"),
            ("Authorization: " + R + " x", "Authorization: " + R + " x"),
        )
        self.check(("Authorization: [abc123def456]", "Authorization: ***"), replacement="***")
        self.check(("Authorization: abc123def456", "Authorization: <a mask>"), replacement="<a mask>")

    def test_ordinary_text_is_kept(self):
        self.assertKept(
            'authorization: failed "some message"', "authorization: denied for 'bob'", '{"m":"Authorization: Token ","a":"b"}',
            '{"m":"Authorization: Custom "}', '{"a":"use Bearer ","b":"c"}', 'authorization: reason: "not allowed"',
            "Authorization: Bearer $GH_TOKEN", "Authorization: Basic ${header}", "K=<changeme>", "API_KEY={Your key here}", "TOKEN=<your-token>",
            "Authorization:\\nHost: a.test", "u=https%3A%2F%2Fa.test%2Fx&t=12%3A30", "100%3D%", "f(token=" + R + ").then(y)",
        )

    def test_key_name_as_a_value(self):
        self.check(
            ("token: password: " + V, "token: " + R + " " + R),
            ("api_key=token = " + V, "api_key=" + R + " = " + R),
            ('secret="token": ' + V, 'secret="' + R + '": ' + R),
            ('{"password\\":\\"a b token":"' + V + '"}', '{"password\\":\\"' + R + '":"' + R + '"}'),
        )

    def test_value_that_holds_a_bracket(self):
        for value in ("p]ss" + V, "p)ss" + V, "p}ss" + V, "p<ss" + V, "p>ss" + V, "p[ss" + V):
            self.check(("password=" + value + " x", "password=" + R + " x"))
        self.check(
            ("f(password=" + V + ").then(y)", "f(password=" + R + ").then(y)"), ("{a: {token: " + V + "}}", "{a: {token: " + R + "}}"),
            ("[token=" + V + "]: x", "[token=" + R + "]: x"), ("[a](b?token=" + V + ")](c)", "[a](b?token=" + R + ")](c)"),
            ("x-token:${TOKEN}@a.test/b", "x-token:" + R + "}@a.test/b"), ("${PASSWORD:-abc}@a.test", "${PASSWORD:" + R + "}@a.test"),
            ("token = os.environ['A']", "token = " + R + "['A']"), ("password=(" + V + ") x", "password=" + R + " x"),
        )
        self.assertKept('{"password": {"type": "string"}}', "password: []", "token={}")

    def test_written_line_break_in_front_of_a_value(self):
        for br in ("\\n", "\\r\\n", "\\t"):
            self.check(
                ("Authorization:" + br + " Token " + V, "Authorization:" + br + " Token " + R),
                ("Authorization" + br + " = " + V, "Authorization" + br + " = " + R),
                ('"password"' + br + ': "' + V + ' x"', '"password"' + br + ': "' + R + '"'),
                ("api_key:" + br + '  "' + V + ' x"', "api_key:" + br + '  "' + R + '"'),
            )
        for name in ("Token", "Bearer", "Basic"):
            self.check(("Authorization: " + name + "\\n " + V + " x", "Authorization: " + name + "\\n " + R + " x"))

    def test_folded_parameters(self):
        for br in ("\n", "\r\n", "\\n", "\\r\\n"):
            line = 'Authorization: Digest username="u",' + br + '  realm="r",' + br + '  response="' + V + '"' + br + "Host: x"
            self.check((line, "Authorization: Digest " + R + br + "Host: x"))

    def test_code_cut_off_in_front_of_a_sign(self):
        for code in ("\x1b[3", "\x1b[1;3", "\x9b3"):
            for line in ("password" + code + "=" + V, "Authorization" + code + ": " + V):
                self.assertNotIn(V, sanitize_log_line(line))
                self.assertEqual(redact_secrets(line, strip_terminal=False), line.replace(V, R))

    def test_percent_encoded_text(self):
        self.check(
            ("GET /cb?u=https%3A%2F%2Fa.test%2F%3Ftoken%3D" + V + "%26b%3D1&c=2 HTTP/1.1", "GET /cb?u=https%3A%2F%2Fa.test%2F%3Ftoken%3D" + R + "%26b%3D1&c=2 HTTP/1.1"),
            ("u=https%3a%2f%2fbob%3a" + V + "%40a.test x", "u=https%3a%2f%2f" + R + "%40a.test x"),
            ("q=%7B%22password%22%3A%22" + V + "%20x%22%7D&n=1", "q=%7B%22password%22%3A%22" + R + "%22%7D&n=1"),
            ("h=Authorization%3A+Token+" + V + "&n=1", "h=Authorization%3A+Token+" + R + "&n=1"),
            ("q=Bearer%20" + V + "&n=1", "q=Bearer%20" + R + "&n=1"),
            ("h=Cookie%3A%20sid%3D" + V + "%3B%20a%3Db&n=1 HTTP/1.1", "h=Cookie%3A%20" + R + "&n=1 HTTP/1.1"),
        )

    def test_time_stays_near_linear(self):
        for unit in ("authorization: Token 'a ", "authorization: ab = ", "authorization: [", "a=", "a1b2c3d4: ", "token=", "%3D", "token%3A", "password=)", "a!", "a=b,\\n "):
            line = ("authorization: Token " + unit * 100000)[:100000]
            started = time.monotonic()
            redact_secrets(line)
            self.assertLess(time.monotonic() - started, 6.0, unit)


if __name__ == "__main__":
    unittest.main()
