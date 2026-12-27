"""Bearer and Basic values that hold other signs. token-signs.json is the same file in logcage."""
import json
import os
import time

from helpers import PylogcageTestCase
from pylogcage import redact_secrets

MASK = "[REDACTED]"
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "token-signs.json"), encoding="utf-8") as handle:
    SHARED = json.load(handle)


def only_hides_more(released, output):
    """Return whether output is the released output with some more text behind the masks."""
    released = released.replace(MASK, "\0")
    first, *middle = output.split(MASK)
    if not middle:
        return released == output
    last = middle.pop()
    if not released.startswith(first) or not released.endswith(last):
        return False
    at = len(first)
    for part in middle:
        at = released.find(part, at + 1)
        if at < 0:
            return False
        at += len(part)
    return at < len(released) - len(last)


def is_json(text):
    try:
        json.loads(text)
    except ValueError:
        return False
    return True


class TokenSignsTests(PylogcageTestCase):
    def test_shared_cases(self):
        for text, expected in SHARED["cases"]:
            for mask in (MASK, "***"):
                with self.subTest(text=text, mask=mask):
                    text_in = text.replace("{aws}", "AK" + "IA" + "ABCDEFGH12345678").replace("{R}", mask)
                    output = redact_secrets(text_in, replacement=mask)
                    self.assertEqual(output, expected.replace("{R}", mask))
                    self.assertEqual(redact_secrets(output, replacement=mask), output)

    def test_seeded_lines_against_the_released_results(self):
        for text, released, expected in SHARED["seeded"]:
            with self.subTest(text=text):
                output = redact_secrets(text)
                self.assertEqual(output, expected)
                self.assertTrue(only_hides_more(released, output))
                self.assertEqual(redact_secrets(output), output)
                self.assertTrue(is_json(output) or not is_json(text))

    def test_second_run_with_a_mask_that_reads_like_a_token(self):
        for text in ("Bearer abc12345:x. end", "Authorization: Bearer abc12345,x(a|b=1 end", "Bearer abc12345:x\nServer started"):
            with self.subTest(text=text):
                output = redact_secrets(text, replacement="REDACTED")
                self.assertNotIn("x", output)
                self.assertEqual(redact_secrets(output, replacement="REDACTED"), output)

    def test_time_grows_with_the_length(self):
        def seconds(first, unit, size):
            line = first + (unit * size)[:size]
            started = time.perf_counter()
            redact_secrets(line)
            return time.perf_counter() - started

        for first, unit in (("https://a.test/", "Bearer abc12345:x/"), ("https://a.test/Bearer abc12345", "/Bearer:x"),
                            ("Bearer abc12345", ",a_b"), ("Authorization: Bearer abc12345", ",x(a"), ("Bearer abc12345", "%2Ftoken=")):
            with self.subTest(unit=unit):
                short = min(seconds(first, unit, 10000) for _ in range(3))
                # Eight times the length. A quadratic scan would take 64 times as long.
                self.assertLess(seconds(first, unit, 80000), 30 * short + 0.5)
