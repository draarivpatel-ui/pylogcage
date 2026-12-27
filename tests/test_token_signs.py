"""Bearer and Basic values that hold other signs. token-signs.json is the same file in logcage."""
import json
import os
import time

from helpers import PylogcageTestCase
from pylogcage import redact_secrets, sanitize_log_line
from pylogcage.redactor import _Pass, _shown_places

MASK = "[REDACTED]"
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "token-signs.json"), encoding="utf-8") as handle:
    SHARED = json.load(handle)


def only_hides_more(released, output, mask=MASK):
    """Return whether output is the released output with some more text behind the masks."""
    released = released.replace(mask, "\0")
    first, *middle = output.split(mask)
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

    def test_what_a_later_pass_hides_stays_hidden(self):
        for text, expected, _javascript in SHARED["later_passes"]:
            with self.subTest(text=text):
                text = text.replace("{aws}", "AK" + "IA" + "ABCDEFGH12345678")
                self.assertEqual(redact_secrets(text), expected)
                self.assertEqual("Zz9" in sanitize_log_line(text), "Zz9" in expected)
                self.assertEqual(redact_secrets(expected), expected)

    def test_characters_are_compared_by_place(self):
        def shown(start, end):
            return _shown_places("ab ab", [_Pass("ab ab", [(start, end, "x")], range(5), False)], "*")

        self.assertEqual((shown(0, 2), shown(3, 5)), ({2, 3, 4}, {0, 1, 2}))
        # A second pass reads "* ab", and hides the b and the mask.
        passes = [_Pass("ab ab", [(0, 2, "x")], range(5), False), _Pass("* ab", [(0, 1, "x"), (3, 4, "x")], range(4), False)]
        self.assertEqual(_shown_places("ab ab", passes, "*"), {2, 3})

    def test_second_run_with_a_mask_that_reads_like_a_token(self):
        for text in ("Bearer abc12345:x. end", "Authorization: Bearer abc12345,x(a|b=1 end", "Bearer abc12345:x\nServer started"):
            with self.subTest(text=text):
                output = redact_secrets(text, replacement="REDACTED")
                self.assertNotIn(":x", output)
                self.assertTrue(only_hides_more(output, redact_secrets(output, replacement="REDACTED"), "REDACTED"))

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
