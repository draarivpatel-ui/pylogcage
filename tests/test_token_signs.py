"""Bearer and Basic values that hold other signs. token-signs.json is the same file in logcage."""
import json
import os
import time

from helpers import PylogcageTestCase, run_cli
from pylogcage import LogCage, redact_secrets, sanitize_log_line
from pylogcage.redactor import _hide_places, _put_masks, _shown_places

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

    def test_one_value_cannot_keep_the_rest_of_another_readable(self):
        value = "Bearer abc12345:Yy8secretXYZ789"
        other = "Bearer abc12345:" + "AK" + "IA" + "ABCDEFGH12345678" + "bearer Zz9secretXYZ789"
        for text in (value + " " + other, other + "\n" + value + " end", json.dumps({"a": value, "b": other, "c": [value]})):
            for function in (redact_secrets, sanitize_log_line):
                with self.subTest(text=text, function=function.__name__):
                    output = function(text)
                    self.assertNotIn("Yy8", output)
                    self.assertNotIn("Zz9", output)
                    self.assertTrue(is_json(output) or not is_json(text))

    def test_characters_are_compared_by_place(self):
        def places(text, spans):
            return _put_masks(text, [span + ("x",) for span in spans], "*", range(len(text)))[1]

        self.assertEqual((places("ab ab", [(0, 2)]), places("ab ab", [(3, 5)])), ([-1, 2, 3, 4], [0, 1, 2, -1]))
        # A second pass reads "* ab", and hides the b and the mask.
        self.assertEqual(_shown_places(5, [places("ab ab", [(0, 2)]), places("* ab", [(0, 1), (3, 4)])]), [-1, 2, 3, -1])
        # Hidden characters and the masks beside them become one mask. Other masks stay.
        self.assertEqual(_hide_places("*ab* c* *", [False, True, True] + [False] * 6, "*"), "* c* *")
        self.assertEqual(_hide_places("ab*c", [False, True, False, True], "*"), "a*")

    def test_each_character_has_a_place_when_a_code_cuts_a_mask(self):
        # A code takes the first characters of the mask with it, one in the middle, all of them, or none.
        for kept, output, places in (
            ([0, 3, 4], "a***b", [0, -1, -1, -1, 4]),
            ([0, 1, 3, 4], "a***b", [0, -1, -1, -1, 4]),
            ([0, 4], "ab", [0, 4]),
            ([0, 1, 2, 3, 4], "a***b", [0, 1, 2, 3, 4]),
        ):
            with self.subTest(kept=kept):
                self.assertEqual(_put_masks("a***b", [(1, 4, "mask")], "***", kept), (output, places))

    def test_an_old_mask_over_the_end_of_a_terminal_code(self):
        code, tail = "\x1b[0;31", "abc12345:Zz9secretXYZ789"
        cage = LogCage()
        functions = (redact_secrets, sanitize_log_line, cage.redact, cage.sanitize_line, cage.sanitize_log_line)
        for text, expected in (
            ("Bearer " + code + MASK + tail, "Bearer [REDACTED]" + tail),
            ("Basic \x9b0;31" + MASK + tail, "Basic [REDACTED]" + tail),
            ("authorization=Bearer \x1b(" + MASK + tail, "authorization=Bearer [REDACTED]" + tail),
            ("Bearer " + code + MASK + MASK + tail, "Bearer [REDACTED][REDACTED]" + tail),
            ("Bearer " + code + MASK + code + MASK + tail, "Bearer [REDACTED]REDACTED]" + tail),
            ("Bearer " + code + MASK + ":x Bearer " + tail, "Bearer [REDACTED]:x Bearer [REDACTED]"),
        ):
            for function in functions:
                with self.subTest(text=text, function=function.__name__):
                    self.assertEqual(function(text), expected)
            with self.subTest(text=text, function="own secrets"):
                self.assertNotIn("secretXYZ", redact_secrets(text, extra_secrets=["secretXYZ"]))
            with self.subTest(text=text, function="codes kept"):
                self.assertEqual(redact_secrets(redact_secrets(text, strip_terminal=False)), expected)
            with self.subTest(text=text, function="cli"):
                result = run_cli(["sanitize"], text.encode("utf-8") + b"\n")
                self.assertEqual((result.returncode, result.stdout), (0, expected.encode("utf-8") + b"\n"))
        self.assertEqual(redact_secrets("Bearer " + code + "mask" + tail, replacement="mask"), "Bearer mask")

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
                            ("Bearer abc12345", ",a_b"), ("Authorization: Bearer abc12345", ",x(a"), ("Bearer abc12345", "%2Ftoken="),
                            ("Bearer abc12345", ",a_b2_c.d3-"), ("Bearer abc12345", ",x=::1:2:3:4:5:6:"), ("Bearer abc12345", ",ab=:\\")):
            with self.subTest(unit=unit):
                short = min(seconds(first, unit, 10000) for _ in range(3))
                # Eight times the length. A quadratic scan would take 64 times as long.
                self.assertLess(seconds(first, unit, 80000), 30 * short + 0.5)

    def test_time_grows_with_the_length_when_codes_stand_in_front_of_values(self):
        def seconds(unit, size):
            line = (unit * size)[:size]
            started = time.process_time()
            redact_secrets(line)
            return time.process_time() - started

        for unit, size, expected in (
            ("\x1b[0msk-bearer", 12500, "[REDACTED]"),
            ("bearer\x1b[0mtoken=", 12500, "bearer[REDACTED]"),
            ("\x00password=%20&bearer", 25000, "\x00password=[REDACTED]&bearer\x00[REDACTED]"),
        ):
            with self.subTest(unit=unit):
                self.assertEqual((redact_secrets(unit * 3), redact_secrets(unit * 6)), (expected, expected))
                short = min(seconds(unit, size) for _ in range(3))
                # Four times the length. A search from every value would take about 16 times as long.
                self.assertTrue(any(seconds(unit, 4 * size) < 8 * short for _ in range(3)))
