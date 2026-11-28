# Task 2: Password Strength Checker
# SAM AI Technologies - Cyber Security internship
#
# Plan: write each rule as a tiny (label, test) pair, then run every
# password through all of them. Adding a new rule later = adding one line.
# The number of rules passed decides weak / medium / strong.

import getpass
import math
import string
from bisect import bisect_right

RULES = [
    ("at least 8 characters",   lambda p: len(p) >= 8),
    ("at least 12 characters",  lambda p: len(p) >= 12),
    ("a lowercase letter",      lambda p: any(map(str.islower, p))),
    ("an uppercase letter",     lambda p: any(map(str.isupper, p))),
    ("a number",                lambda p: any(map(str.isdigit, p))),
    ("a special character",     lambda p: any(c in string.punctuation for c in p)),
]

# Passwords that hackers try first. Passing every rule doesn't help if
# you're on this list.
COMMON = {"password", "123456", "12345678", "qwerty", "abc123", "letmein",
          "admin", "welcome", "iloveyou", "monkey", "dragon", "password1"}

EASY_PATTERNS = ("1234", "abcd", "qwer", "asdf", "4321")

# bisect trick: points below 4 -> WEAK, 4-5 -> MEDIUM, 6 -> STRONG.
# No chain of if/elif needed.
LEVELS = ["WEAK", "MEDIUM", "STRONG"]
CUTOFFS = [4, 6]


def entropy_bits(pw):
    """Rough 'how many guesses' measure: length * log2(alphabet size)."""
    alphabet = (26 * any(map(str.islower, pw)) +
                26 * any(map(str.isupper, pw)) +
                10 * any(map(str.isdigit, pw)) +
                len(string.punctuation) * any(c in string.punctuation for c in pw))
    return len(pw) * math.log2(alphabet) if alphabet else 0


def check(pw):
    results = [(label, test(pw)) for label, test in RULES]
    points = sum(passed for _, passed in results)

    warnings = []
    if pw.lower() in COMMON:
        points = 0
        warnings.append("this is one of the most common passwords ever")
    if any(pattern in pw.lower() for pattern in EASY_PATTERNS):
        points = max(0, points - 2)
        warnings.append("it has an easy pattern like 1234 or qwer")

    return results, points, warnings


def main():
    print("--- Password Strength Checker ---")
    print("(what you type stays hidden, press Enter on an empty line to quit)\n")

    while True:
        pw = getpass.getpass("Password to test: ")
        if not pw:
            print("Bye!")
            return

        results, points, warnings = check(pw)
        verdict = LEVELS[bisect_right(CUTOFFS, points)]

        print()
        for label, passed in results:
            print(f"  [{'x' if passed else ' '}] {label}")
        for w in warnings:
            print(f"  ! {w}")

        print(f"\n  Score  : {'#' * points}{'.' * (6 - points)} {points}/6")
        print(f"  Entropy: about {entropy_bits(pw):.0f} bits")
        print(f"  Verdict: {verdict}")

        missing = [label for label, passed in results if not passed]
        if missing and verdict != "STRONG":
            print("  Tip    : try adding -> " + ", ".join(missing))
        print()


if __name__ == "__main__":
    main()
