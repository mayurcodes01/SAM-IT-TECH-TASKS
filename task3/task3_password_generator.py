# Task 3: Password Generator
# SAM AI Technologies - Cyber Security internship
#
# Two things I learned while building this:
#   1. Never use the normal `random` module for passwords. It is predictable.
#      The `secrets` module uses the operating system's secure randomness.
#   2. Picking random characters can, by bad luck, skip a whole type (no
#      digit at all). So I first take ONE character from every type, then
#      fill the rest randomly, then shuffle so the pattern isn't obvious.
#
# You can run it two ways:
#   python task3_password_generator.py              (it asks you questions)
#   python task3_password_generator.py -l 20 -n 5   (quick, from the terminal)

import argparse
import math
import random
import secrets
import string

SYMBOLS = "!@#$%^&*()-_=+[]{}?"
LOOKALIKES = str.maketrans("", "", "Il1O0o")   # translate() with a delete-table


def make_password(length, use_letters=True, use_digits=True,
                  use_symbols=True, avoid_lookalikes=False):
    groups = []
    if use_letters:
        groups += [string.ascii_lowercase, string.ascii_uppercase]
    if use_digits:
        groups.append(string.digits)
    if use_symbols:
        groups.append(SYMBOLS)
    if avoid_lookalikes:
        groups = [g.translate(LOOKALIKES) for g in groups]

    if not groups:
        raise ValueError("pick at least one kind of character")
    if length < len(groups):
        raise ValueError(f"length must be at least {len(groups)} for these options")

    everything = "".join(groups)
    chars = [secrets.choice(g) for g in groups]                  # one of each kind
    chars += [secrets.choice(everything) for _ in range(length - len(groups))]
    random.SystemRandom().shuffle(chars)                         # secure shuffle
    return "".join(chars), len(everything)


def describe(bits):
    return "strong" if bits >= 70 else "medium" if bits >= 45 else "weak"


def yes_or_no(question, default=True):
    answer = input(f"{question} ({'Y/n' if default else 'y/N'}) ").strip().lower()
    return default if not answer else answer.startswith("y")


def ask_number(question, default):
    while True:
        raw = input(f"{question} [{default}]: ").strip()
        if not raw:
            return default
        if raw.isdigit() and int(raw) > 0:
            return int(raw)
        print("   Please type a positive whole number.")


def show(count, length, **options):
    print()
    for i in range(1, count + 1):
        password, alphabet = make_password(length, **options)
        bits = length * math.log2(alphabet)
        print(f"{i:2d}. {password}   ({bits:.0f} bits, {describe(bits)})")


def main():
    parser = argparse.ArgumentParser(description="Secure password generator")
    parser.add_argument("-l", "--length", type=int)
    parser.add_argument("-n", "--count", type=int, default=1)
    parser.add_argument("--no-symbols", action="store_true")
    parser.add_argument("--clear", action="store_true", help="avoid look-alike characters")
    args = parser.parse_args()

    # If the user gave a length on the command line, skip the questions.
    if args.length:
        try:
            show(args.count, args.length, use_symbols=not args.no_symbols,
                 avoid_lookalikes=args.clear)
        except ValueError as e:
            parser.error(str(e))
        return

    print("--- Password Generator ---")
    while True:
        length = ask_number("How long should it be", 16)
        count = ask_number("How many passwords", 1)
        options = dict(
            use_letters=yes_or_no("Include letters?"),
            use_digits=yes_or_no("Include numbers?"),
            use_symbols=yes_or_no("Include special characters?"),
            avoid_lookalikes=yes_or_no("Avoid look-alikes like l, 1, O, 0?", default=False),
        )
        try:
            show(count, length, **options)
        except ValueError as e:
            print(f"Oops: {e}")
        if not yes_or_no("\nGenerate again?", default=False):
            print("Stay safe online!")
            return


if __name__ == "__main__":
    main()
