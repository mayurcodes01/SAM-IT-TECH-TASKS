# Task 1: Caesar Cipher
# SAM AI Technologies - Cyber Security internship
#
# The idea: every letter slides forward by "shift" places in the alphabet.
# With shift 3, a -> d, b -> e ... and z wraps around to c.
#
# Instead of looping over every character and doing maths, I build ONE
# translation table with str.maketrans() and let str.translate() do the work.
# Upper case, lower case and wrap-around are all handled by the table.

import string
from collections import Counter
from math import inf

ABC = string.ascii_lowercase

# How often each letter shows up in normal English (in %). I need this for
# the bonus "crack" feature below.
ENGLISH = dict(zip(ABC, [
    8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0, 0.15, 0.77, 4.0, 2.4,
    6.7, 7.5, 1.9, 0.095, 6.0, 6.3, 9.1, 2.8, 0.98, 2.4, 0.15, 2.0, 0.074]))


def make_table(shift):
    shift %= 26                      # shift 29 is the same as shift 3
    rotated = ABC[shift:] + ABC[:shift]
    return str.maketrans(ABC + ABC.upper(), rotated + rotated.upper())


def encrypt(text, shift):
    return text.translate(make_table(shift))


def decrypt(text, shift):
    # decrypting is just encrypting with the opposite shift
    return text.translate(make_table(-shift))


def crack(text):
    """Guess the shift without knowing it. Returns shifts, best guess first.

    Trick: the right shift gives text whose letter counts look like English
    (lots of e, t, a ... hardly any z, q). A chi-squared score measures how
    far each attempt is from English, so the smallest score wins.
    """
    def badness(shift):
        letters = [c for c in decrypt(text, shift).lower() if c in ENGLISH]
        if not letters:
            return inf
        counts, n = Counter(letters), len(letters)
        return sum((counts[c] - n * pct / 100) ** 2 / (n * pct / 100)
                   for c, pct in ENGLISH.items())

    return sorted(range(26), key=badness)


def ask_number(question):
    while True:
        try:
            return int(input(question))
        except ValueError:
            print("   That's not a number, try again :)")


def main():
    print("--- Caesar Cipher ---")
    while True:
        print("\n1. Encrypt\n2. Decrypt\n3. Crack it (I don't know the shift)\n0. Exit")
        choice = input("What do you want to do? ").strip()

        if choice == "0":
            print("Bye!")
            return
        if choice not in ("1", "2", "3"):
            print("   Please pick 1, 2, 3 or 0.")
            continue

        message = input("Type your message: ")

        if choice == "3":
            print("\nMy top 3 guesses:")
            for shift in crack(message)[:3]:
                print(f"   shift {shift:2d}: {decrypt(message, shift)}")
            continue

        shift = ask_number("Shift value: ")
        if choice == "1":
            secret = encrypt(message, shift)
            print(f"\nEncrypted: {secret}")
            print(f"Decrypted: {decrypt(secret, shift)}   <- proof it works")
        else:
            print(f"\nDecrypted: {decrypt(message, shift)}")


if __name__ == "__main__":
    main()
