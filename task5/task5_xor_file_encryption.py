# Task 5: Basic Text File Encryption (Simple XOR)
# SAM AI Technologies - Cyber Security internship
#
# XOR is the magic here:  (data XOR key) XOR key = data
# So the exact same operation locks AND unlocks a file.
#
# Two problems with the textbook version, and how I fixed them:
#   1. A short password repeated over the file is easy to crack. So I stretch
#      the password into a key exactly as long as the file (pbkdf2 + shake_256).
#   2. A wrong password would just print garbage. So I store a small
#      "stamp" (HMAC) that lets me say "wrong password" clearly.
#
# Speed trick: instead of XOR-ing byte by byte in a loop, I turn the whole
# file into one giant integer and XOR once. Python's ints can be any size.

import getpass
import hashlib
import hmac
import os

SIGNATURE = b"SAMX1"       # first bytes of every file we encrypt
SALT_SIZE = 16
STAMP_SIZE = 16


def derive(password, salt, size):
    """Turn a password into (keystream of `size` bytes, a separate stamp key)."""
    seed = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
    material = hashlib.shake_256(seed).digest(size + 32)   # any length you ask for
    return material[:size], material[size:]


def xor(data, key):
    # data and key are the same length, so the result is too
    return (int.from_bytes(data, "big") ^ int.from_bytes(key, "big")).to_bytes(len(data), "big")


def encrypt(data, password):
    salt = os.urandom(SALT_SIZE)
    keystream, stamp_key = derive(password, salt, len(data))
    scrambled = xor(data, keystream)
    stamp = hmac.new(stamp_key, scrambled, "sha256").digest()[:STAMP_SIZE]
    return SIGNATURE + salt + stamp + scrambled


def decrypt(blob, password):
    start = len(SIGNATURE)
    if not blob.startswith(SIGNATURE) or len(blob) < start + SALT_SIZE + STAMP_SIZE:
        raise ValueError("this file was not encrypted by this program")

    salt = blob[start:start + SALT_SIZE]
    stamp = blob[start + SALT_SIZE:start + SALT_SIZE + STAMP_SIZE]
    scrambled = blob[start + SALT_SIZE + STAMP_SIZE:]

    keystream, stamp_key = derive(password, salt, len(scrambled))
    expected = hmac.new(stamp_key, scrambled, "sha256").digest()[:STAMP_SIZE]
    if not hmac.compare_digest(stamp, expected):
        raise ValueError("wrong password (or the file was changed)")
    return xor(scrambled, keystream)


def main():
    print("--- XOR File Encryption ---")
    while True:
        choice = input("\n1. Encrypt a file\n2. Decrypt a file\n0. Exit\n> ").strip()
        if choice == "0":
            print("Bye!")
            return
        if choice not in ("1", "2"):
            print("Please pick 1, 2 or 0.")
            continue

        path = input("File name: ").strip().strip('"')
        if not os.path.isfile(path):
            print("Couldn't find that file.")
            continue
        password = getpass.getpass("Password: ")
        if not password:
            print("The password can't be empty.")
            continue

        with open(path, "rb") as f:
            content = f.read()

        if choice == "1":
            out_path = path + ".enc"
            with open(out_path, "wb") as f:
                f.write(encrypt(content, password))
            print(f"Done! Encrypted copy saved as {out_path}")
        else:
            try:
                original = decrypt(content, password)
            except ValueError as problem:
                print(f"Failed: {problem}")
                continue
            out_path = path.removesuffix(".enc") + ".dec"
            with open(out_path, "wb") as f:
                f.write(original)
            print(f"Done! Original content saved as {out_path}")
            print("\nPreview:", original.decode("utf-8", errors="replace")[:200])


if __name__ == "__main__":
    main()
