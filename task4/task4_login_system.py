# Task 4: Simple Login System
# SAM AI Technologies - Cyber Security internship
#
# Users are saved in users.json. The big rule of this task: NEVER save the
# real password. If the file leaks, everyone's password leaks with it.
# So I save a "scrypt" hash instead (a slow one-way scramble), together with
# a random salt so two users with the same password get different hashes.
#
# To log in, I scramble what the user typed with the same salt and check
# if it matches the saved hash.

import getpass
import hashlib
import hmac
import json
import os
import re

USER_FILE = "users.json"
MAX_TRIES = 3


def scramble(password, salt):
    # n=2**14 makes every guess cost real time, which slows down attackers
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


def load_users():
    if not os.path.exists(USER_FILE):
        return {}
    with open(USER_FILE) as f:
        return json.load(f)


def save_users(users):
    with open(USER_FILE, "w") as f:
        json.dump(users, f, indent=2)


def register(username, password):
    """Returns (worked, message)."""
    if not re.fullmatch(r"\w{3,20}", username):
        return False, "Username must be 3-20 letters, numbers or underscores."

    users = load_users()
    if username.lower() in (name.lower() for name in users):
        return False, "Sorry, that username is taken."

    # a quick strength check using one regex per rule
    rules = [r".{8,}", r"[a-z]", r"[A-Z]", r"\d"]
    if not all(re.search(rule, password) for rule in rules):
        return False, "Password needs 8+ characters with upper, lower and a number."

    salt = os.urandom(16)
    # salt and hash are stored together as one hex string: "salt:hash"
    users[username] = salt.hex() + ":" + scramble(password, salt).hex()
    save_users(users)
    return True, "Account created!"


def check_login(username, password):
    users = load_users()
    # For an unknown user I still do the slow hashing, so an attacker can't
    # tell "no such user" from "wrong password" by how fast we answer.
    stored = users.get(username, "00" * 16 + ":" + "00" * 64)
    salt_hex, hash_hex = stored.split(":")
    attempt = scramble(password, bytes.fromhex(salt_hex))
    return username in users and hmac.compare_digest(attempt, bytes.fromhex(hash_hex))


def register_flow():
    username = input("Pick a username: ").strip()
    password = getpass.getpass("Pick a password: ")
    if getpass.getpass("Type it again: ") != password:
        print("FAILED - the two passwords are different.")
        return
    worked, message = register(username, password)
    print(("SUCCESS - " if worked else "FAILED - ") + message)


def login_flow():
    username = input("Username: ").strip()
    for tries_left in range(MAX_TRIES - 1, -1, -1):
        if check_login(username, getpass.getpass("Password: ")):
            print(f"SUCCESS - welcome back, {username}!")
            return
        print(f"FAILED - wrong username or password ({tries_left} tries left)")
    print("Too many wrong attempts. Please try again later.")


def main():
    print("--- Simple Login System ---")
    actions = {"1": register_flow, "2": login_flow}     # menu as a dictionary
    while True:
        choice = input("\n1. Register\n2. Login\n0. Exit\n> ").strip()
        if choice == "0":
            print("Bye!")
            return
        actions.get(choice, lambda: print("Please pick 1, 2 or 0."))()


if __name__ == "__main__":
    main()
