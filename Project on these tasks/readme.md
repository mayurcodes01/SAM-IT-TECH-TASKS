SAM Cipher Vault

A desktop cyber security toolkit in Python, built during my Cyber Security internship at SAM AI Technologies.

SAM Cipher Vault combines five security tools into one GUI app: a Caesar cipher, a password strength checker, a password generator, a login system and an XOR file encryptor. It uses only Python's standard library (tkinter), so there is nothing to install.

Features
Caesar Cipher: Encrypts and decrypts text as you type. An animated cipher disc shows how the alphabet shifts, and a crack mode finds the shift without the key by comparing letter frequencies with English.
Password Strength Checker: A ring meter updates live while you type, with a rule checklist, an entropy estimate, warnings for common passwords and easy patterns, and a weak, medium or strong verdict.
Password Generator: Uses the secrets module for cryptographically secure randomness. You choose the length, character types and how many passwords to make. It guarantees at least one character of each selected type. One click copies a password (the clipboard clears after 30 seconds), and "Test" sends it to the strength checker.
Login System: Register and log in, with accounts stored in a JSON file. Passwords are never saved in plain text. Each is salted and hashed with scrypt, and checked with a constant-time comparison. After 3 failed attempts the login locks for 15 seconds.
XOR File Encryption: Encrypts and decrypts any file with a key stretched from your password so it never repeats. An HMAC stamp detects a wrong password or a modified file. The work runs in a background thread, so the window never freezes.
How it's built
The logic is separate from the GUI, so each function can be tested and reused on its own.
The buttons, ring meter and cipher disc are custom-drawn, so the app looks the same on Windows, macOS and Linux.
XOR runs on the whole file as one big integer instead of looping over bytes.
Skills demonstrated

Python, GUI development with tkinter, hashing and salting, key derivation, message authentication (HMAC), secure random generation, multithreading, and file handling.

How to run
python sam_cipher_vault.py

Requires Python 3.9 or newer. On Linux you may need sudo apt install python3-tk.
