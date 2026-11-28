Task 4: Simple Login System

This is a command-line login system in Python with registration and login. Accounts are saved in a users.json file, so they are still there after the program closes.

The main goal was to avoid storing real passwords. When someone registers, the program adds a random salt to the password and scrambles it with scrypt, a slow one-way hash. Only the salt and the hash are saved. At login, the typed password goes through the same process and the result is compared with the saved hash in constant time. So even if the file leaks, nobody can read the passwords, and two users with the same password get different hashes.

Other details:

Usernames must be 3 to 20 letters, numbers or underscores, and duplicates are rejected without regard to capital letters.
Passwords need 8 or more characters with an uppercase letter, a lowercase letter and a number.
A new password has to be typed twice, and passwords are hidden while typing.
Login allows 3 attempts, then stops.
An unknown username still goes through the slow hashing step, so the response time doesn't reveal which usernames exist.
The menu is a dictionary that maps choices to functions, which keeps the code short.

Skills shown: hashing and salting, secure comparison, file handling with JSON, input validation with regular expressions.
