Task 5: Basic Text File Encryption (Simple XOR)

This program encrypts and decrypts a text file with XOR. XOR has a useful property: (data XOR key) XOR key = data, so the same operation locks and unlocks the file. Encrypting saves a <name>.enc file, and decrypting restores the original as <name>.dec, with a short preview.

The textbook version has two weaknesses, and I fixed both:

A short repeating key is easy to break. The password is stretched into a key exactly as long as the file, using pbkdf2 and shake_256, so the key never repeats. A random salt means encrypting the same file twice gives different output.
A wrong password just produces garbage. The file stores a small HMAC stamp, so a wrong password or a modified file gets a clear error message instead.

For speed, the whole file is turned into one big integer and XORed in a single step, instead of looping over every byte. It also works on any file type and on empty files, not only text.

Skills shown: XOR logic, key derivation, message authentication (HMAC), binary file handling.

Note: XOR encryption is a learning exercise, not a replacement for production tools like AES.
