#!/usr/bin/env python3
# SAM Cipher Vault
# SAM AI Technologies - Cyber Security internship project
# Intern: Mayur dhole
#
# One desktop app that combines all five tasks:
#   1. Caesar Cipher        (with a live, animated cipher disc)
#   2. Password Strength    (live ring meter, updates as you type)
#   3. Password Generator   (one click to copy, or send it to the checker)
#   4. Login System         (salted scrypt hashes, lockout timer)
#   5. XOR File Encryption  (runs in the background, wrong password detected)
#
# Only the Python standard library is used (tkinter), so there is nothing to
# install. Run it with:   python sam_cipher_vault.py
# Shortcuts: Ctrl+1 ... Ctrl+5 switch between the tools.

import hashlib
import hmac
import json
import math
import os
import queue
import random
import re
import secrets
import string
import threading
import time
import tkinter as tk
from bisect import bisect_right
from collections import Counter
from math import inf
from tkinter import filedialog

# =============================================================================
#  PART 1 - THE LOGIC (no GUI code in here, easy to test on its own)
# =============================================================================

ABC = string.ascii_lowercase

# How common each letter is in English (%). Used to crack Caesar messages.
ENGLISH = dict(zip(ABC, [
    8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0, 0.15, 0.77, 4.0, 2.4,
    6.7, 7.5, 1.9, 0.095, 6.0, 6.3, 9.1, 2.8, 0.98, 2.4, 0.15, 2.0, 0.074]))


def _table(shift):
    shift %= 26
    rotated = ABC[shift:] + ABC[:shift]
    return str.maketrans(ABC + ABC.upper(), rotated + rotated.upper())


def caesar_encrypt(text, shift):
    return text.translate(_table(shift))


def caesar_decrypt(text, shift):
    return text.translate(_table(-shift))


def caesar_crack(text):
    """All 26 shifts, most English-looking first (chi-squared score)."""
    def badness(shift):
        letters = [c for c in caesar_decrypt(text, shift).lower() if c in ENGLISH]
        if not letters:
            return inf
        counts, n = Counter(letters), len(letters)
        return sum((counts[c] - n * p / 100) ** 2 / (n * p / 100)
                   for c, p in ENGLISH.items())
    return sorted(range(26), key=badness)


# ---- password strength ------------------------------------------------------
RULES = [
    ("At least 8 characters",   lambda p: len(p) >= 8),
    ("At least 12 characters",  lambda p: len(p) >= 12),
    ("A lowercase letter",      lambda p: any(map(str.islower, p))),
    ("An uppercase letter",     lambda p: any(map(str.isupper, p))),
    ("A number",                lambda p: any(map(str.isdigit, p))),
    ("A special character",     lambda p: any(c in string.punctuation for c in p)),
]
COMMON = {"password", "123456", "12345678", "qwerty", "abc123", "letmein",
          "admin", "welcome", "iloveyou", "monkey", "dragon", "password1"}
EASY = ("1234", "abcd", "qwer", "asdf", "4321")
LEVELS, CUTOFFS = ["WEAK", "MEDIUM", "STRONG"], [4, 6]   # bisect picks the level


def entropy_bits(pw):
    alphabet = (26 * any(map(str.islower, pw)) + 26 * any(map(str.isupper, pw))
                + 10 * any(map(str.isdigit, pw))
                + len(string.punctuation) * any(c in string.punctuation for c in pw))
    return len(pw) * math.log2(alphabet) if alphabet else 0


def assess(pw):
    results = [(label, test(pw)) for label, test in RULES] if pw else \
              [(label, False) for label, _ in RULES]
    points = sum(ok for _, ok in results)
    warnings = []
    if pw and pw.lower() in COMMON:
        points = 0
        warnings.append("One of the most common passwords ever")
    if pw and any(p in pw.lower() for p in EASY):
        points = max(0, points - 2)
        warnings.append("Contains an easy pattern (1234, qwer ...)")
    return dict(results=results, points=points, warnings=warnings,
                verdict=LEVELS[bisect_right(CUTOFFS, points)],
                bits=entropy_bits(pw))


# ---- password generator -----------------------------------------------------
SYMBOLS = "!@#$%^&*()-_=+[]{}?"
LOOKALIKES = str.maketrans("", "", "Il1O0o")


def make_password(length, letters=True, digits=True, symbols=True, clear=False):
    groups = []
    if letters:
        groups += [string.ascii_lowercase, string.ascii_uppercase]
    if digits:
        groups.append(string.digits)
    if symbols:
        groups.append(SYMBOLS)
    if clear:
        groups = [g.translate(LOOKALIKES) for g in groups]
    if not groups:
        raise ValueError("Pick at least one type of character")
    everything = "".join(groups)
    chars = [secrets.choice(g) for g in groups]                 # one of each kind
    chars += [secrets.choice(everything) for _ in range(length - len(groups))]
    random.SystemRandom().shuffle(chars)
    return "".join(chars)


# ---- login system -----------------------------------------------------------
USER_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users.json")


def _scramble(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1)


def load_users():
    try:
        with open(USER_FILE) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def register_user(username, password):
    """Returns (worked, message)."""
    if not re.fullmatch(r"\w{3,20}", username):
        return False, "Username: 3-20 letters, numbers or underscores."
    users = load_users()
    if username.lower() in (u.lower() for u in users):
        return False, "That username is already taken."
    if not all(re.search(r, password) for r in (r".{8,}", r"[a-z]", r"[A-Z]", r"\d")):
        return False, "Password needs 8+ characters, upper, lower and a number."
    salt = os.urandom(16)
    users[username] = salt.hex() + ":" + _scramble(password, salt).hex()
    with open(USER_FILE, "w") as f:
        json.dump(users, f, indent=2)
    return True, "Account created. You can log in now."


def check_login(username, password):
    users = load_users()
    stored = users.get(username, "00" * 16 + ":" + "00" * 64)   # fake record: same timing
    salt_hex, hash_hex = stored.split(":")
    attempt = _scramble(password, bytes.fromhex(salt_hex))
    return username in users and hmac.compare_digest(attempt, bytes.fromhex(hash_hex))


# ---- XOR file encryption ----------------------------------------------------
SIGNATURE, SALT_SIZE, STAMP_SIZE = b"SAMX1", 16, 16


def _derive(password, salt, size):
    seed = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
    material = hashlib.shake_256(seed).digest(size + 32)
    return material[:size], material[size:]


def _xor(data, key):
    # whole file as one big integer -> one XOR instead of a loop over every byte
    return (int.from_bytes(data, "big") ^ int.from_bytes(key, "big")).to_bytes(len(data), "big")


def xor_encrypt(data, password):
    salt = os.urandom(SALT_SIZE)
    keystream, stamp_key = _derive(password, salt, len(data))
    body = _xor(data, keystream)
    stamp = hmac.new(stamp_key, body, "sha256").digest()[:STAMP_SIZE]
    return SIGNATURE + salt + stamp + body


def xor_decrypt(blob, password):
    s = len(SIGNATURE)
    if not blob.startswith(SIGNATURE) or len(blob) < s + SALT_SIZE + STAMP_SIZE:
        raise ValueError("This file was not encrypted by SAM Cipher Vault.")
    salt = blob[s:s + SALT_SIZE]
    stamp = blob[s + SALT_SIZE:s + SALT_SIZE + STAMP_SIZE]
    body = blob[s + SALT_SIZE + STAMP_SIZE:]
    keystream, stamp_key = _derive(password, salt, len(body))
    if not hmac.compare_digest(stamp, hmac.new(stamp_key, body, "sha256").digest()[:STAMP_SIZE]):
        raise ValueError("Wrong password, or the file was changed.")
    return _xor(body, keystream)


# =============================================================================
#  PART 2 - THE LOOK (colours, fonts, and a few small custom widgets)
# =============================================================================

BG, SIDE, PANEL, PANEL2, BORDER = "#080d1a", "#0c1328", "#111a33", "#17213f", "#26345c"
ACCENT, GOOD, WARN, BAD = "#19e3ff", "#3ddc97", "#ffb84d", "#ff5c7a"
TEXT, MUTED = "#e8eefc", "#7f8db3"
VERDICT_COLOR = {"WEAK": BAD, "MEDIUM": WARN, "STRONG": GOOD}

F_BODY = ("Segoe UI", 11)
F_BOLD = ("Segoe UI", 11, "bold")
F_SMALL = ("Segoe UI", 9, "bold")
F_TITLE = ("Segoe UI", 22, "bold")
F_MONO = ("Consolas", 12)


def mix(a, b, t):
    """Blend colour a towards colour b by t (0..1)."""
    pa = [int(a[i:i + 2], 16) for i in (1, 3, 5)]
    pb = [int(b[i:i + 2], 16) for i in (1, 3, 5)]
    return "#%02x%02x%02x" % tuple(round(x + (y - x) * t) for x, y in zip(pa, pb))


class Btn(tk.Label):
    """A flat button made from a Label (looks the same on Windows/Mac/Linux)."""

    def __init__(self, master, text, command, color=ACCENT, **kw):
        super().__init__(master, text=text, bg=color, fg=TEXT if color == PANEL2 else BG,
                         font=F_BOLD, padx=kw.pop("padx", 16), pady=kw.pop("pady", 8),
                         cursor="hand2", **kw)
        self.color, self.command, self.enabled = color, command, True
        self.bind("<Enter>", lambda e: self.enabled and self.config(bg=mix(self.color, "#ffffff", .22)))
        self.bind("<Leave>", lambda e: self.config(bg=self.color if self.enabled else PANEL2))
        self.bind("<Button-1>", lambda e: self.enabled and self.command())

    def _fg(self):
        # dark text on bright buttons, light text on the dark (secondary) ones
        return TEXT if self.color == PANEL2 else BG

    def recolor(self, color):
        self.color = color
        self.config(bg=color, fg=self._fg())

    def set_enabled(self, on, text=None):
        self.enabled = on
        self.config(bg=self.color if on else PANEL2, fg=self._fg() if on else MUTED,
                    cursor="hand2" if on else "arrow")
        if text is not None:
            self.config(text=text)


def card(parent, **kw):
    return tk.Frame(parent, bg=PANEL, highlightthickness=1, highlightbackground=BORDER, **kw)


def caption(parent, text, bg=BG):
    return tk.Label(parent, text=text, font=F_SMALL, bg=bg, fg=MUTED)


def entry(parent, var=None, show=None):
    return tk.Entry(parent, textvariable=var, show=show, font=F_BODY, bg=PANEL2, fg=TEXT,
                    insertbackground=ACCENT, relief="flat", highlightthickness=1,
                    highlightbackground=BORDER, highlightcolor=ACCENT)


def textbox(parent, height, readonly=False):
    t = tk.Text(parent, height=height, font=F_MONO, bg=PANEL2, fg=TEXT, wrap="word",
                insertbackground=ACCENT, relief="flat", highlightthickness=1,
                highlightbackground=BORDER, highlightcolor=ACCENT, padx=10, pady=8)
    if readonly:
        t.config(state="disabled")
    return t


def set_text(widget, text):
    widget.config(state="normal")
    widget.delete("1.0", "end")
    widget.insert("1.0", text)
    widget.config(state="disabled")


def check_box(parent, text, var, command=None):
    return tk.Checkbutton(parent, text=text, variable=var, command=command, font=F_BODY,
                          bg=BG, fg=TEXT, selectcolor=PANEL2, activebackground=BG,
                          activeforeground=ACCENT, highlightthickness=0, bd=0)


def slider(parent, lo, hi, var, command):
    return tk.Scale(parent, from_=lo, to=hi, orient="horizontal", variable=var,
                    command=command, showvalue=False, bg=ACCENT, fg=TEXT, troughcolor=PANEL2,
                    activebackground=mix(ACCENT, "#ffffff", .3), highlightthickness=0, bd=0,
                    sliderrelief="flat",
                    sliderlength=22, length=300)


class MatrixRain(tk.Canvas):
    """Tiny falling-characters animation for the bottom of the sidebar."""
    CHARS = "01ABCDEFXOR#$%&<>/\\|"

    def __init__(self, master, width, height):
        super().__init__(master, width=width, height=height, bg=SIDE, highlightthickness=0)
        self.w, self.h, self.step = width, height, 14
        self.drops = [random.randint(-10, 0) for _ in range(width // self.step)]
        self.tick()

    def tick(self):
        self.delete("all")
        rows = self.h // self.step
        for col, head in enumerate(self.drops):
            for k in range(7):                       # head + a fading tail
                row = head - k
                if 0 <= row < rows:
                    color = mix(ACCENT, SIDE, min(.92, k * .15)) if k else "#ffffff"
                    self.create_text(col * self.step + 7, row * self.step + 7,
                                     text=random.choice(self.CHARS), fill=color,
                                     font=("Consolas", 9))
            self.drops[col] = head + 1 if head < rows + 8 or random.random() > .94 else random.randint(-8, 0)
        self.after(110, self.tick)


# =============================================================================
#  PART 3 - THE PAGES (one class per task)
# =============================================================================

class Page(tk.Frame):
    title, subtitle = "", ""

    def __init__(self, master, app):
        super().__init__(master, bg=BG)
        self.app = app
        tk.Label(self, text=self.title, font=F_TITLE, bg=BG, fg=TEXT).pack(anchor="w", padx=30, pady=(26, 0))
        tk.Label(self, text=self.subtitle, font=F_BODY, bg=BG, fg=MUTED).pack(anchor="w", padx=30, pady=(2, 16))
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=30, pady=(0, 18))
        self.build(body)

    def build(self, body): ...
    def on_show(self): ...


# ---- 1. Caesar --------------------------------------------------------------
class CaesarPage(Page):
    title = "Caesar Cipher"
    subtitle = "Every letter slides along the alphabet. Drag the shift and watch the disc turn."

    def build(self, body):
        body.columnconfigure(0, weight=1)
        left = tk.Frame(body, bg=BG)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 24))
        right = card(body)
        right.grid(row=0, column=1, sticky="n")

        caption(left, "YOUR MESSAGE").pack(anchor="w")
        self.inp = textbox(left, 5)
        self.inp.pack(fill="x", pady=(4, 0))
        self.inp.insert("1.0", "Meet me at the library at noon")
        self.inp.bind("<KeyRelease>", lambda e: self.refresh())

        modes = tk.Frame(left, bg=BG)
        modes.pack(fill="x", pady=(14, 4))
        self.mode = tk.StringVar(value="enc")
        for text, val in (("Encrypt", "enc"), ("Decrypt", "dec")):
            tk.Radiobutton(modes, text=text, value=val, variable=self.mode, command=self.refresh,
                           font=F_BOLD, bg=BG, fg=TEXT, selectcolor=PANEL2, activebackground=BG,
                           activeforeground=ACCENT, highlightthickness=0).pack(side="left", padx=(0, 16))

        caption(left, "SHIFT VALUE").pack(anchor="w", pady=(8, 0))
        row = tk.Frame(left, bg=BG)
        row.pack(fill="x")
        self.shift = tk.IntVar(value=3)
        slider(row, 0, 25, self.shift, lambda v: self.refresh()).pack(side="left")
        self.shift_label = tk.Label(row, text="3", font=("Segoe UI", 16, "bold"), bg=BG, fg=ACCENT, width=3)
        self.shift_label.pack(side="left", padx=8)

        caption(left, "RESULT").pack(anchor="w", pady=(10, 0))
        self.out = textbox(left, 5, readonly=True)
        self.out.pack(fill="x", pady=(4, 0))

        buttons = tk.Frame(left, bg=BG)
        buttons.pack(fill="x", pady=14)
        Btn(buttons, "Copy result", lambda: self.app.copy(self.result)).pack(side="left", padx=(0, 10))
        Btn(buttons, "Swap  ⇅", self.swap, color=PANEL2).pack(side="left", padx=(0, 10))
        Btn(buttons, "Crack it", self.crack, color=WARN).pack(side="left")

        # the cipher disc
        self.disc = tk.Canvas(right, width=340, height=340, bg=PANEL, highlightthickness=0)
        self.disc.pack(padx=14, pady=14)
        self.shown, self.target, self.result = 3.0, 3, ""
        self.refresh()
        self.spin()

    def refresh(self):
        shift = self.shift.get()
        text = self.inp.get("1.0", "end-1c")
        fn = caesar_encrypt if self.mode.get() == "enc" else caesar_decrypt
        self.result = fn(text, shift)
        set_text(self.out, self.result)
        self.shift_label.config(text=str(shift))
        self.target = shift

    def swap(self):
        """Use the result as the new input and flip the mode (round trip demo)."""
        self.inp.delete("1.0", "end")
        self.inp.insert("1.0", self.result)
        self.mode.set("dec" if self.mode.get() == "enc" else "enc")
        self.refresh()

    def crack(self):
        text = self.inp.get("1.0", "end-1c")
        if not any(c.isalpha() for c in text):
            return self.app.say("Type some letters first.", BAD)
        best = caesar_crack(text)[:3]
        self.mode.set("dec")
        self.shift.set(best[0])
        self.refresh()
        self.app.say(f"Best guess: shift {best[0]}   (runners-up: {best[1]}, {best[2]})", WARN)

    def spin(self):
        """Ease the disc towards the target shift, 60 frames a second."""
        diff = self.target - self.shown
        self.shown = self.target if abs(diff) < .01 else self.shown + diff * .22
        self.draw_disc()
        self.after(16, self.spin)

    def draw_disc(self):
        c, cx, cy, step = self.disc, 170, 170, 360 / 26
        c.delete("all")
        for r, col in ((158, BORDER), (112, BORDER), (66, BORDER)):
            c.create_oval(cx - r, cy - r, cx + r, cy + r, outline=col, width=2)
        c.create_oval(cx - 112, cy - 112, cx + 112, cy + 112, outline="", fill=mix(PANEL, ACCENT, .06))
        for i, letter in enumerate(ABC.upper()):
            a = math.radians(i * step)                         # fixed outer ring
            c.create_text(cx + 135 * math.sin(a), cy - 135 * math.cos(a), text=letter,
                          fill=TEXT, font=("Consolas", 13, "bold"))
            b = math.radians((i - self.shown) * step)          # inner ring turns
            c.create_text(cx + 89 * math.sin(b), cy - 89 * math.cos(b), text=letter,
                          fill=ACCENT, font=("Consolas", 12, "bold"))
        c.create_polygon(cx - 7, cy - 170, cx + 7, cy - 170, cx, cy - 158, fill=WARN, outline="")
        c.create_text(cx, cy - 8, text=f"+{self.target}", fill=TEXT, font=("Segoe UI", 26, "bold"))
        c.create_text(cx, cy + 22, text="outer: plain   inner: cipher", fill=MUTED, font=("Segoe UI", 8))


# ---- 2. Strength ------------------------------------------------------------
class StrengthPage(Page):
    title = "Password Strength"
    subtitle = "Type a password and the ring reacts instantly. Nothing is stored or sent anywhere."

    def build(self, body):
        left = tk.Frame(body, bg=BG)
        left.pack(side="left", fill="both", expand=True, padx=(0, 24))

        caption(left, "PASSWORD").pack(anchor="w")
        row = tk.Frame(left, bg=BG)
        row.pack(fill="x", pady=(4, 14))
        self.var = tk.StringVar()
        self.var.trace_add("write", lambda *a: self.refresh())
        self.entry = entry(row, self.var, show="•")
        self.entry.pack(side="left", fill="x", expand=True, ipady=8)
        self.eye = Btn(row, "Show", self.toggle, color=PANEL2, padx=12)
        self.eye.config(fg=TEXT)
        self.eye.pack(side="left", padx=(8, 0))

        caption(left, "CHECKLIST").pack(anchor="w")
        box = card(left)
        box.pack(fill="x", pady=(4, 12))
        self.rows = []
        for label, _ in RULES:
            lbl = tk.Label(box, text="", font=F_BODY, bg=PANEL, fg=MUTED, anchor="w")
            lbl.pack(fill="x", padx=14, pady=3)
            self.rows.append(lbl)

        self.info = tk.Label(left, text="", font=F_BODY, bg=BG, fg=MUTED, justify="left", anchor="w", wraplength=420)
        self.info.pack(fill="x")

        ring_card = card(body)
        ring_card.pack(side="left", anchor="n")
        self.ring = tk.Canvas(ring_card, width=250, height=250, bg=PANEL, highlightthickness=0)
        self.ring.pack(padx=18, pady=18)
        self.cur, self.goal, self.color, self.verdict, self.points = 0.0, 0.0, MUTED, "", 0
        self.refresh()
        self.animate()

    def toggle(self):
        hidden = self.entry.cget("show") == "•"
        self.entry.config(show="" if hidden else "•")
        self.eye.config(text="Hide" if hidden else "Show")

    def set_password(self, pw):
        self.var.set(pw)

    def refresh(self):
        pw = self.var.get()
        r = assess(pw)
        for lbl, (label, ok) in zip(self.rows, r["results"]):
            lbl.config(text=("✔  " if ok else "✘  ") + label, fg=GOOD if ok else MUTED)
        self.goal = r["points"] / 6
        self.points = r["points"]
        self.verdict = r["verdict"] if pw else ""
        self.color = VERDICT_COLOR[r["verdict"]] if pw else MUTED
        lines = [f"Entropy: about {r['bits']:.0f} bits"] if pw else ["Start typing to see the score."]
        lines += ["⚠  " + w for w in r["warnings"]]
        missing = [l.lower() for l, ok in r["results"] if not ok]
        if pw and r["verdict"] != "STRONG" and missing:
            lines.append("Try adding: " + ", ".join(missing[:3]))
        self.info.config(text="\n".join(lines))

    def animate(self):
        self.cur += (self.goal - self.cur) * .18
        c = self.ring
        c.delete("all")
        box = (25, 25, 225, 225)
        c.create_arc(*box, start=90, extent=359.9, style="arc", outline=PANEL2, width=16)
        if self.cur > .004:
            c.create_arc(*box, start=90, extent=-min(359.9, self.cur * 360), style="arc",
                         outline=self.color, width=16)
        c.create_text(125, 112, text=self.verdict or "—", fill=self.color, font=("Segoe UI", 24, "bold"))
        c.create_text(125, 146, text=f"{self.points} / 6 rules", fill=MUTED, font=("Segoe UI", 10))
        self.after(16, self.animate)


# ---- 3. Generator -----------------------------------------------------------
class GeneratorPage(Page):
    title = "Password Generator"
    subtitle = "Built with the secrets module, so every character is cryptographically random."

    def build(self, body):
        body.columnconfigure(1, weight=1)
        left = tk.Frame(body, bg=BG)
        left.grid(row=0, column=0, sticky="n", padx=(0, 28))

        caption(left, "LENGTH").pack(anchor="w")
        row = tk.Frame(left, bg=BG)
        row.pack(anchor="w")
        self.length = tk.IntVar(value=16)
        slider(row, 8, 64, self.length, lambda v: self.len_label.config(text=v)).pack(side="left")
        self.len_label = tk.Label(row, text="16", font=("Segoe UI", 16, "bold"), bg=BG, fg=ACCENT, width=3)
        self.len_label.pack(side="left", padx=8)

        self.opts = {}
        for key, text, default in (("letters", "Letters (a-z, A-Z)", True), ("digits", "Numbers (0-9)", True),
                                   ("symbols", "Special characters", True), ("clear", "Avoid look-alikes (l 1 I O 0)", False)):
            self.opts[key] = tk.BooleanVar(value=default)
            check_box(left, text, self.opts[key]).pack(anchor="w", pady=2)

        caption(left, "HOW MANY").pack(anchor="w", pady=(12, 2))
        self.count = tk.IntVar(value=5)
        tk.Spinbox(left, from_=1, to=10, textvariable=self.count, width=5, font=F_BODY, bg=PANEL2, fg=TEXT,
                   buttonbackground=PANEL2, relief="flat", insertbackground=ACCENT,
                   highlightthickness=1, highlightbackground=BORDER).pack(anchor="w")
        Btn(left, "Generate", self.generate).pack(anchor="w", pady=18)

        right = tk.Frame(body, bg=BG)
        right.grid(row=0, column=1, sticky="nsew")
        caption(right, "RESULTS  (click Copy, or Test to send it to the strength checker)").pack(anchor="w")
        self.results = tk.Frame(right, bg=BG)
        self.results.pack(fill="x", pady=(6, 0))
        self.generate()

    def generate(self):
        for child in self.results.winfo_children():
            child.destroy()
        try:
            for _ in range(self.count.get()):
                pw = make_password(self.length.get(), **{k: v.get() for k, v in self.opts.items()})
                self.add_row(pw)
        except ValueError as e:
            self.app.say(str(e), BAD)

    def add_row(self, pw):
        row = card(self.results)
        row.pack(fill="x", pady=4)
        Btn(row, "Test", lambda p=pw: self.app.test_password(p), color=PANEL2, padx=10, pady=4).pack(side="right", padx=(0, 8))
        Btn(row, "Copy", lambda p=pw: self.app.copy(p), padx=10, pady=4).pack(side="right", padx=6)
        text = tk.Frame(row, bg=PANEL)
        text.pack(side="left", padx=12, pady=7)
        tk.Label(text, text=pw, font=F_MONO, bg=PANEL, fg=TEXT, anchor="w", justify="left",
                 wraplength=300).pack(anchor="w")
        bits = entropy_bits(pw)
        tk.Label(text, text=f"{bits:.0f} bits of entropy", font=F_SMALL, bg=PANEL,
                 fg=GOOD if bits >= 70 else WARN).pack(anchor="w")


# ---- 4. Login ---------------------------------------------------------------
class LoginPage(Page):
    title = "Login System"
    subtitle = "Accounts live in users.json. Only a salted scrypt hash is saved, never the password."
    LOCK_SECONDS, MAX_TRIES = 15, 3

    def build(self, body):
        box = card(body)
        box.pack(anchor="nw")
        inner = tk.Frame(box, bg=PANEL)
        inner.pack(padx=26, pady=22)

        tabs = tk.Frame(inner, bg=PANEL)
        tabs.pack(anchor="w", pady=(0, 14))
        self.mode = "login"
        self.tab_login = Btn(tabs, "Login", lambda: self.set_mode("login"), padx=22)
        self.tab_register = Btn(tabs, "Register", lambda: self.set_mode("register"), color=PANEL2, padx=22)
        self.tab_login.pack(side="left", padx=(0, 8))
        self.tab_register.pack(side="left")

        self.user, self.pw, self.pw2 = tk.StringVar(), tk.StringVar(), tk.StringVar()
        self.pw.trace_add("write", lambda *a: self.draw_bar())
        caption(inner, "USERNAME", PANEL).pack(anchor="w")
        entry(inner, self.user).pack(fill="x", ipady=7, pady=(3, 10))
        caption(inner, "PASSWORD", PANEL).pack(anchor="w")
        entry(inner, self.pw, show="•").pack(fill="x", ipady=7, pady=(3, 4))
        self.bar = tk.Canvas(inner, width=330, height=6, bg=PANEL, highlightthickness=0)
        self.bar.pack(anchor="w", pady=(0, 10))
        self.confirm_caption = caption(inner, "CONFIRM PASSWORD", PANEL)
        self.confirm_entry = entry(inner, self.pw2, show="•")

        self.submit = Btn(inner, "Login", self.go)
        self.submit.pack(fill="x", pady=(16, 8))
        self.message = tk.Label(inner, text="", font=F_BODY, bg=PANEL, fg=MUTED, wraplength=330, justify="left")
        self.message.pack(anchor="w")
        self.count = tk.Label(inner, text="", font=F_SMALL, bg=PANEL, fg=MUTED)
        self.count.pack(anchor="w", pady=(8, 0))

        self.tries, self.locked_until = self.MAX_TRIES, 0
        self.draw_bar()
        self.tick()

    def on_show(self):
        self.count.config(text=f"Accounts in the vault: {len(load_users())}")

    def set_mode(self, mode):
        self.mode = mode
        self.tab_login.recolor(ACCENT if mode == "login" else PANEL2)
        self.tab_register.recolor(ACCENT if mode == "register" else PANEL2)
        if mode == "register":
            self.confirm_caption.pack(anchor="w", before=self.submit)
            self.confirm_entry.pack(fill="x", ipady=7, pady=(3, 0), before=self.submit)
        else:
            self.confirm_caption.pack_forget()
            self.confirm_entry.pack_forget()
        self.submit.config(text="Create account" if mode == "register" else "Login")
        self.message.config(text="")

    def draw_bar(self):
        r = assess(self.pw.get())
        self.bar.delete("all")
        self.bar.create_rectangle(0, 0, 330, 6, fill=PANEL2, outline="")
        if self.pw.get():
            self.bar.create_rectangle(0, 0, 330 * r["points"] / 6, 6, fill=VERDICT_COLOR[r["verdict"]], outline="")

    def say(self, text, color):
        self.message.config(text=text, fg=color)

    def go(self):
        user, pw = self.user.get().strip(), self.pw.get()
        if self.mode == "register":
            if pw != self.pw2.get():
                return self.say("✘  The two passwords are different.", BAD)
            ok, msg = register_user(user, pw)
            self.say(("✔  " if ok else "✘  ") + msg, GOOD if ok else BAD)
            self.on_show()
            return
        if check_login(user, pw):
            self.tries = self.MAX_TRIES
            self.say(f"✔  Access granted. Welcome back, {user}!", GOOD)
            return
        self.tries -= 1
        if self.tries <= 0:
            self.locked_until = time.time() + self.LOCK_SECONDS
            self.tries = self.MAX_TRIES
            self.submit.set_enabled(False, f"Locked  ({self.LOCK_SECONDS}s)")
            self.say("✘  Too many wrong attempts. Locked for a moment.", BAD)
        else:
            self.say(f"✘  Wrong username or password. {self.tries} tries left.", BAD)

    def tick(self):
        left = math.ceil(self.locked_until - time.time())
        if left > 0:
            self.submit.set_enabled(False, f"Locked  ({left}s)")
        elif not self.submit.enabled:
            self.submit.set_enabled(True, "Create account" if self.mode == "register" else "Login")
            self.say("You can try again now.", MUTED)
        self.after(250, self.tick)


# ---- 5. XOR -----------------------------------------------------------------
class XorPage(Page):
    title = "XOR File Encryption"
    subtitle = "Locks any file with a key stretched from your password. Wrong password? You will be told."

    def build(self, body):
        caption(body, "FILE").pack(anchor="w")
        row = tk.Frame(body, bg=BG)
        row.pack(fill="x", pady=(4, 12))
        self.path = tk.StringVar()
        entry(row, self.path).pack(side="left", fill="x", expand=True, ipady=8)
        Btn(row, "Browse…", self.browse, color=PANEL2).pack(side="left", padx=(8, 0))
        self.path.trace_add("write", lambda *a: None)

        caption(body, "PASSWORD (the key)").pack(anchor="w")
        self.pw = tk.StringVar()
        entry(body, self.pw, show="•").pack(fill="x", ipady=8, pady=(4, 14))

        buttons = tk.Frame(body, bg=BG)
        buttons.pack(anchor="w")
        self.enc_btn = Btn(buttons, "Encrypt", lambda: self.start("enc"), color=GOOD)
        self.dec_btn = Btn(buttons, "Decrypt", lambda: self.start("dec"), color=WARN)
        self.enc_btn.pack(side="left", padx=(0, 10))
        self.dec_btn.pack(side="left")

        caption(body, "ACTIVITY LOG").pack(anchor="w", pady=(16, 0))
        self.log = textbox(body, 9, readonly=True)
        self.log.pack(fill="both", expand=True, pady=(4, 0))
        self.lines = []
        self.say("Pick a file, type a password, press Encrypt or Decrypt.")
        self.queue = queue.Queue()
        self.after(100, self.poll)

    def browse(self):
        name = filedialog.askopenfilename(title="Choose a file")
        if name:
            self.path.set(name)

    def say(self, text):
        self.lines.append(f"[{time.strftime('%H:%M:%S')}]  {text}")
        set_text(self.log, "\n".join(self.lines))
        self.log.see("end")

    def start(self, mode):
        path, pw = self.path.get().strip().strip('"'), self.pw.get()
        if not os.path.isfile(path):
            return self.app.say("Choose an existing file first.", BAD)
        if not pw:
            return self.app.say("The password cannot be empty.", BAD)
        for b in (self.enc_btn, self.dec_btn):
            b.set_enabled(False)
        self.say(f"{'Encrypting' if mode == 'enc' else 'Decrypting'} {os.path.basename(path)} ...")
        threading.Thread(target=self.work, args=(mode, path, pw), daemon=True).start()

    def work(self, mode, path, pw):
        """Runs in a background thread so the window never freezes."""
        try:
            with open(path, "rb") as f:
                data = f.read()
            if mode == "enc":
                out, blob = path + ".enc", xor_encrypt(data, pw)
            else:
                blob = xor_decrypt(data, pw)
                out = (path[:-4] if path.endswith(".enc") else path) + ".dec"
            with open(out, "wb") as f:
                f.write(blob)
            preview = ""
            if mode == "dec":
                preview = blob.decode("utf-8", errors="replace")[:120].replace("\n", " ")
            self.queue.put(("ok", f"Saved {out}  ({len(blob)} bytes)", preview))
        except Exception as e:
            self.queue.put(("fail", str(e), ""))

    def poll(self):
        try:
            while True:
                kind, message, preview = self.queue.get_nowait()
                self.say(("✔  " if kind == "ok" else "✘  ") + message)
                if preview:
                    self.say("Preview: " + preview)
                self.app.say(message, GOOD if kind == "ok" else BAD)
                for b in (self.enc_btn, self.dec_btn):
                    b.set_enabled(True)
        except queue.Empty:
            pass
        self.after(100, self.poll)


# =============================================================================
#  PART 4 - THE APP WINDOW
# =============================================================================

class App(tk.Tk):
    PAGES = [("caesar", "Caesar Cipher", CaesarPage), ("strength", "Password Strength", StrengthPage),
             ("generator", "Password Generator", GeneratorPage), ("login", "Login System", LoginPage),
             ("xor", "XOR File Encryption", XorPage)]

    def __init__(self):
        super().__init__()
        self.title("SAM Cipher Vault")
        self.geometry("1080x700")
        self.minsize(980, 660)
        self.configure(bg=BG)

        side = tk.Frame(self, bg=SIDE, width=230)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        tk.Label(side, text="SAM", font=("Segoe UI", 30, "bold"), bg=SIDE, fg=ACCENT).pack(anchor="w", padx=22, pady=(24, 0))
        tk.Label(side, text="CIPHER VAULT", font=("Segoe UI", 11, "bold"), bg=SIDE, fg=TEXT).pack(anchor="w", padx=24)
        tk.Label(side, text="SAM AI Technologies\nCyber Security Internship", font=("Segoe UI", 8), bg=SIDE,
                 fg=MUTED, justify="left").pack(anchor="w", padx=24, pady=(4, 22))

        main = tk.Frame(self, bg=BG)
        main.pack(side="right", fill="both", expand=True)
        self.status = tk.Label(main, text="", font=F_BODY, bg=SIDE, fg=MUTED, anchor="w", padx=20, pady=8)
        self.status.pack(side="bottom", fill="x")
        stack = tk.Frame(main, bg=BG)
        stack.pack(fill="both", expand=True)
        stack.rowconfigure(0, weight=1)
        stack.columnconfigure(0, weight=1)

        self.pages, self.nav, self.current = {}, {}, None
        for n, (key, label, cls) in enumerate(self.PAGES, 1):
            page = cls(stack, self)
            page.grid(row=0, column=0, sticky="nsew")
            self.pages[key] = page
            item = tk.Label(side, text=f"  {n}   {label}", font=F_BOLD, bg=SIDE, fg=MUTED, anchor="w",
                            padx=14, pady=11, cursor="hand2")
            item.pack(fill="x")
            item.bind("<Button-1>", lambda e, k=key: self.show(k))
            item.bind("<Enter>", lambda e, k=key: k != self.current and self.nav[k].config(fg=TEXT))
            item.bind("<Leave>", lambda e, k=key: k != self.current and self.nav[k].config(fg=MUTED))
            self.nav[key] = item
            self.bind(f"<Control-Key-{n}>", lambda e, k=key: self.show(k))

        MatrixRain(side, 230, 150).pack(side="bottom")
        self.show("caesar")
        self.say("Tip: Ctrl+1 ... Ctrl+5 switch tools.")

    def show(self, key):
        self.current = key
        self.pages[key].tkraise()
        self.pages[key].on_show()
        for k, item in self.nav.items():
            item.config(bg=PANEL if k == key else SIDE, fg=ACCENT if k == key else MUTED)

    def say(self, text, color=MUTED):
        self.status.config(text=text, fg=color)

    def copy(self, text):
        if not text:
            return self.say("Nothing to copy yet.", BAD)
        self.clipboard_clear()
        self.clipboard_append(text)
        self.say("Copied to the clipboard. It will be cleared in 30 seconds.", GOOD)
        self.after(30_000, lambda: self.clear_clipboard(text))

    def clear_clipboard(self, text):
        try:
            if self.clipboard_get() == text:       # only clear it if we put it there
                self.clipboard_clear()
        except tk.TclError:
            pass

    def test_password(self, pw):
        self.pages["strength"].set_password(pw)
        self.pages["strength"].toggle() if self.pages["strength"].entry.cget("show") else None
        self.show("strength")


if __name__ == "__main__":
    App().mainloop()
