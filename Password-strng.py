import getpass
import hashlib
import math
import os
import re
import secrets
import sqlite3
import string

DB_FILE = "password_history.db"
PBKDF2_ROUNDS = 200_000

# Small sample list. For real use, load a bigger list such as
# rockyou.txt or the "10-million-password-list-top-100000" file.
COMMON_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "qwerty", "abc123",
    "password1", "111111", "iloveyou", "admin", "welcome", "letmein",
    "monkey", "dragon", "football", "login", "princess", "qwerty123",
    "passw0rd", "p@ssw0rd", "1q2w3e4r", "sunshine", "master", "hello123",
}
KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
WORDS = [
    "river", "falcon", "maple", "orbit", "candle", "harbor", "violet",
    "thunder", "pebble", "lantern", "meadow", "copper", "glacier",
    "whisper", "anchor", "ember", "canyon", "velvet", "rocket", "willow",
    "marble", "compass", "saddle", "breeze", "jungle", "pixel", "cactus",
    "summit", "tundra", "mosaic", "nectar", "quartz",
]


# ---------- analysis ----------
def load_wordlist(path):
    """Add passwords from a text file (one per line) to the common set."""
    with open(path, encoding="utf-8", errors="ignore") as f:
        COMMON_PASSWORDS.update(line.strip().lower() for line in f)


def charset_size(pw):
    size = 0
    if re.search(r"[a-z]", pw): size += 26
    if re.search(r"[A-Z]", pw): size += 26
    if re.search(r"\d", pw): size += 10
    if re.search(r"[^\w\s]", pw): size += 32
    return size


def entropy_bits(pw):
    """Rough estimate: length * log2(pool size). Assumes random characters,
    so it overestimates for human-made passwords."""
    size = charset_size(pw)
    return len(pw) * math.log2(size) if size else 0.0


def has_sequence(pw, n=4):
    low = pw.lower()
    rows = KEYBOARD_ROWS + [string.ascii_lowercase]
    for row in rows:
        for seq in (row, row[::-1]):
            for i in range(len(seq) - n + 1):
                if seq[i:i + n] in low:
                    return True
    return False


def normalize_leet(pw):
    """Undo simple substitutions so 'P@ssw0rd' matches 'password'."""
    table = str.maketrans("@4310$5!7", "aaeiossit")
    return pw.lower().translate(table)


def analyze(pw):
    score, issues, good = 0, [], []

    # length
    if len(pw) < 8:
        issues.append("Too short (under 8 characters).")
    elif len(pw) < 12:
        score += 1
        issues.append("Okay length, but 12+ characters is much better.")
    elif len(pw) < 16:
        score += 2
        good.append("Good length.")
    else:
        score += 3
        good.append("Excellent length.")

    # complexity
    kinds = sum(bool(re.search(p, pw)) for p in
                (r"[a-z]", r"[A-Z]", r"\d", r"[^\w\s]"))
    score += kinds - 1 if kinds else 0
    if kinds < 3:
        issues.append("Mix lowercase, uppercase, digits and symbols.")
    else:
        good.append(f"Uses {kinds} character types.")

    # common / predictable
    if pw.lower() in COMMON_PASSWORDS or normalize_leet(pw) in COMMON_PASSWORDS:
        score = 0
        issues.append("This is a very common password (or a trivial variation).")
    if has_sequence(pw):
        score -= 1
        issues.append("Contains a keyboard or alphabet sequence (e.g. 'qwer', 'abcd', '1234').")
    if re.search(r"(.)\1{2,}", pw):
        score -= 1
        issues.append("Contains repeated characters (e.g. 'aaa').")
    if re.fullmatch(r"[A-Za-z]+\d{1,4}[^\w\s]?", pw):
        score -= 1
        issues.append("Pattern 'word + digits' is the first thing attackers try.")

    bits = entropy_bits(pw)
    score = max(0, min(score, 6))
    labels = ["Very weak", "Very weak", "Weak", "Fair", "Good", "Strong", "Very strong"]
    return {"label": labels[score], "score": score, "entropy": bits,
            "issues": issues, "good": good}


# ---------- suggestions ----------
def random_password(length=16):
    pools = [string.ascii_lowercase, string.ascii_uppercase,
             string.digits, "!@#$%^&*()-_=+"]
    chars = [secrets.choice(p) for p in pools]  # guarantee each type
    allchars = "".join(pools)
    chars += [secrets.choice(allchars) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def passphrase(words=4):
    picks = [secrets.choice(WORDS) for _ in range(words)]
    return "-".join(picks) + "-" + str(secrets.randbelow(100))


def suggest():
    return [random_password(16), random_password(20), passphrase(4)]


# ---------- password history (optional) ----------
def db():
    con = sqlite3.connect(DB_FILE)
    con.execute("""CREATE TABLE IF NOT EXISTS history (
        id INTEGER PRIMARY KEY, username TEXT, salt BLOB, hash BLOB)""")
    return con


def _hash(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, PBKDF2_ROUNDS)


def was_used_before(username, pw):
    con = db()
    rows = con.execute("SELECT salt, hash FROM history WHERE username=?",
                       (username,)).fetchall()
    con.close()
    # compare_digest avoids timing leaks
    return any(secrets.compare_digest(_hash(pw, s), h) for s, h in rows)


def save_password(username, pw):
    salt = os.urandom(16)
    con = db()
    con.execute("INSERT INTO history (username, salt, hash) VALUES (?,?,?)",
                (username, salt, _hash(pw, salt)))
    con.commit()
    con.close()


# ---------- command line ----------
def report(pw):
    r = analyze(pw)
    print(f"\nStrength: {r['label']} ({r['score']}/6)")
    print(f"Estimated entropy: {r['entropy']:.0f} bits")
    for g in r["good"]:
        print(f"  + {g}")
    for i in r["issues"]:
        print(f"  - {i}")
    return r


def main():
    print("=== Password Strength Analyzer ===")
    user = input("Username (press Enter to skip reuse check): ").strip()
    while True:
        pw = getpass.getpass("\nEnter a password (blank to quit): ")
        if not pw:
            break
        r = report(pw)
        if user and was_used_before(user, pw):
            print("  ! You have used this password before. Choose a new one.")
        elif user and r["score"] >= 4:
            if input("Save this to your history? (y/n): ").lower() == "y":
                save_password(user, pw)
                print("  Saved as a salted hash (the password itself is not stored).")
        if r["score"] < 5:
            print("\nStronger alternatives:")
            for s in suggest():
                print("   ", s)


if __name__ == "__main__":
    main()