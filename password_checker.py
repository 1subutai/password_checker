#!/usr/bin/env python3
"""Password Strength Checker

Qiymətləndirir:
  * uzunluq və simvol müxtəlifliyi
  * entropiya təxmini
  * zəif nümunələr (ümumi parollar, ardıcıllıq, təkrar)
  * Have I Been Pwned (HIBP) üzrə sızma yoxlaması (k-anonymity ilə)

Parolun özü heç vaxt şəbəkəyə göndərilmir: yalnız SHA-1 hash-in ilk 5 simvolu.
"""

import argparse
import getpass
import hashlib
import math
import re
import string
import sys
import urllib.error
import urllib.request

HIBP_URL = "https://api.pwnedpasswords.com/range/{prefix}"

COMMON_PASSWORDS = {
    "123456", "123456789", "12345678", "password", "qwerty", "111111",
    "123123", "abc123", "password1", "iloveyou", "admin", "welcome",
    "letmein", "monkey", "dragon", "baku1234", "azerbaijan", "qwerty123",
}

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]


def charset_size(password: str) -> int:
    """Parolda istifadə olunan simvol çoxluğunun ölçüsü."""
    size = 0
    if any(c in string.ascii_lowercase for c in password):
        size += 26
    if any(c in string.ascii_uppercase for c in password):
        size += 26
    if any(c in string.digits for c in password):
        size += 10
    if any(c in string.punctuation for c in password):
        size += len(string.punctuation)
    if any(not c.isascii() for c in password):
        size += 30  # ə, ş, ç, ğ və s.
    return size


def entropy_bits(password: str) -> float:
    """Sadə entropiya təxmini: uzunluq * log2(simvol çoxluğu)."""
    size = charset_size(password)
    return len(password) * math.log2(size) if size else 0.0


def has_sequence(password: str, length: int = 4) -> bool:
    """abcd, 1234, qwer kimi ardıcıllıqları (düz və tərs) tapır."""
    lowered = password.lower()
    sources = [string.ascii_lowercase, string.digits] + KEYBOARD_ROWS
    for src in sources:
        for seq in (src, src[::-1]):
            for i in range(len(seq) - length + 1):
                if seq[i:i + length] in lowered:
                    return True
    return False


def has_repeats(password: str, length: int = 3) -> bool:
    """aaa, 111 kimi təkrarları tapır."""
    return re.search(r"(.)\1{%d,}" % (length - 1), password) is not None


def check_pwned(password: str, timeout: float = 5.0):
    """HIBP-də neçə dəfə sızdığını qaytarır. Xəta olarsa None."""
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    req = urllib.request.Request(
        HIBP_URL.format(prefix=prefix),
        headers={"User-Agent": "password-strength-checker", "Add-Padding": "true"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError):
        return None
    for line in body.splitlines():
        h, _, count = line.partition(":")
        if h.strip() == suffix:
            return int(count)
    return 0


def evaluate(password: str) -> dict:
    """Parolu qiymətləndirir və bal (0-100), səviyyə, tövsiyələr qaytarır."""
    issues, tips = [], []
    bits = entropy_bits(password)
    score = min(100, int(bits / 80 * 100))  # ~80 bit = tam bal

    if len(password) < 8:
        issues.append("Çox qısadır (8 simvoldan az).")
        tips.append("Ən azı 12 simvol istifadə et.")
        score = min(score, 20)
    elif len(password) < 12:
        tips.append("12+ simvol daha etibarlıdır.")

    if password.lower() in COMMON_PASSWORDS:
        issues.append("Ən çox istifadə olunan parollardandır.")
        score = min(score, 5)

    if has_sequence(password):
        issues.append("Ardıcıl simvollar var (abcd, 1234, qwer...).")
        score -= 15

    if has_repeats(password):
        issues.append("Təkrarlanan simvollar var (aaa, 111...).")
        score -= 10

    classes = sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(c in string.punctuation for c in password),
    ])
    if classes < 3:
        tips.append("Böyük/kiçik hərf, rəqəm və xüsusi simvolları qarışdır.")

    score = max(0, min(100, score))
    if score < 25:
        label = "Çox zəif"
    elif score < 50:
        label = "Zəif"
    elif score < 75:
        label = "Orta"
    elif score < 90:
        label = "Güclü"
    else:
        label = "Çox güclü"

    return {"score": score, "label": label, "entropy": bits,
            "issues": issues, "tips": tips}


def render_bar(score: int, width: int = 20) -> str:
    filled = round(score / 100 * width)
    return "[" + "#" * filled + "-" * (width - filled) + f"] {score}/100"


def main() -> int:
    parser = argparse.ArgumentParser(description="Parol gücü yoxlayıcı")
    parser.add_argument("--offline", action="store_true",
                        help="HIBP sızma yoxlamasını söndür")
    parser.add_argument("--password", help="Parol (təhlükəsizlik üçün tövsiyə olunmur, "
                                           "shell tarixçəsində qalır)")
    args = parser.parse_args()

    password = args.password or getpass.getpass("Parol daxil et (gizli): ")
    if not password:
        print("Parol boşdur.")
        return 1

    result = evaluate(password)
    print()
    print(f"Güc:       {result['label']}  {render_bar(result['score'])}")
    print(f"Entropiya: ~{result['entropy']:.0f} bit")

    if result["issues"]:
        print("\nProblemlər:")
        for item in result["issues"]:
            print(f"  - {item}")
    if result["tips"]:
        print("\nTövsiyələr:")
        for item in result["tips"]:
            print(f"  - {item}")

    if not args.offline:
        print("\nSızma yoxlaması (HIBP, k-anonymity):")
        count = check_pwned(password)
        if count is None:
            print("  - Yoxlamaq mümkün olmadı (şəbəkə xətası).")
        elif count == 0:
            print("  - Bilinən sızmalarda tapılmadı.")
        else:
            print(f"  - DİQQƏT: bu parol {count:,} dəfə sızmalarda görünüb. Dəyiş!")
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
