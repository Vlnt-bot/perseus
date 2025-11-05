import re
from typing import List, Dict

SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz",
    "qwertyuiopasdfghjklzxcvbnm",
    "0123456789"
]

def _has_repeated_chars(pw: str, n: int = 3) -> bool:
    return re.search(r"(.)\1{" + str(n-1) + r",}", pw or "") is not None

def _has_sequence(pw: str, window: int = 4) -> bool:
    s = pw.lower()
    for base in SEQUENCES:
        for i in range(len(base)-window+1):
            seq = base[i:i+window]
            if seq in s or seq[::-1] in s:
                return True
    return False

def _has_keyboard_walk(pw: str) -> bool:
    return any(x in pw.lower() for x in ["qwe", "asd", "zxc", "123qwe", "1qaz"])

def analyze_patterns(password: str) -> List[Dict]:
    flags = []
    if _has_repeated_chars(password, 3):
        flags.append({"code":"REPEAT", "message":"Ripetizioni di caratteri prolungate."})
    if _has_sequence(password, 4):
        flags.append({"code":"SEQUENCE", "message":"Sequenze ovvie (es. abcd, 1234)."})
    if _has_keyboard_walk(password):
        flags.append({"code":"KEYBOARD", "message":"Pattern tastiera prevedibili."})
    if re.fullmatch(r"[A-Za-z]+", password or ""):
        flags.append({"code":"ONLY_ALPHA", "message":"Solo lettere (manca varietà)."})
    if re.fullmatch(r"\d+", password or ""):
        flags.append({"code":"ONLY_NUM", "message":"Solo numeri."})
    if len(set(password)) < max(3, len(password)//4):
        flags.append({"code":"LOW_VARIETY", "message":"Bassa varietà di caratteri."})
    return flags
