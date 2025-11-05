import hashlib
import httpx
import os

UA = os.getenv("HIBP_USER_AGENT", "PERSEUS/1.0")

def pwned_password_check(password: str) -> tuple[bool, int]:
    """
    Implementazione k-anonymity: invia solo i primi 5 char dell'hash SHA1.
    Ritorna (pwned, count).
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    headers = {"User-Agent": UA, "Add-Padding": "true"}
    r = httpx.get(url, headers=headers, timeout=10.0)
    r.raise_for_status()
    lines = r.text.splitlines()
    hits = {line.split(":")[0]: int(line.split(":")[1]) for line in lines if ":" in line}
    count = hits.get(suffix, 0)
    return (count > 0, count)
