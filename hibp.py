import hashlib
import httpx
import os
import time

UA = os.getenv("HIBP_USER_AGENT", "PERSEUS/1.0")

# Semplice cache in-memory per risposte /range
# Chiave: prefix (5 char), Valore: (expires_epoch, text_response)
_CACHE: dict[str, tuple[float, str]] = {}
_TTL_SECONDS = 15 * 60  # 15 minuti

def _get_range(prefix: str) -> str:
    now = time.time()
    cached = _CACHE.get(prefix)
    if cached and cached[0] > now:
        return cached[1]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    headers = {"User-Agent": UA, "Add-Padding": "true"}
    r = httpx.get(url, headers=headers, timeout=10.0)
    r.raise_for_status()
    text = r.text
    _CACHE[prefix] = (now + _TTL_SECONDS, text)
    return text

def pwned_password_check(password: str) -> tuple[bool, int]:
    """
    K-anonymity: invia solo i primi 5 char dell'hash SHA1.
    Con cache prefissi per ridurre round-trip e migliorare privacy/latency.
    Ritorna (pwned, count).
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    text = _get_range(prefix)
    lines = text.splitlines()
    hits = {line.split(":")[0]: int(line.split(":")[1]) for line in lines if ":" in line}
    count = hits.get(suffix, 0)
    return (count > 0, count)
