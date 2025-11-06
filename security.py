import os
import time
from collections import deque, defaultdict
from typing import Deque, Dict, Tuple, List, Optional

WINDOW_SEC = int(os.getenv("STUFF_WINDOW_SEC", "60"))
THROTTLE_SEC = int(os.getenv("STUFF_THROTTLE_SEC", "30"))
BLOCK_SEC = int(os.getenv("STUFF_BLOCK_SEC", "120"))

THROTTLE_ATTEMPTS = int(os.getenv("STUFF_THROTTLE_ATTEMPTS", "15"))
THROTTLE_DISTINCT_USERS = int(os.getenv("STUFF_THROTTLE_DISTINCT_USERS", "3"))
BLOCK_ATTEMPTS = int(os.getenv("STUFF_BLOCK_ATTEMPTS", "30"))
BLOCK_DISTINCT_USERS = int(os.getenv("STUFF_BLOCK_DISTINCT_USERS", "6"))

_attempts_by_ip: Dict[str, Deque[Tuple[float, str, bool]]] = defaultdict(deque)
_blocked_until: Dict[str, float] = {}
_throttled_until: Dict[str, float] = {}

def _prune(ip: str, now: float):
    dq = _attempts_by_ip[ip]
    while dq and (now - dq[0][0] > WINDOW_SEC):
        dq.popleft()

def record_and_decide(ip: str, username: str, success: Optional[bool]) -> Tuple[str, List[str], int, int]:
    """
    Registra l'evento in memoria e decide l'azione:
    ritorna (action, reasons, throttle_seconds, block_seconds)
    Priorità: block > throttle > mfa > allow
    """
    now = time.time()
    if ip in _blocked_until and _blocked_until[ip] > now:
        remain = int(_blocked_until[ip] - now)
        return ("block", [f"IP temporarily blocked ({remain}s left)."], 0, remain)

    if ip in _throttled_until and _throttled_until[ip] > now:
        remain = int(_throttled_until[ip] - now)
        return ("throttle", [f"IP temporarily throttled ({remain}s left)."], remain, 0)

    _attempts_by_ip[ip].append((now, username or "", bool(success)))
    _prune(ip, now)

    window = list(_attempts_by_ip[ip])
    attempts = len(window)
    distinct_users = len(set(u for _, u, _ in window if u))
    last20 = window[-20:] if len(window) >= 20 else window
    failures = sum(1 for _, _, s in last20 if s is False)
    failure_rate = failures / max(1, len(last20))

    reasons = [f"window_attempts={attempts}", f"distinct_users={distinct_users}", f"failure_rate_last20={failure_rate:.2f}"]

    if attempts >= BLOCK_ATTEMPTS and distinct_users >= BLOCK_DISTINCT_USERS:
        _blocked_until[ip] = now + BLOCK_SEC
        remain = int(_blocked_until[ip] - now)
        return ("block", reasons + ["credential stuffing pattern detected"], 0, remain)

    if attempts >= THROTTLE_ATTEMPTS and distinct_users >= THROTTLE_DISTINCT_USERS:
        _throttled_until[ip] = now + THROTTLE_SEC
        remain = int(_throttled_until[ip] - now)
        return ("throttle", reasons + ["high velocity from single IP"], remain, 0)

    if failure_rate >= 0.8 and len(last20) >= 10:
        return ("mfa", reasons + ["elevated failure rate, require step-up"], 0, 0)

    return ("allow", reasons, 0, 0)

def clear_memory_state():
    _attempts_by_ip.clear()
    _blocked_until.clear()
    _throttled_until.clear()
