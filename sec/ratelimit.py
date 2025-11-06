import os
import time
from collections import defaultdict, deque
from fastapi import Request, HTTPException, status

RL_WEBAUTHN = int(os.getenv("RATE_LIMIT_WEBAUTHN_PER_MIN", "20"))
RL_ASSESS = int(os.getenv("RATE_LIMIT_ASSESS_PER_MIN", "120"))
WINDOW = 60

_buckets = defaultdict(deque)

def _key(request: Request, scope: str):
    xfwd = request.headers.get("x-forwarded-for")
    ip = (xfwd.split(",")[0].strip() if xfwd else (request.client.host if request.client else "unknown"))
    return f"{scope}:{ip}"

def check_rate(request: Request, scope: str, limit: int):
    now = time.time()
    q = _buckets[_key(request, scope)]
    
    while q and now - q[0] > WINDOW:
        q.popleft()
    
    if len(q) >= limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded for {scope}"
        )
    
    q.append(now)

def limit_webauthn(request: Request):
    check_rate(request, "webauthn", RL_WEBAUTHN)

def limit_assess(request: Request):
    check_rate(request, "assess", RL_ASSESS)
