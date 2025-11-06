import os
import time
import hmac
import hashlib
import base64
import secrets
from fastapi import APIRouter, Request, HTTPException, status
from fastapi.responses import JSONResponse

router = APIRouter(tags=["csrf"])

CSRF_TTL = 60  # 60 seconds
SECRET = os.getenv("SESSION_SECRET", "change-me-256-bit-random-key")

def _sign_csrf(payload: str) -> str:
    """Generate HMAC signature for payload."""
    return base64.urlsafe_b64encode(
        hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).digest()
    ).decode().rstrip("=")

def _make_csrf_token() -> str:
    """Create signed CSRF token with timestamp and random nonce."""
    ts = str(int(time.time()))
    nonce = secrets.token_urlsafe(16)  # 128-bit random nonce
    payload = f"{ts}|{nonce}"
    sig = _sign_csrf(payload)
    return f"{payload}|{sig}"

def _verify_csrf_token(token: str) -> bool:
    """Verify CSRF token signature and TTL."""
    if not token:
        return False
    try:
        parts = token.rsplit("|", 1)
        if len(parts) != 2:
            return False
        payload, sig = parts
        # Verify signature
        if _sign_csrf(payload) != sig:
            return False
        # Extract timestamp from payload
        ts = payload.split("|")[0]
        # Check TTL (60 seconds)
        if (time.time() - int(ts)) > CSRF_TTL:
            return False
        return True
    except (ValueError, TypeError, IndexError):
        return False

@router.get("/gate/csrf")
def get_csrf():
    """Generate signed CSRF token with 60-second TTL and random nonce."""
    token = _make_csrf_token()
    resp = JSONResponse({"csrf": token})
    # Store token in HttpOnly cookie for double-submit protection
    resp.set_cookie(
        "csrf_token",
        token,
        max_age=CSRF_TTL,
        secure=True,
        httponly=True,
        samesite="strict",
        path="/"
    )
    return resp

def require_csrf(request: Request):
    """Validate CSRF token using double-submit pattern."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        cookie_token = request.cookies.get("csrf_token", "")
        header_token = request.headers.get("X-CSRF-Token") or request.headers.get("x-csrf-token") or ""
        
        # Both must be present and match
        if not cookie_token or not header_token or cookie_token != header_token:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF check failed"
            )
        
        # Verify signature and TTL
        if not _verify_csrf_token(header_token):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF token invalid or expired"
            )
