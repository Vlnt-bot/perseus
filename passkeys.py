import os
import base64
from fastapi import Request

def b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def b64url_decode(s: str) -> bytes:
    s = s + "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s.encode())

def rp_info(request: Request):
    host = (request.headers.get("host") or "").split(":")[0]
    rp_id = os.getenv("RP_ID", host)
    origin = os.getenv("RP_ORIGIN", f"https://{host}")
    rp_name = os.getenv("ISSUER_NAME", "PERSEUS")
    return rp_id, origin, rp_name
