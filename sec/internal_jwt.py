import os
import time
import jwt
from fastapi import HTTPException, status, Header

SECRET = os.getenv("JWT_INTERNAL_SECRET")
AUD = os.getenv("JWT_INTERNAL_AUD", "perseus-internal")
ISS = os.getenv("JWT_INTERNAL_ISS", "lyras-core")

def verify_internal_jwt(authorization: str = Header(default="")):
    if not SECRET:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="JWT not configured")
    
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    
    token = authorization.split(" ", 1)[1]
    
    try:
        payload = jwt.decode(token, SECRET, algorithms=["HS256"], audience=AUD, issuer=ISS)
        now = int(time.time())
        if payload.get("exp") and now > payload["exp"]:
            raise HTTPException(status_code=401, detail="Token expired")
        return payload
    except jwt.PyJWTError as e:
        raise HTTPException(status_code=401, detail=f"Invalid token: {str(e)}")
