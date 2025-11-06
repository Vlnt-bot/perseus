import secrets
from fastapi import APIRouter, Request, HTTPException, status
from fastapi.responses import JSONResponse

router = APIRouter(tags=["csrf"])

@router.get("/gate/csrf")
def get_csrf():
    token = secrets.token_urlsafe(32)
    resp = JSONResponse({"csrf": token})
    resp.set_cookie(
        "csrf_token", 
        token, 
        secure=True, 
        samesite="strict",
        httponly=False,
        path="/"
    )
    return resp

def require_csrf(request: Request):
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        cookie = request.cookies.get("csrf_token")
        header = request.headers.get("X-CSRF-Token") or request.headers.get("x-csrf-token")
        if not cookie or not header or cookie != header:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, 
                detail="CSRF check failed"
            )
