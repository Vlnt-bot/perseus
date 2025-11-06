import os
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import RedirectResponse

FORCE_HTTPS = os.getenv("FORCE_HTTPS", "false").lower() == "true"
HSTS_MAX_AGE = int(os.getenv("HSTS_MAX_AGE", "31536000"))

def build_csp():
    connect_extra = os.getenv("CSP_CONNECT_SRC_EXTRA", "").strip()
    img_extra = os.getenv("CSP_IMG_SRC_EXTRA", "").strip()

    connect_src = ["'self'"]
    if connect_extra:
        connect_src += connect_extra.split()

    img_src = ["'self'", "data:"]
    if img_extra:
        img_src += img_extra.split()

    policy = {
        "default-src": "'self'",
        "script-src": "'self' 'unsafe-inline'",
        "style-src": "'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src": "'self' https://fonts.gstatic.com data:",
        "img-src": " ".join(img_src),
        "connect-src": " ".join(connect_src),
        "frame-ancestors": "'none'",
        "base-uri": "'self'",
        "form-action": "'self'",
    }
    return "; ".join([f"{k} {v}" for k, v in policy.items()])

CSP = build_csp()

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if FORCE_HTTPS:
            proto = request.headers.get("x-forwarded-proto") or request.url.scheme
            if proto != "https":
                url = request.url.replace(scheme="https")
                return RedirectResponse(str(url))

        response = await call_next(request)

        if FORCE_HTTPS:
            response.headers["Strict-Transport-Security"] = f"max-age={HSTS_MAX_AGE}; includeSubDomains; preload"

        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        
        return response
