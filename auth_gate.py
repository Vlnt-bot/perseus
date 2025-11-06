import os, time, hmac, hashlib
from fastapi import Request, Response
from fastapi.responses import RedirectResponse, HTMLResponse, PlainTextResponse

SECRET = os.getenv("PREVIEW_ACCESS_CODE", "")
COOKIE_NAME = "perseus_preview"
TTL = 60 * 60 * 8

_ATTEMPTS = {}

def _sign(v: str) -> str:
    key = SECRET.encode()
    return hmac.new(key, v.encode(), hashlib.sha256).hexdigest()

def _rate_ok(ip: str, limit=6, window=60):
    now = time.time()
    bucket = _ATTEMPTS.get(ip, [])
    bucket = [t for t in bucket if now - t < window]
    if len(bucket) >= limit:
        _ATTEMPTS[ip] = bucket
        return False
    bucket.append(now)
    _ATTEMPTS[ip] = bucket
    return True

def set_session(resp: Response):
    ts = str(int(time.time()))
    sig = _sign(ts)
    token = f"{ts}|{sig}"
    resp.set_cookie(
        COOKIE_NAME, token, max_age=TTL, secure=True, httponly=True, samesite="Strict", path="/"
    )

def valid_session(req: Request) -> bool:
    token = req.cookies.get(COOKIE_NAME)
    if not token: return False
    try:
        ts, sig = token.split("|", 1)
        if _sign(ts) != sig: return False
        if (time.time() - int(ts)) > TTL: return False
        return True
    except Exception:
        return False

def should_bypass(path: str) -> bool:
    return path.startswith("/login") or path.startswith("/health")

async def gate_middleware(request: Request, call_next):
    if not SECRET:
        return await call_next(request)
    if should_bypass(request.url.path) or valid_session(request):
        return await call_next(request)
    return RedirectResponse(url="/login")

def _page(msg: str = "") -> str:
    return f"""<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>PERSEUS — Access</title>
<link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@700;800&display=swap" rel="stylesheet">
<style>
body{{background:#0b1020;color:#e2e8f0;font-family:Segoe UI,system-ui,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}}
.card{{background:#0f172a;padding:28px 32px;border-radius:14px;border:1px solid rgba(255,255,255,.05);box-shadow:0 6px 28px rgba(0,0,0,.35);width:clamp(300px,92vw,360px)}}
h1{{font-family:'Orbitron',sans-serif;font-size:24px;margin:0 0 12px;background:linear-gradient(90deg,#7c3aed,#06b6d4);-webkit-background-clip:text;color:transparent;text-align:center}}
label{{font-size:12px;color:#9ca3af}}
input{{width:100%;padding:10px 14px;border-radius:10px;border:1px solid #1f2a44;background:#111827;color:#e2e8f0;margin-top:6px}}
button{{width:100%;margin-top:12px;padding:10px;border:none;border-radius:10px;background:linear-gradient(90deg,#7c3aed,#06b6d4);color:#fff;font-weight:600;cursor:pointer}}
.msg{{min-height:18px;font-size:13px;color:#fda4af;text-align:center;margin-top:8px}}
footer{{margin-top:12px;text-align:center;font-size:11px;color:#94a3b8;opacity:.8}}
</style></head><body>
<div class="card">
  <h1>PERSEUS</h1>
  <form method="POST" action="/login">
    <label>Access code</label>
    <input name="code" type="password" placeholder="Enter code" required>
    <button type="submit">Enter</button>
    <div class="msg">{msg}</div>
  </form>
  <footer>Protected Preview • LYRAS.AI</footer>
</div>
</body></html>"""

async def handle_login(request: Request):
    if request.method == "GET":
        return HTMLResponse(content=_page(""))

    form = await request.form()
    code = (form.get("code") or "").strip()
    ip = request.headers.get("x-forwarded-for") or (request.client.host if request.client else "0.0.0.0")
    if not _rate_ok(ip):
        return PlainTextResponse("Too many attempts. Try again later.", status_code=429)
    if code != SECRET:
        return HTMLResponse(content=_page("Invalid code"), status_code=401)

    resp = RedirectResponse(url="/", status_code=302)
    set_session(resp)
    return resp
