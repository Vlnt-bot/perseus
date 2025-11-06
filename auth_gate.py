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
    return (path.startswith("/login") or 
            path.startswith("/health") or 
            path.startswith("/admin/") or 
            path.startswith("/webauthn/") or
            path.startswith("/gate/") or
            path.startswith("/internal/") or
            path.startswith("/password/") or
            path.startswith("/identity/") or
            path.startswith("/attacker/") or
            path == "/healthz" or
            path == "/readyz" or
            path == "/docs" or
            path == "/openapi.json")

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
html {{
  overflow-y:scroll;
}}
body {{
  background:#0b1020;
  color:#e2e8f0;
  font-family:'Segoe UI',system-ui,sans-serif;
  display:flex;
  flex-direction:column;
  align-items:center;
  justify-content:center;
  min-height:100vh;
  margin:0;
  overflow-x:hidden;
  overflow-y:auto;
  scrollbar-width:none;
  animation:fadeIn 0.6s ease-in;
}}
body::-webkit-scrollbar {{
  width:0px;
  background:transparent;
}}

@keyframes fadeIn {{
  from {{ opacity:0; }}
  to {{ opacity:1; }}
}}

h1 {{
  font-family:'Orbitron',sans-serif;
  font-size:64px;
  letter-spacing:2px;
  background:linear-gradient(90deg,#7c3aed,#06b6d4);
  -webkit-background-clip:text;
  color:transparent;
  animation:glowPulse 4s ease-in-out infinite;
  margin:0 0 30px 0;
  text-align:center;
}}
@keyframes glowPulse {{
  0%,100% {{ text-shadow:0 0 8px rgba(124,58,237,0.4),0 0 24px rgba(6,182,212,0.2); }}
  50% {{ text-shadow:0 0 14px rgba(124,58,237,0.8),0 0 38px rgba(6,182,212,0.5); }}
}}

form {{
  position:relative;
  display:flex;
  flex-direction:column;
  align-items:center;
}}

input[type=password] {{
  padding:10px 14px;
  border-radius:10px;
  border:1px solid #1f2a44;
  background:#111827;
  color:#e2e8f0;
  width:240px;
  font-size:16px;
  transition:border-color .3s ease, box-shadow .3s ease;
}}
input[type=password]:focus {{
  border-color:#06b6d4;
  box-shadow:0 0 10px rgba(6,182,212,0.4);
  outline:none;
}}

button {{
  margin-top:18px;
  width:240px;
  background:linear-gradient(90deg,#7c3aed,#06b6d4);
  border:none;
  color:white;
  padding:10px;
  border-radius:10px;
  font-weight:600;
  cursor:pointer;
  transition:filter .3s ease,transform .3s ease;
}}
button:hover {{
  filter:brightness(1.1);
  transform:translateY(-1px);
}}

.msg {{
  color:#ef4444;
  font-size:13px;
  margin-top:10px;
  min-height:18px;
  text-align:center;
}}

footer {{
  margin-top:30px;
  font-size:12px;
  color:#64748b;
  opacity:.8;
  text-align:center;
}}

@media (max-width: 768px) {{
  h1 {{ font-size:48px; }}
  input[type=password], button {{ width:280px; }}
}}
</style></head><body>

<h1>PERSEUS</h1>

<form method="POST" action="/login">
  <input name="code" type="password" placeholder="Access code" required>
  <button type="submit">Enter</button>
  <div class="msg">{msg}</div>
</form>

<footer>Protected Preview • PERSEUS.LYRAS.AI</footer>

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
