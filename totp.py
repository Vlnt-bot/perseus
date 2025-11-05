import os
import base64
import io
from cryptography.fernet import Fernet
import pyotp
import qrcode

FERNET_KEY = os.getenv("FERNET_KEY")
ISSUER = os.getenv("ISSUER_NAME", "PERSEUS")

if not FERNET_KEY:
    raise RuntimeError("FERNET_KEY non impostata (vedi .env).")

fernet = Fernet(FERNET_KEY.encode() if isinstance(FERNET_KEY, str) else FERNET_KEY)

def create_secret() -> bytes:
    return pyotp.random_base32().encode()

def encrypt_secret(secret_b32: bytes) -> str:
    return fernet.encrypt(secret_b32).decode()

def decrypt_secret(token: str) -> bytes:
    return fernet.decrypt(token.encode())

def provisioning_uri(username: str, secret_b32: bytes) -> str:
    totp = pyotp.TOTP(secret_b32.decode())
    return totp.provisioning_uri(name=username, issuer_name=ISSUER)

def qr_base64(p_uri: str) -> str:
    img = qrcode.make(p_uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode()

def verify_code(secret_b32: bytes, code: str) -> bool:
    totp = pyotp.TOTP(secret_b32.decode())
    return totp.verify(code, valid_window=1)
