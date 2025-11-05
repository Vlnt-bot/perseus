import os
import math
from fastapi import FastAPI, Depends, HTTPException
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from db import Base, engine, get_db
from models import User, MFASecret, EventLog
from schemas import (
    PasswordAssessIn, PasswordAssessOut, PatternFlag,
    MFASetupIn, MFASetupOut, MFAVerifyIn, MFAVerifyOut,
    RiskScoreIn, RiskScoreOut
)
from hibp import pwned_password_check
from patterns import analyze_patterns
from policy import simulate_policies
from risk import compute_risk
from zxcvbn import zxcvbn
from totp import create_secret, encrypt_secret, decrypt_secret, provisioning_uri, qr_base64, verify_code

app = FastAPI(title="PERSEUS", version="0.1.0")

# CORS configuration (safe for production)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# UI statica (non toccare / e /health)
app.mount("/ui", StaticFiles(directory="static", html=True), name="ui")

Base.metadata.create_all(bind=engine)

@app.get("/")
def root():
    return {"status": "PERSEUS API running", "health": "/health", "docs": "/docs"}

@app.get("/health")
def health():
    return {"status": "ok"}

@app.post("/password/assess", response_model=PasswordAssessOut)
def password_assess(payload: PasswordAssessIn, db: Session = Depends(get_db)):
    zx = zxcvbn(payload.password)
    score = zx.get("score", 0)
    entropy = zx.get("entropy", 0.0) if "entropy" in zx else zx.get("guesses_log10", 0.0)*3.321928

    flags = analyze_patterns(payload.password)

    pwned, count = pwned_password_check(payload.password)

    policies = simulate_policies(payload.password, payload.username, pwned, score, flags)

    username = payload.username or "anonymous"
    user = db.query(User).filter(User.username == username).one_or_none()
    
    if not user and username != "anonymous":
        user = User(username=username)
        db.add(user)
        db.flush()
    
    last_ip = user.last_ip if user else None
    last_device = user.last_device if user else None
    mfa_enabled = bool(user and user.mfa_enabled)

    risk, reasons = compute_risk(payload.context.model_dump() if payload.context else {}, score, pwned, mfa_enabled, last_ip, last_device)

    rec = []
    if pwned:
        rec.append("Cambia password: è comparsa in dataset compromessi.")
    if score < 3:
        rec.append("Aumenta lunghezza (12+), evita pattern e ricicli.")
    if not mfa_enabled:
        rec.append("Abilita MFA per ridurre il rischio identitario.")
    if any(f["code"] in ("REPEAT","SEQUENCE","KEYBOARD") for f in flags):
        rec.append("Evita sequenze e percorsi da tastiera prevedibili.")

    if user and payload.context:
        if payload.context.ip:
            user.last_ip = payload.context.ip
        if payload.context.device_id:
            user.last_device = payload.context.device_id

    db.add(EventLog(
        user_id=user.id if user else None,
        event_type="PASSWORD_ASSESS",
        success=True,
        ip=(payload.context.ip if payload.context else None),
        device=(payload.context.device_id if payload.context else None),
        details={
            "zxcvbn_score": score,
            "entropy_bits": entropy,
            "pwned": pwned,
            "pwned_count": count,
            "flags": [f["code"] for f in flags],
            "risk": risk,
            "reasons": reasons
        }
    ))
    db.commit()

    return PasswordAssessOut(
        zxcvbn_score=score,
        entropy_bits=float(entropy),
        pwned=pwned,
        pwned_count=count,
        pattern_flags=[PatternFlag(**f) for f in flags],
        policy_results=policies,
        risk_score=risk,
        recommendations=rec
    )

@app.post("/mfa/setup", response_model=MFASetupOut)
def mfa_setup(payload: MFASetupIn, db: Session = Depends(get_db)):
    username = payload.username
    user = db.query(User).filter(User.username == username).one_or_none()
    if not user:
        user = User(username=username)
        db.add(user)
        db.commit()
        db.refresh(user)

    secret = create_secret()
    token = encrypt_secret(secret)
    existing = db.query(MFASecret).filter(MFASecret.user_id == user.id).one_or_none()
    if existing:
        existing.encrypted_secret = token
    else:
        db.add(MFASecret(user_id=user.id, encrypted_secret=token))
    db.commit()

    uri = provisioning_uri(username, secret)
    qr_b64 = qr_base64(uri)

    db.add(EventLog(user_id=user.id, event_type="MFA_SETUP", success=True, details={"issuer": os.getenv("ISSUER_NAME", "PERSEUS")}))
    db.commit()

    return MFASetupOut(username=username, provisioning_uri=uri, qr_png_base64=qr_b64)

@app.post("/mfa/verify", response_model=MFAVerifyOut)
def mfa_verify(payload: MFAVerifyIn, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == payload.username).one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="Utente non trovato.")

    secret_row = db.query(MFASecret).filter(MFASecret.user_id == user.id).one_or_none()
    if not secret_row:
        raise HTTPException(status_code=400, detail="MFA non inizializzato.")

    secret = decrypt_secret(secret_row.encrypted_secret)
    valid = verify_code(secret, payload.code)

    if valid:
        if not user.mfa_enabled:
            user.mfa_enabled = True
        if payload.context:
            if payload.context.ip:
                user.last_ip = payload.context.ip
            if payload.context.device_id:
                user.last_device = payload.context.device_id
    
    db.add(EventLog(
        user_id=user.id,
        event_type="MFA_VERIFY",
        success=valid,
        ip=(payload.context.ip if payload.context else None),
        device=(payload.context.device_id if payload.context else None)
    ))
    db.commit()
    
    return MFAVerifyOut(valid=bool(valid))

@app.post("/risk/score", response_model=RiskScoreOut)
def risk_score(payload: RiskScoreIn, db: Session = Depends(get_db)):
    user = None
    last_ip = None
    last_device = None
    mfa_enabled = False
    if payload.username:
        user = db.query(User).filter(User.username == payload.username).one_or_none()
        if user:
            last_ip = user.last_ip
            last_device = user.last_device
            mfa_enabled = user.mfa_enabled

    risk, reasons = compute_risk(
        payload.context.model_dump(),
        zxcvbn_score=payload.signals.get("zxcvbn_score", 3),
        pwned=payload.signals.get("pwned", False),
        mfa_enabled=mfa_enabled,
        last_ip=last_ip,
        last_device=last_device
    )
    return RiskScoreOut(risk_score=risk, reasons=reasons)
