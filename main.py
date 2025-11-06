import os
import math
import asyncio
import datetime
from fastapi import FastAPI, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from sqlalchemy import text
from db import Base, engine, get_db
from models import User, MFASecret, EventLog, AuthConfig, AuthAttempt, WebAuthnCredential, WebAuthnChallenge, ModuleStatus
from schemas import (
    PasswordAssessIn, PasswordAssessOut, PatternFlag,
    MFASetupIn, MFASetupOut, MFAVerifyIn, MFAVerifyOut,
    RiskScoreIn, RiskScoreOut,
    PasskeyConfigIn, PasskeyReadinessOut,
    RBADecisionIn, RBADecisionOut,
    IdentityProfileOut, IdentityAnomalyIn, IdentityAnomalyOut,
    AttackerViewIn, AttackerViewOut,
    WebAuthnUserIn, WebAuthnOptionsOut, WebAuthnVerifyIn
)
from hibp import pwned_password_check
from patterns import analyze_patterns
from policy import simulate_policies_v2
from risk import compute_risk
from zxcvbn import zxcvbn
from totp import create_secret, encrypt_secret, decrypt_secret, provisioning_uri, qr_base64, verify_code
from security import record_and_decide
from fingerprint import update_identity_profile, compute_anomaly
from auth_gate import gate_middleware, handle_login
from constellation import heartbeat_loop
from webauthn import (
    generate_registration_options, generate_authentication_options,
    verify_registration_response, verify_authentication_response,
    options_to_json,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria, UserVerificationRequirement,
    AttestationConveyancePreference, PublicKeyCredentialDescriptor,
    PublicKeyCredentialType, RegistrationCredential, AuthenticationCredential,
    ResidentKeyRequirement,
)
from passkeys import rp_info, b64url_encode, b64url_decode
from sec.headers import SecurityHeadersMiddleware
from sec.csrf import router as csrf_router
from sec.ratelimit import limit_webauthn, limit_assess
from sec.webauthn_ttl import ensure_fresh
from internal_router import router as internal_router
from admin_audit import router as admin_audit_router
import json

app = FastAPI(title="PERSEUS", version="0.1.0")

# Security middleware (must be before CORS)
app.add_middleware(SecurityHeadersMiddleware)

# CORS configuration (safe for production)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("startup")
async def _constellation_start():
    asyncio.create_task(heartbeat_loop())

app.middleware("http")(gate_middleware)

def _client_ip(req: Request, fallback: str | None = None) -> str:
    xff = req.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    xr = req.headers.get("x-real-ip")
    if xr:
        return xr.strip()
    return fallback or "0.0.0.0"

def compute_fallback_risk(passkeys: bool, totp: bool, sms: bool, rc: bool) -> int:
    """
    0 (low) → 100 (high). Penalizza fallback phishable.
    """
    risk = 0
    risk += 60 if not passkeys else 10
    if sms:
        risk += 20
    if totp:
        risk += 10
    if rc:
        risk += 10
    return max(0, min(100, risk))

def phishing_resistance(passkeys: bool, sms: bool, totp: bool) -> int:
    """
    0 (poor) → 100 (excellent). Premia metodi non-phishable.
    """
    score = 100
    if not passkeys:
        score -= 40
    if sms:
        score -= 40
    if totp:
        score -= 10
    return max(0, min(100, score))

@app.get("/meta")
def meta():
    return {"status": "PERSEUS API running", "health": "/health", "docs": "/docs"}

@app.get("/health")
@app.get("/healthz")
@app.head("/health")
@app.head("/healthz")
def health():
    return {"status": "ok"}

@app.get("/readyz")
def readyz(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        return {"status": "ready", "database": "ok"}
    except Exception as e:
        return {"status": "not_ready", "database": "error", "error": str(e)}

@app.get("/admin/status")
def admin_status(db: Session = Depends(get_db)):
    st = db.query(ModuleStatus).filter(ModuleStatus.module=="perseus").one_or_none()
    if not st:
        return {"module":"perseus","version":"0.1.0","heartbeat":"never","license_status":"unknown","ok":False}
    INTERVAL = int(os.getenv("CONSTELLATION_INTERVAL","60"))
    fresh = (datetime.datetime.utcnow() - st.last_heartbeat_at).total_seconds() <= (2*INTERVAL)
    return {
        "module": st.module,
        "version": st.version,
        "last_heartbeat_at": st.last_heartbeat_at.isoformat()+"Z",
        "ok": bool(st.heartbeat_ok and fresh),
        "license_status": st.license_status,
        "error": st.error,
    }

@app.post("/password/assess", response_model=PasswordAssessOut)
def password_assess(payload: PasswordAssessIn, request: Request, db: Session = Depends(get_db), _rl: None = Depends(limit_assess)):
    zx = zxcvbn(payload.password)
    score = zx.get("score", 0)
    entropy = zx.get("entropy", 0.0) if "entropy" in zx else zx.get("guesses_log10", 0.0)*3.321928

    flags = analyze_patterns(payload.password)

    pwned, count = pwned_password_check(payload.password)

    username = payload.username or "anonymous"
    user = db.query(User).filter(User.username == username).one_or_none()
    
    if not user and username != "anonymous":
        user = User(username=username)
        db.add(user)
        db.flush()
    
    last_ip = user.last_ip if user else None
    last_device = user.last_device if user else None
    mfa_enabled = bool(user and user.mfa_enabled)

    # Recupera stato passkeys/MFA
    cfg = None
    if user:
        cfg = db.query(AuthConfig).filter(AuthConfig.user_id == user.id).one_or_none()

    passkeys_on = bool(cfg and cfg.passkeys_registered)
    sms_on = bool(cfg and cfg.sms_enabled)

    # Policy simulator (nuova versione)
    policies = simulate_policies_v2(
        payload.password,
        payload.username,
        pwned,
        score,
        flags,
        passkeys_registered=passkeys_on,
        mfa_enabled=mfa_enabled
    )

    risk, reasons = compute_risk(payload.context.model_dump() if payload.context else {}, score, pwned, mfa_enabled, last_ip, last_device)

    # Tweak leggero: passkeys riducono, SMS fallback aumenta
    if passkeys_on:
        risk = max(0.0, risk - 5.0)
        reasons.append("Phishing-resistant authentication active (passkeys).")
    if sms_on:
        risk = min(100.0, risk + 10.0)
        reasons.append("SMS fallback increases phishing exposure.")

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

    anomaly_score = None
    anomaly_reasons = None
    try:
        if user:
            update_identity_profile(db, user.id)
            db.commit()
            
            hour = None
            if payload.context and payload.context.local_time:
                try:
                    from datetime import datetime as dt
                    hour = dt.fromisoformat(payload.context.local_time.replace('Z', '+00:00')).hour
                except Exception:
                    pass
            if hour is None:
                from datetime import datetime as dt
                hour = dt.utcnow().hour
            
            device_id = payload.context.device_id if payload.context else None
            signals = {
                "entropy_bits": entropy,
                "zxcvbn_score": score,
                "device_id": device_id,
                "hour": hour,
                "pwned": pwned
            }
            anomaly_score, anomaly_reasons, _ = compute_anomaly(db, user.id, signals)
    except Exception:
        pass

    return PasswordAssessOut(
        zxcvbn_score=score,
        entropy_bits=float(entropy),
        pwned=pwned,
        pwned_count=count,
        pattern_flags=[PatternFlag(**f) for f in flags],
        policy_results=policies,
        risk_score=risk,
        recommendations=rec,
        identity_anomaly_score=float(anomaly_score) if anomaly_score is not None else None,
        identity_anomaly_reasons=anomaly_reasons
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

@app.get("/passkeys/readiness", response_model=PasskeyReadinessOut)
def passkeys_readiness(username: str = Query(default="anonymous"), db: Session = Depends(get_db)):
    user = None
    if username and username != "anonymous":
        user = db.query(User).filter(User.username == username).one_or_none()

    cfg = None
    if user:
        cfg = db.query(AuthConfig).filter(AuthConfig.user_id == user.id).one_or_none()

    if not cfg:
        cfg = AuthConfig(
            user_id=user.id if user else None,
            passkeys_registered=False,
            totp_enabled=bool(user and user.mfa_enabled),
            sms_enabled=False,
            recovery_codes_enabled=True
        )

    fallback_methods = []
    if cfg.sms_enabled: fallback_methods.append("sms")
    if cfg.totp_enabled: fallback_methods.append("totp")
    if cfg.recovery_codes_enabled: fallback_methods.append("recovery_codes")

    risk = compute_fallback_risk(cfg.passkeys_registered, cfg.totp_enabled, cfg.sms_enabled, cfg.recovery_codes_enabled)
    phish = phishing_resistance(cfg.passkeys_registered, cfg.sms_enabled, cfg.totp_enabled)

    rec = []
    if not cfg.passkeys_registered:
        rec.append("Enable passkeys (FIDO2/WebAuthn) for phishing-resistant authentication.")
    if cfg.sms_enabled:
        rec.append("Disable SMS fallback; prefer passkeys or authenticator apps.")
    if cfg.totp_enabled and cfg.passkeys_registered:
        rec.append("Prefer passkeys over TOTP for high-risk flows.")
    if cfg.recovery_codes_enabled:
        rec.append("Store recovery codes offline and rotate after use.")

    return PasskeyReadinessOut(
        username=username,
        passkeys_registered=bool(cfg.passkeys_registered),
        fallback_methods=fallback_methods,
        fallback_risk=risk,
        phishing_resistance_score=phish,
        recommendations=rec
    )

@app.post("/passkeys/config", response_model=PasskeyReadinessOut)
def set_passkeys_config(payload: PasskeyConfigIn, db: Session = Depends(get_db)):
    username = payload.username or "anonymous"
    user = None
    if username != "anonymous":
        user = db.query(User).filter(User.username == username).one_or_none()
        if not user:
            user = User(username=username)
            db.add(user)
            db.commit()
            db.refresh(user)

    cfg = db.query(AuthConfig).filter(AuthConfig.user_id == (user.id if user else None)).one_or_none() if user else None

    if cfg:
        cfg.passkeys_registered = payload.passkeys_registered
        cfg.totp_enabled = payload.totp_enabled
        cfg.sms_enabled = payload.sms_enabled
        cfg.recovery_codes_enabled = payload.recovery_codes_enabled
    else:
        cfg = AuthConfig(
            user_id=user.id if user else None,
            passkeys_registered=payload.passkeys_registered,
            totp_enabled=payload.totp_enabled,
            sms_enabled=payload.sms_enabled,
            recovery_codes_enabled=payload.recovery_codes_enabled
        )
        db.add(cfg)

    db.commit()

    fallback_methods = []
    if cfg.sms_enabled: fallback_methods.append("sms")
    if cfg.totp_enabled: fallback_methods.append("totp")
    if cfg.recovery_codes_enabled: fallback_methods.append("recovery_codes")

    risk = compute_fallback_risk(cfg.passkeys_registered, cfg.totp_enabled, cfg.sms_enabled, cfg.recovery_codes_enabled)
    phish = phishing_resistance(cfg.passkeys_registered, cfg.sms_enabled, cfg.totp_enabled)

    rec = []
    if not cfg.passkeys_registered:
        rec.append("Enable passkeys (FIDO2/WebAuthn) for phishing-resistant authentication.")
    if cfg.sms_enabled:
        rec.append("Disable SMS fallback; prefer passkeys or authenticator apps.")
    if cfg.totp_enabled and cfg.passkeys_registered:
        rec.append("Prefer passkeys over TOTP for high-risk flows.")
    if cfg.recovery_codes_enabled:
        rec.append("Store recovery codes offline and rotate after use.")

    return PasskeyReadinessOut(
        username=username,
        passkeys_registered=bool(cfg.passkeys_registered),
        fallback_methods=fallback_methods,
        fallback_risk=risk,
        phishing_resistance_score=phish,
        recommendations=rec
    )

@app.post("/rba/decision", response_model=RBADecisionOut)
def rba_decision(payload: RBADecisionIn, request: Request, db: Session = Depends(get_db)):
    username = payload.username or "anonymous"
    ip = (payload.context.ip if payload.context and payload.context.ip else None)
    ip = ip or _client_ip(request)

    action, reasons, th_secs, bl_secs = record_and_decide(ip, username, payload.success)

    db.add(AuthAttempt(username=username, ip=ip, device=(payload.context.device_id if payload.context else None),
                       success=bool(payload.success)))
    db.add(EventLog(event_type="RBA_DECISION", success=(action in ("allow", "mfa")),
                    ip=ip, device=(payload.context.device_id if payload.context else None),
                    details={"action": action, "reasons": reasons, "throttle": th_secs, "block": bl_secs,
                             "username": username}))
    db.commit()

    level = "low"
    if action == "mfa":
        level = "medium"
    elif action == "throttle":
        level = "high"
    elif action == "block":
        level = "critical"

    return RBADecisionOut(action=action, level=level, reasons=reasons,
                          throttle_seconds=int(th_secs), block_seconds=int(bl_secs))

@app.get("/identity/fingerprint", response_model=IdentityProfileOut)
def identity_fingerprint(username: str, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == username).one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    prof = update_identity_profile(db, user.id)
    db.commit()
    return IdentityProfileOut(
        username=username,
        events=prof.events or 0,
        entropy_avg=prof.entropy_avg,
        entropy_std=prof.entropy_std,
        zxcvbn_avg=prof.zxcvbn_avg,
        top_device=prof.top_device,
        top_device_share=prof.top_device_share,
        hour_mean=prof.hour_mean,
        window_hours=prof.window_hours,
        extra=prof.extra
    )

@app.post("/identity/anomaly", response_model=IdentityAnomalyOut)
def identity_anomaly(payload: IdentityAnomalyIn, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == payload.username).one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    prof = update_identity_profile(db, user.id)
    db.flush()
    score, reasons, prof = compute_anomaly(db, user.id, payload.signals.model_dump())
    db.commit()
    return IdentityAnomalyOut(
        anomaly_score=float(score),
        reasons=reasons,
        baseline=IdentityProfileOut(
            username=payload.username,
            events=prof.events or 0,
            entropy_avg=prof.entropy_avg,
            entropy_std=prof.entropy_std,
            zxcvbn_avg=prof.zxcvbn_avg,
            top_device=prof.top_device,
            top_device_share=prof.top_device_share,
            hour_mean=prof.hour_mean,
            window_hours=prof.window_hours,
            extra=prof.extra
        )
    )

@app.post("/attacker/view", response_model=AttackerViewOut)
def attacker_view(payload: AttackerViewIn):
    # 1) zxcvbn base (no logging della password)
    zx = zxcvbn(payload.password)
    seq = zx.get("sequence") or []
    crack_display = zx.get("crack_times_display") or {}
    feedback = zx.get("feedback") or {}

    # 2) pattern engine interno
    flags = analyze_patterns(payload.password)

    # 3) estrazioni didattiche (robuste con fallback)
    dict_hits = []
    kb_walks = []
    seqs = []
    reps = []
    for m in seq:
        pat = (m.get("pattern") or "").lower()
        token = m.get("token") or m.get("matched_word")
        if not token:
            continue
        if pat == "dictionary":
            dict_hits.append(str(token))
        elif pat == "spatial":
            kb_walks.append(str(token))
        elif pat == "sequence":
            seqs.append(str(token))
        elif pat == "repeat":
            reps.append(str(token))

    # 4) suggerimenti
    sugg = []
    if feedback.get("warning"):
        sugg.append(str(feedback["warning"]))
    for s in (feedback.get("suggestions") or []):
        if s:
            sugg.append(str(s))
    if any(f.get("code") in ("REPEAT","SEQUENCE","KEYBOARD") for f in flags):
        sugg.append("Avoid sequences, keyboard walks and repeated chunks.")
    if not dict_hits and zx.get("score", 0) < 3:
        sugg.append("Use a longer passphrase (12–16+) with unrelated words.")

    # 5) crack time "scenari"
    guess = {
        "online_slow_100_per_hour": crack_display.get("online_throttling_100_per_hour", "n/a"),
        "online_fast_10_per_second": crack_display.get("online_no_throttling_10_per_second", "n/a"),
        "offline_fast_hashing": crack_display.get("offline_fast_hashing_1e10_per_second", "n/a"),
    }

    return AttackerViewOut(
        guess_scenarios=guess,
        patterns=[PatternFlag(**f) for f in flags],
        dictionary_hits=dict_hits,
        keyboard_walks=kb_walks,
        sequences=seqs,
        repeats=reps,
        suggestions=sugg
    )

@app.post("/webauthn/register/options", response_model=WebAuthnOptionsOut)
def webauthn_register_options(payload: WebAuthnUserIn, request: Request, db: Session = Depends(get_db), _rl: None = Depends(limit_webauthn)):
    rp_id, origin, rp_name = rp_info(request)
    u = payload.username.strip()
    if not u:
        raise HTTPException(status_code=400, detail="Username required")
    user = db.query(User).filter(User.username==u).one_or_none()
    if not user:
        user = User(username=u)
        db.add(user)
        db.commit()
        db.refresh(user)
    creds = db.query(WebAuthnCredential).filter(WebAuthnCredential.user_id==user.id).all()
    exclude = [PublicKeyCredentialDescriptor(id=b64url_decode(c.credential_id), type=PublicKeyCredentialType.PUBLIC_KEY) for c in creds]
    options = generate_registration_options(
        rp_id=rp_id, rp_name=rp_name,
        user_id=str(user.id).encode(), user_name=u, user_display_name=payload.display_name or u,
        attestation=AttestationConveyancePreference.NONE,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED, user_verification=UserVerificationRequirement.PREFERRED),
        exclude_credentials=exclude,
    )
    db.add(WebAuthnChallenge(username=u, kind="register", challenge=options.challenge))
    db.commit()
    return WebAuthnOptionsOut(publicKey=json.loads(options_to_json(options)))

@app.post("/webauthn/register/verify")
def webauthn_register_verify(payload: WebAuthnVerifyIn, request: Request, db: Session = Depends(get_db), _rl: None = Depends(limit_webauthn)):
    rp_id, origin, rp_name = rp_info(request)
    u = payload.username.strip()
    user = db.query(User).filter(User.username==u).one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    ch = db.query(WebAuthnChallenge).filter(WebAuthnChallenge.username==u, WebAuthnChallenge.kind=="register").order_by(WebAuthnChallenge.id.desc()).first()
    if not ch:
        raise HTTPException(status_code=400, detail="Registration challenge not found")
    if not ensure_fresh(ch.created_at):
        raise HTTPException(status_code=400, detail="Challenge expired")
    cred = RegistrationCredential.parse_obj(payload.credential)
    v = verify_registration_response(
        credential=cred, expected_challenge=ch.challenge,
        expected_rp_id=rp_id, expected_origin=origin, require_user_verification=True)
    db.add(WebAuthnCredential(
        user_id=user.id, credential_id=b64url_encode(v.credential_id),
        public_key=v.credential_public_key, sign_count=v.sign_count or 0,
        transports=payload.credential.get("transports") or []))
    cfg = db.query(AuthConfig).filter(AuthConfig.user_id==user.id).one_or_none()
    if not cfg:
        cfg = AuthConfig(user_id=user.id)
        db.add(cfg)
    cfg.passkeys_registered = True
    db.add(EventLog(user_id=user.id, event_type="WEBAUTHN_REGISTER", success=True, details={"rp_id": rp_id}))
    db.commit()
    return {"registered": True}

@app.post("/webauthn/authenticate/options", response_model=WebAuthnOptionsOut)
def webauthn_authn_options(payload: WebAuthnUserIn, request: Request, db: Session = Depends(get_db), _rl: None = Depends(limit_webauthn)):
    rp_id, origin, rp_name = rp_info(request)
    u = (payload.username or "").strip()
    if not u:
        raise HTTPException(status_code=400, detail="Username required")
    user = db.query(User).filter(User.username==u).one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    creds = db.query(WebAuthnCredential).filter(WebAuthnCredential.user_id==user.id).all()
    if not creds:
        raise HTTPException(status_code=400, detail="No passkeys for this user")
    allow = [PublicKeyCredentialDescriptor(id=b64url_decode(c.credential_id), type=PublicKeyCredentialType.PUBLIC_KEY) for c in creds]
    options = generate_authentication_options(rp_id=rp_id, allow_credentials=allow, user_verification=UserVerificationRequirement.PREFERRED)
    db.add(WebAuthnChallenge(username=u, kind="authenticate", challenge=options.challenge))
    db.commit()
    return WebAuthnOptionsOut(publicKey=json.loads(options_to_json(options)))

@app.post("/webauthn/authenticate/verify")
def webauthn_authn_verify(payload: WebAuthnVerifyIn, request: Request, db: Session = Depends(get_db), _rl: None = Depends(limit_webauthn)):
    rp_id, origin, rp_name = rp_info(request)
    u = payload.username.strip()
    user = db.query(User).filter(User.username==u).one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    ch = db.query(WebAuthnChallenge).filter(WebAuthnChallenge.username==u, WebAuthnChallenge.kind=="authenticate").order_by(WebAuthnChallenge.id.desc()).first()
    if not ch:
        raise HTTPException(status_code=400, detail="Auth challenge not found")
    if not ensure_fresh(ch.created_at):
        raise HTTPException(status_code=400, detail="Challenge expired")
    cred = db.query(WebAuthnCredential).filter(WebAuthnCredential.user_id==user.id).first()
    if not cred:
        raise HTTPException(status_code=400, detail="No stored credential")
    assertion = AuthenticationCredential.parse_obj(payload.credential)
    v = verify_authentication_response(
        credential=assertion, expected_challenge=ch.challenge,
        expected_rp_id=rp_id, expected_origin=origin,
        credential_public_key=cred.public_key, credential_current_sign_count=cred.sign_count,
        require_user_verification=True)
    cred.sign_count = v.new_sign_count or cred.sign_count
    db.add(EventLog(user_id=user.id, event_type="WEBAUTHN_AUTH", success=True, details={"rp_id": rp_id}))
    db.commit()
    return {"valid": True}

@app.api_route("/login", methods=["GET","POST"])
async def preview_login(request: Request):
    return await handle_login(request)

app.include_router(csrf_router)
app.include_router(internal_router)
app.include_router(admin_audit_router)

app.mount("/", StaticFiles(directory="static", html=True), name="ui")
