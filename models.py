from sqlalchemy import Column, Integer, String, Boolean, DateTime, ForeignKey, JSON, Text, Float, LargeBinary
from sqlalchemy.orm import relationship
from datetime import datetime
from db import Base

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(255), unique=True, index=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_ip = Column(String(64), nullable=True)
    last_device = Column(String(255), nullable=True)
    mfa_enabled = Column(Boolean, default=False)

    mfa_secret = relationship("MFASecret", back_populates="user", uselist=False)
    events = relationship("EventLog", back_populates="user")

class MFASecret(Base):
    __tablename__ = "mfa_secrets"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    encrypted_secret = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="mfa_secret")

class EventLog(Base):
    __tablename__ = "event_logs"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    event_type = Column(String(64), nullable=False)
    success = Column(Boolean, default=True)
    ip = Column(String(64), nullable=True)
    device = Column(String(255), nullable=True)
    details = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="events")

class AuthConfig(Base):
    __tablename__ = "auth_config"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    passkeys_registered = Column(Boolean, default=False)
    totp_enabled = Column(Boolean, default=False)
    sms_enabled = Column(Boolean, default=False)
    recovery_codes_enabled = Column(Boolean, default=True)
    updated_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User")

class AuthAttempt(Base):
    __tablename__ = "auth_attempts"
    id = Column(Integer, primary_key=True)
    username = Column(String(255), nullable=True, index=True)
    ip = Column(String(64), nullable=False, index=True)
    device = Column(String(255), nullable=True)
    success = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)

class IdentityProfile(Base):
    __tablename__ = "identity_profiles"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=True)
    events = Column(Integer, default=0)

    entropy_avg = Column(Float, nullable=True)
    entropy_std = Column(Float, nullable=True)
    zxcvbn_avg = Column(Float, nullable=True)

    top_device = Column(String(255), nullable=True)
    top_device_share = Column(Float, nullable=True)

    hour_mean = Column(Integer, nullable=True)
    window_hours = Column(Integer, nullable=True)

    extra = Column(JSON, default=dict)
    updated_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User")

class WebAuthnCredential(Base):
    __tablename__ = "webauthn_credentials"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)
    credential_id = Column(String(255), unique=True, nullable=False)
    public_key = Column(LargeBinary, nullable=False)
    sign_count = Column(Integer, default=0)
    transports = Column(JSON, default=list)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User")

class WebAuthnChallenge(Base):
    __tablename__ = "webauthn_challenges"
    id = Column(Integer, primary_key=True)
    username = Column(String(255), index=True)
    kind = Column(String(32), nullable=False)
    challenge = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

class ModuleStatus(Base):
    __tablename__ = "module_status"
    id = Column(Integer, primary_key=True)
    module = Column(String(50), default="perseus", unique=True)
    version = Column(String(32), default="0.1.0")
    last_heartbeat_at = Column(DateTime, default=datetime.utcnow)
    heartbeat_ok = Column(Boolean, default=False)
    license_status = Column(String(32), default="unknown")
    error = Column(String(255), default="")
