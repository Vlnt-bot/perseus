from sqlalchemy import Column, Integer, String, Boolean, DateTime, ForeignKey, JSON, Text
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
