from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any

class Context(BaseModel):
    ip: Optional[str] = None
    device_id: Optional[str] = None
    user_agent: Optional[str] = None
    local_time: Optional[str] = None

class PasswordAssessIn(BaseModel):
    username: Optional[str] = None
    password: str = Field(min_length=1)
    context: Optional[Context] = None

class PatternFlag(BaseModel):
    code: str
    message: str

class PolicyCheck(BaseModel):
    framework: str
    passed: bool
    checks: List[Dict[str, Any]]

class PasswordAssessOut(BaseModel):
    zxcvbn_score: int
    entropy_bits: float
    pwned: bool
    pwned_count: int
    pattern_flags: List[PatternFlag]
    policy_results: List[PolicyCheck]
    risk_score: float
    recommendations: List[str]
    identity_anomaly_score: Optional[float] = None
    identity_anomaly_reasons: Optional[List[str]] = None

class MFASetupIn(BaseModel):
    username: str

class MFASetupOut(BaseModel):
    username: str
    provisioning_uri: str
    qr_png_base64: str

class MFAVerifyIn(BaseModel):
    username: str
    code: str
    context: Optional[Context] = None

class MFAVerifyOut(BaseModel):
    valid: bool

class RiskScoreIn(BaseModel):
    username: Optional[str] = None
    context: Context
    signals: Dict[str, Any] = {}

class RiskScoreOut(BaseModel):
    risk_score: float
    reasons: List[str]

class PasskeyConfigIn(BaseModel):
    username: Optional[str] = None
    passkeys_registered: bool = False
    totp_enabled: bool = False
    sms_enabled: bool = False
    recovery_codes_enabled: bool = True

class PasskeyReadinessOut(BaseModel):
    username: str
    passkeys_registered: bool
    fallback_methods: List[str]
    fallback_risk: int
    phishing_resistance_score: int
    recommendations: List[str]

class RBADecisionIn(BaseModel):
    username: Optional[str] = None
    success: Optional[bool] = None
    context: Optional[Context] = None

class RBADecisionOut(BaseModel):
    action: str
    level: str
    reasons: List[str]
    throttle_seconds: int = 0
    block_seconds: int = 0

class IdentityProfileOut(BaseModel):
    username: str
    events: int = 0
    entropy_avg: Optional[float] = None
    entropy_std: Optional[float] = None
    zxcvbn_avg: Optional[float] = None
    top_device: Optional[str] = None
    top_device_share: Optional[float] = None
    hour_mean: Optional[int] = None
    window_hours: Optional[int] = None
    extra: Optional[Dict[str, Any]] = None

class IdentitySignals(BaseModel):
    entropy_bits: Optional[float] = None
    zxcvbn_score: Optional[int] = None
    device_id: Optional[str] = None
    hour: Optional[int] = None
    pwned: Optional[bool] = None

class IdentityAnomalyIn(BaseModel):
    username: str
    signals: IdentitySignals

class IdentityAnomalyOut(BaseModel):
    anomaly_score: float
    reasons: List[str]
    baseline: IdentityProfileOut

class AttackerViewIn(BaseModel):
    username: Optional[str] = None
    password: str

class AttackerViewOut(BaseModel):
    guess_scenarios: Dict[str, str]
    patterns: List[PatternFlag]
    dictionary_hits: List[str]
    keyboard_walks: List[str]
    sequences: List[str]
    repeats: List[str]
    suggestions: List[str]

class WebAuthnUserIn(BaseModel):
    username: str
    display_name: Optional[str] = None

class WebAuthnOptionsOut(BaseModel):
    publicKey: Dict[str, Any]

class WebAuthnVerifyIn(BaseModel):
    username: str
    credential: Dict[str, Any]
