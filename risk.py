from typing import Dict, Any, List
from datetime import datetime

def compute_risk(context: Dict[str, Any], zxcvbn_score: int, pwned: bool, mfa_enabled: bool, last_ip: str|None) -> tuple[float, List[str]]:
    """
    Score 0-100 (alto = più rischio). Ponderazioni semplici ma trasparenti.
    """
    reasons = []
    score = 0.0

    if zxcvbn_score <= 1:
        score += 25
        reasons.append("zxcvbn molto basso (≤1).")
    elif zxcvbn_score == 2:
        score += 15
        reasons.append("zxcvbn medio-basso (=2).")

    if pwned:
        score += 35
        reasons.append("Password presente in dataset compromessi.")

    if not mfa_enabled:
        score += 15
        reasons.append("MFA non attivo.")

    ip = (context or {}).get("ip")
    if ip and last_ip and ip != last_ip:
        score += 10
        reasons.append("Nuovo IP rispetto all'ultimo login.")
    
    try:
        now = datetime.utcnow()
        if now.hour < 7 or now.hour > 22:
            score += 5
            reasons.append("Accesso fuori orario regolare.")
    except Exception:
        pass

    device = (context or {}).get("device_id")
    last_device = (context or {}).get("last_device")
    if device and last_device and device != last_device:
        score += 5
        reasons.append("Nuovo device rilevato.")

    score = max(0.0, min(100.0, score))
    return score, reasons
