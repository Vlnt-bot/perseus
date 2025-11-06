import math
from collections import Counter
from datetime import datetime
from typing import Dict, Any, Tuple, Optional, List
from sqlalchemy.orm import Session
from models import EventLog, IdentityProfile

def _avg(arr): 
    return sum(arr)/len(arr) if arr else None

def _std(arr):
    if not arr or len(arr) < 2: 
        return None
    m = _avg(arr)
    return (sum((x - m)**2 for x in arr) / (len(arr)-1))**0.5

def _circ_dist(h1:int, h2:int) -> int:
    d = abs(int(h1) - int(h2))
    return min(d, 24 - d)

def _last_assess_events(db: Session, user_id: int, limit: int = 50) -> list:
    return (
        db.query(EventLog)
        .filter(EventLog.user_id == user_id, EventLog.event_type == "PASSWORD_ASSESS")
        .order_by(EventLog.id.desc())
        .limit(limit)
        .all()
    )

def update_identity_profile(db: Session, user_id: int, limit: int = 50) -> IdentityProfile:
    evs = _last_assess_events(db, user_id, limit)
    n = len(evs)

    prof = db.query(IdentityProfile).filter(IdentityProfile.user_id == user_id).one_or_none()
    if not prof:
        prof = IdentityProfile(user_id=user_id)
        db.add(prof)

    if n == 0:
        prof.events = 0
        prof.updated_at = datetime.utcnow()
        return prof

    entropies = []
    scores = []
    devices = []
    flags_all = []

    hours = []
    for e in evs:
        d = (e.details or {})
        if "entropy_bits" in d and isinstance(d["entropy_bits"], (int, float)):
            entropies.append(float(d["entropy_bits"]))
        if "zxcvbn_score" in d and isinstance(d["zxcvbn_score"], (int, float)):
            scores.append(float(d["zxcvbn_score"]))
        if e.device:
            devices.append(e.device)
        fl = d.get("flags")
        if isinstance(fl, list):
            flags_all.extend(fl)
        ts = getattr(e, "created_at", None)
        if ts:
            try:
                hours.append(int(ts.hour))
            except Exception:
                pass

    ent_avg = _avg(entropies)
    ent_std = _std(entropies)
    z_avg = _avg(scores)

    top_device = None
    top_share = None
    if devices:
        c = Counter(devices)
        top_device, top_count = c.most_common(1)[0]
        top_share = round(top_count / n, 3)

    hour_mean = None
    window_hours = None
    if hours:
        thetas = [2*math.pi*h/24 for h in hours]
        X = sum(math.cos(t) for t in thetas)
        Y = sum(math.sin(t) for t in thetas)
        if X != 0 or Y != 0:
            mean = math.atan2(Y, X)
            hour_mean = int((mean % (2*math.pi)) * 24 / (2*math.pi))
            window_hours = 6
        else:
            hour_mean = max(set(hours), key=hours.count)
            window_hours = 6

    prof.events = n
    prof.entropy_avg = ent_avg
    prof.entropy_std = ent_std
    prof.zxcvbn_avg = z_avg
    prof.top_device = top_device
    prof.top_device_share = top_share
    prof.hour_mean = hour_mean
    prof.window_hours = window_hours
    prof.extra = {"flag_counts": dict(Counter(flags_all))}
    prof.updated_at = datetime.utcnow()
    return prof

def compute_anomaly(
    db: Session, user_id: int, signals: Dict[str, Any]
) -> Tuple[float, List[str], IdentityProfile]:
    prof = db.query(IdentityProfile).filter(IdentityProfile.user_id == user_id).one_or_none()
    if not prof:
        prof = update_identity_profile(db, user_id)

    score = 0.0
    reasons: List[str] = []

    ent = signals.get("entropy_bits", None)
    if ent is not None and prof.entropy_avg is not None:
        if prof.entropy_std and prof.entropy_std > 0:
            z = (prof.entropy_avg - float(ent)) / prof.entropy_std
            if z > 0.75:
                add = min(30.0, (z - 0.75) * 20.0)
                score += add
                reasons.append(f"Entropy drop vs baseline (z={z:.2f})")
        elif float(ent) < (prof.entropy_avg - 5.0):
            score += 15.0
            reasons.append("Entropy below historical baseline")

    dev = signals.get("device_id")
    if dev and prof.top_device and (prof.top_device_share or 0.0) >= 0.6:
        if dev != prof.top_device:
            score += 25.0
            reasons.append("New device vs dominant baseline")

    hour = signals.get("hour", None)
    if hour is not None and prof.hour_mean is not None:
        if _circ_dist(int(hour), int(prof.hour_mean)) > ((prof.window_hours or 6) // 2):
            score += 15.0
            reasons.append("Login time outside typical window")

    if bool(signals.get("pwned", False)):
        score += 25.0
        reasons.append("Password found in breach datasets")

    zs = signals.get("zxcvbn_score", None)
    if zs is not None and int(zs) < 2:
        score += 10.0
        reasons.append("Very weak password pattern")

    score = max(0.0, min(100.0, score))
    return score, reasons, prof
