#!/usr/bin/env python3
import os
from sqlalchemy import create_engine, text

db_url = os.getenv("DATABASE_URL")
if not db_url:
    raise ValueError("DATABASE_URL environment variable required")

engine = create_engine(db_url, future=True)

ret_days = int(os.getenv("EVENTLOG_RETENTION_DAYS", "90"))

with engine.begin() as conn:
    result_events = conn.execute(text(f"DELETE FROM event_log WHERE timestamp < now() - INTERVAL '{ret_days} days'"))
    result_challenges = conn.execute(text("DELETE FROM webauthn_challenge WHERE created_at < now() - INTERVAL '10 minutes'"))
    
print(f"[RETENTION] Deleted {result_events.rowcount} old event_log rows (>{ret_days} days)")
print(f"[RETENTION] Deleted {result_challenges.rowcount} stale webauthn_challenge rows (>10 min)")
print("[RETENTION] OK")
