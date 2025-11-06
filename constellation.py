import os, asyncio, datetime
import httpx
from sqlalchemy.orm import Session
from db import SessionLocal
from models import ModuleStatus, EventLog

BASE = os.getenv("CONSTELLATION_BASE_URL", "").rstrip("/")
API_KEY = os.getenv("CONSTELLATION_API_KEY", "")
MODULE_ID = os.getenv("MODULE_ID", "perseus")
LICENSE_KEY = os.getenv("LICENSE_KEY", "")
INTERVAL = int(os.getenv("CONSTELLATION_INTERVAL", "60"))
VERSION = os.getenv("PERSEUS_VERSION", "0.1.0")

def _collect_usage(db: Session):
    since = datetime.datetime.utcnow() - datetime.timedelta(minutes=60)
    q = db.query(EventLog).filter(EventLog.created_at >= since)
    by_type = {}
    for e in q.all():
        by_type[e.event_type] = by_type.get(e.event_type, 0) + 1
    return {"window_minutes": 60, "events": by_type}

async def _post_heartbeat(payload: dict):
    if not BASE:
        return {"license_status": "disabled", "note": "CONSTELLATION_BASE_URL not set"}
    headers = {"Authorization": f"Bearer {API_KEY}"} if API_KEY else {}
    url = f"{BASE}/api/constellation/heartbeat"
    async with httpx.AsyncClient(timeout=8) as client:
        r = await client.post(url, json=payload, headers=headers)
        r.raise_for_status()
        return r.json()

async def heartbeat_loop():
    if not BASE:
        return
    backoff = 1
    while True:
        try:
            with SessionLocal() as db:
                usage = _collect_usage(db)
            payload = {
                "module_id": MODULE_ID,
                "version": VERSION,
                "license_key": LICENSE_KEY,
                "usage": usage,
            }
            data = await _post_heartbeat(payload)
            with SessionLocal() as db:
                st = db.query(ModuleStatus).filter(ModuleStatus.module=="perseus").one_or_none()
                if not st:
                    st = ModuleStatus(module="perseus", version=VERSION)
                st.last_heartbeat_at = datetime.datetime.utcnow()
                st.heartbeat_ok = True
                st.license_status = str(data.get("license_status","unknown"))
                st.error = ""
                db.add(st); db.commit()
            backoff = 1
            await asyncio.sleep(INTERVAL)
        except Exception as e:
            with SessionLocal() as db:
                st = db.query(ModuleStatus).filter(ModuleStatus.module=="perseus").one_or_none()
                if not st:
                    st = ModuleStatus(module="perseus", version=VERSION)
                st.last_heartbeat_at = datetime.datetime.utcnow()
                st.heartbeat_ok = False
                st.error = str(e)[:240]
                db.add(st); db.commit()
            backoff = min(backoff * 2, 300)
            await asyncio.sleep(backoff)
