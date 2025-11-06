from fastapi import APIRouter, Query, Depends
from sqlalchemy.orm import Session
from sqlalchemy import desc
from db import get_db
from models import EventLog

router = APIRouter(prefix="/admin", tags=["admin"])

@router.get("/audit")
def audit(
    last: int = Query(200, ge=1, le=1000),
    username: str | None = None,
    event_type: str | None = None,
    db: Session = Depends(get_db)
):
    query = db.query(EventLog)
    
    if username:
        query = query.join(EventLog.user).filter(EventLog.user.has(username=username))
    
    if event_type:
        query = query.filter(EventLog.event_type == event_type)
    
    events = query.order_by(desc(EventLog.created_at)).limit(last).all()
    
    items = []
    for e in events:
        items.append({
            "timestamp": e.created_at.isoformat() if e.created_at else None,
            "username": e.user.username if e.user else None,
            "event_type": e.event_type,
            "success": e.success,
            "ip": e.ip,
            "device": e.device,
            "details": e.details
        })
    
    return {"items": items, "count": len(items)}
