from datetime import datetime, timedelta, timezone

TTL = timedelta(minutes=10)

def ensure_fresh(created_at: datetime) -> bool:
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    
    age = datetime.now(timezone.utc) - created_at
    return age <= TTL
