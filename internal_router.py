from fastapi import APIRouter, Depends
from sec.internal_jwt import verify_internal_jwt

router = APIRouter(prefix="/internal", tags=["internal"])

@router.get("/ping")
def internal_ping(_: dict = Depends(verify_internal_jwt)):
    return {"ok": True, "service": "perseus"}

@router.get("/health")
def internal_health(_: dict = Depends(verify_internal_jwt)):
    return {"status": "healthy", "authenticated": True}
