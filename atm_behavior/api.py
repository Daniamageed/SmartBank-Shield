"""REST endpoints for ATM behavioral analytics."""
from fastapi import APIRouter, HTTPException, Query

from atm_behavior.model import model_info
from atm_behavior.service import get_behavior_alerts, get_behavior_summary, run_behavior_analysis
from database.atm_db import get_atm_device

router = APIRouter(prefix="/atm-behavior", tags=["ATM Behavioral Analytics"])


@router.post("/analyze")
def analyze_atm_behavior(
    atm_id: str | None = Query(None),
    window_minutes: int = Query(60, ge=1, le=10080),
):
    if atm_id and get_atm_device(atm_id) is None:
        raise HTTPException(status_code=404, detail="Unknown demo ATM device")
    try:
        return run_behavior_analysis(atm_id=atm_id, window_minutes=window_minutes)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/alerts")
def behavior_alerts(
    limit: int = Query(100, ge=1, le=500),
    severity: str | None = Query(None, pattern="^(INFO|LOW|MEDIUM|HIGH|CRITICAL)$"),
    atm_id: str | None = Query(None),
):
    if atm_id and get_atm_device(atm_id) is None:
        raise HTTPException(status_code=404, detail="Unknown demo ATM device")
    alerts = get_behavior_alerts(limit=limit, severity=severity, atm_id=atm_id)
    return {"count": len(alerts), "alerts": alerts}


@router.get("/summary")
def behavior_summary():
    return get_behavior_summary()


@router.get("/model-info")
def behavior_model_info():
    return model_info()
