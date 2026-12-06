"""REST endpoints for SmartBank Shield's correlation and risk layer."""
from fastapi import APIRouter, HTTPException, Query

from security_engine.correlation import (
    get_atm_risk,
    get_atm_ip_map,
    get_network_threats,
    get_security_overview,
    list_incidents,
    run_correlations,
)

router = APIRouter(prefix="/security", tags=["Banking Security"])


@router.post("/correlations/run")
def trigger_correlations(window_minutes: int = Query(10, ge=1, le=1440)):
    """Run cross-layer rules against recent ATM and NIDS events."""
    try:
        return run_correlations(window_minutes=window_minutes)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Correlation run failed: {exc}") from exc


@router.get("/overview")
def security_overview():
    return get_security_overview()


@router.get("/incidents")
def security_incidents(
    limit: int = Query(100, ge=1, le=500),
    severity: str | None = Query(None, pattern="^(INFO|LOW|MEDIUM|HIGH|CRITICAL)$"),
    atm_id: str | None = Query(None),
    status: str | None = Query(None, pattern="^(OPEN|ACKNOWLEDGED|CLOSED)$"),
):
    if atm_id and atm_id not in get_atm_ip_map():
        if not list_incidents(limit=1, atm_id=atm_id):
            raise HTTPException(status_code=404, detail="Unknown ATM device")
    incidents = list_incidents(limit=limit, severity=severity, atm_id=atm_id, status=status)
    return {"count": len(incidents), "incidents": incidents}


@router.get("/atm/{atm_id}/risk")
def atm_risk(atm_id: str):
    try:
        return get_atm_risk(atm_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Unknown demo ATM device") from exc


@router.get("/network/threats")
def network_threats(
    limit: int = Query(100, ge=1, le=500),
    atm_only: bool = Query(True),
    atm_id: str | None = Query(None),
    ip_address: str | None = Query(None),
    attack_type: str | None = Query(None),
    severity: str | None = Query(None),
):
    threats = get_network_threats(
        limit=limit,
        atm_only=atm_only,
        atm_id=atm_id,
        ip_address=ip_address,
        attack_type=attack_type,
        severity=severity,
    )
    return {"count": len(threats), "threats": threats}
