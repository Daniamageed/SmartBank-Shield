"""ATM simulation API routes for the SmartBank Shield demo."""
from threading import RLock
from uuid import uuid4
from typing import Dict, Literal, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from atm_core.auth import AUTHENTICATOR
from atm_core.banks import create_bank
from atm_core.exceptions import (
    AccountLockedError, AuthenticationError, ATMException,
    InsufficientBalanceError, InvalidAmountError, MaxLimitExceeded,
)
from database.atm_db import (
    add_atm_event, get_atm_device, get_atm_events,
    get_atm_summary, list_atm_devices,
)

router = APIRouter(prefix="/atm", tags=["ATM Simulation"])
_lock = RLock()
_sessions: Dict[str, dict] = {}

class AuthenticateRequest(BaseModel):
    atm_id: str
    card_number: str = Field(min_length=8, max_length=24)
    pin: str = Field(min_length=4, max_length=4, pattern=r"^\d{4}$")

class TransactionRequest(BaseModel):
    session_id: str
    transaction_type: Literal["BALANCE", "WITHDRAW", "DEPOSIT"]
    amount: Optional[int] = Field(default=None, ge=1, le=1000000)

@router.get("/devices")
def list_devices():
    devices = list_atm_devices()
    return {"count": len(devices), "devices": devices}

@router.post("/authenticate")
def authenticate(payload: AuthenticateRequest):
    if get_atm_device(payload.atm_id) is None:
        raise HTTPException(status_code=404, detail="Unknown demo ATM device")
    card_last4 = payload.card_number[-4:]
    try:
        card = AUTHENTICATOR.authenticate(payload.card_number, payload.pin)
        bank = create_bank(card.bank_code)
        session_id = str(uuid4())
        with _lock:
            _sessions[session_id] = {"atm_id": payload.atm_id, "card": card, "bank": bank}
        add_atm_event(payload.atm_id, "AUTHENTICATION", "SUCCESS", "INFO", card_last4, message="Demo card authenticated")
        return {"session_id": session_id, "atm_id": payload.atm_id,
                "card_last4": card_last4, "holder": card.holder,
                "bank": bank.name, "message": "Authentication successful"}
    except AccountLockedError as exc:
        add_atm_event(payload.atm_id, "AUTHENTICATION", "FAILED", "HIGH", card_last4, message=str(exc))
        raise HTTPException(status_code=423, detail=str(exc))
    except AuthenticationError as exc:
        add_atm_event(payload.atm_id, "AUTHENTICATION", "FAILED", "MEDIUM", card_last4, message=str(exc))
        raise HTTPException(status_code=401, detail=str(exc))

@router.post("/transactions")
def transact(payload: TransactionRequest):
    with _lock:
        session = _sessions.get(payload.session_id)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid or expired demo session")
    atm_id, card, bank = session["atm_id"], session["card"], session["bank"]
    amount = payload.amount
    try:
        if payload.transaction_type == "BALANCE":
            if amount is not None:
                raise HTTPException(status_code=422, detail="Balance enquiry does not accept amount")
            message = "Balance enquiry successful"
        else:
            if amount is None:
                raise HTTPException(status_code=422, detail="Amount is required")
            if payload.transaction_type == "WITHDRAW":
                message = bank.withdraw(amount)
            else:
                message = bank.deposit(amount)
        add_atm_event(atm_id, payload.transaction_type, "SUCCESS", "INFO", card.card_number[-4:], amount,
                      "Demo transaction completed")
        return {"atm_id": atm_id, "transaction_type": payload.transaction_type,
                "status": "SUCCESS", "message": message, "account": bank.snapshot()}
    except (MaxLimitExceeded, InsufficientBalanceError, InvalidAmountError) as exc:
        add_atm_event(atm_id, payload.transaction_type, "FAILED", "MEDIUM", card.card_number[-4:], amount, str(exc))
        raise HTTPException(status_code=400, detail=str(exc))

@router.post("/logout/{session_id}")
def logout(session_id: str):
    with _lock:
        session = _sessions.pop(session_id, None)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    add_atm_event(session["atm_id"], "LOGOUT", "SUCCESS", "INFO", session["card"].card_number[-4:], message="Demo session ended")
    return {"status": "logged_out"}

@router.get("/events")
def events(limit: int = 100):
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 500")
    return {"events": get_atm_events(limit), "summary": get_atm_summary()}
