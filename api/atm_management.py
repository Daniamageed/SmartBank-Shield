"""Administrator-only ATM device management endpoints."""
import ipaddress

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator

from api.auth import require_admin
from database.atm_db import (
    create_atm_device, delete_atm_device, get_atm_device, list_atm_devices,
    update_atm_device,
)

router = APIRouter(
    prefix="/atm-management/devices",
    tags=["ATM Management"],
    dependencies=[Depends(require_admin)],
)


class ATMFields(BaseModel):
    atm_name: str = Field(min_length=1, max_length=100)
    ip_address: str = Field(min_length=1, max_length=15)
    location: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=1000)

    @field_validator("atm_name", "location")
    @classmethod
    def require_nonempty_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("This field is required")
        return value

    @field_validator("ip_address")
    @classmethod
    def validate_ipv4(cls, value: str) -> str:
        try:
            return str(ipaddress.IPv4Address(value.strip()))
        except ipaddress.AddressValueError as exc:
            raise ValueError("IP address must be a valid IPv4 address") from exc


class ATMCreateRequest(ATMFields):
    atm_id: str = Field(min_length=1, max_length=50)

    @field_validator("atm_id")
    @classmethod
    def require_nonempty_atm_id(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("ATM ID is required")
        return value


class ATMUpdateRequest(ATMFields):
    pass


@router.get("")
def list_devices():
    devices = list_atm_devices()
    return {"count": len(devices), "devices": devices}


@router.get("/{atm_id}")
def get_device(atm_id: str):
    device = get_atm_device(atm_id)
    if device is None:
        raise HTTPException(status_code=404, detail="ATM not found")
    return {"device": device}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_device(payload: ATMCreateRequest):
    try:
        device = create_atm_device(
            atm_id=payload.atm_id,
            atm_name=payload.atm_name,
            ip_address=payload.ip_address,
            location=payload.location,
            description=payload.description,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"message": "ATM created", "device": device}


@router.put("/{atm_id}")
def update_device(atm_id: str, payload: ATMUpdateRequest):
    try:
        device = update_atm_device(
            atm_id,
            atm_name=payload.atm_name,
            ip_address=payload.ip_address,
            location=payload.location,
            description=payload.description,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if device is None:
        raise HTTPException(status_code=404, detail="ATM not found")
    return {"message": "ATM updated", "device": device}


@router.delete("/{atm_id}")
def delete_device(atm_id: str):
    if not delete_atm_device(atm_id):
        raise HTTPException(status_code=404, detail="ATM not found")
    return {"message": "ATM deleted"}
