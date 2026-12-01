from fastapi import APIRouter
from core.monitor import get_connected_devices

router = APIRouter()

@router.get("/devices")
def devices():
    return get_connected_devices()
