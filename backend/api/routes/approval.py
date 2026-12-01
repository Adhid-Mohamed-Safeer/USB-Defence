from fastapi import APIRouter
from core.whitelist import approve_pending_device

router = APIRouter()

@router.post("/approve")
def approve():
    return approve_pending_device()
