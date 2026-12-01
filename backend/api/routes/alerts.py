from fastapi import APIRouter, Body
from pathlib import Path
from core.alerts import load_alerts, delete_alert
from pydantic import BaseModel

router = APIRouter()

class DeleteAlertRequest(BaseModel):
    product_id: str
    timestamp: str

@router.get("/alerts")
def get_alerts():
    """Get all security alerts"""
    return {"alerts": load_alerts()}

@router.delete("/alerts")
def clear_specific_alert(request: DeleteAlertRequest):
    """Delete a specific alert by product_id and timestamp"""
    success = delete_alert(request.product_id, request.timestamp)
    
    if success:
        return {"message": "Alert deleted successfully", "deleted": True}
    else:
        return {"message": "Alert not found or could not be deleted", "deleted": False}
