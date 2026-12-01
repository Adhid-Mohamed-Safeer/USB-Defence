from fastapi import APIRouter, Body
from pydantic import BaseModel
import json
from pathlib import Path
from typing import Optional

router = APIRouter()

PROJECT_ROOT = Path(__file__).parent.parent.parent.parent
SCAN_FILE = PROJECT_ROOT / "data" / "scan_results.json"


class ClearScanRequest(BaseModel):
    """Request model to clear specific scan results"""
    product_id: str
    date: str  # Format: YYYY-MM-DD
    time: Optional[str] = None  # Format: HH:MM:SS (optional - if None, clears all scans for that date)


@router.get("/scan-results")
def scan_results():
    """Get all scan results history"""
    if not SCAN_FILE.exists():
        return []
    try:
        with open(SCAN_FILE) as f:
            data = json.load(f)
            # Ensure array format
            if isinstance(data, dict):
                return [data]
            return data
    except (json.JSONDecodeError, IOError):
        return []


@router.delete("/scan-results/clear")
def clear_scan_results(request: ClearScanRequest = Body(...)):
    """Clear specific scan results by product_id and date"""
    if not SCAN_FILE.exists():
        return {"status": "no_results", "message": "No scan results to clear"}
    
    try:
        with open(SCAN_FILE, "r") as f:
            data = json.load(f)
            
            # Handle both old format (single report) and new format (array)
            if isinstance(data, dict):
                scan_history = [data]
            else:
                scan_history = data
        
        # Filter out matching scans
        initial_count = len(scan_history)
        
        # Build filter condition
        def should_clear(scan):
            device_match = scan.get("device", {}).get("product_id") == request.product_id
            date_match = scan.get("date") == request.date
            
            if not (device_match and date_match):
                return False
            
            # If time is specified, also match time
            if request.time:
                return scan.get("time") == request.time
            
            # If time not specified, clear all scans for this product on this date
            return True
        
        filtered_history = [scan for scan in scan_history if not should_clear(scan)]
        
        cleared_count = initial_count - len(filtered_history)
        
        if cleared_count == 0:
            time_str = f" at {request.time}" if request.time else ""
            return {
                "status": "not_found",
                "message": f"No scans found for product_id={request.product_id} on date={request.date}{time_str}"
            }
        
        # Write updated history
        if filtered_history:
            with open(SCAN_FILE, "w") as f:
                json.dump(filtered_history, f, indent=2)
        else:
            # Delete file if no scans remain
            SCAN_FILE.unlink(missing_ok=True)
        
        return {
            "status": "cleared",
            "cleared_count": cleared_count,
            "message": f"Successfully cleared {cleared_count} scan(s) for product_id={request.product_id} on date={request.date}" + (f" at {request.time}" if request.time else "")
        }
    
    except (json.JSONDecodeError, IOError) as e:
        return {"status": "error", "message": str(e)}
