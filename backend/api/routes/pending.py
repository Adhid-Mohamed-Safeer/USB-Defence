from fastapi import APIRouter
from pydantic import BaseModel
import json, os, yaml
from json import JSONDecodeError
from pathlib import Path

router = APIRouter()

class DisapproveRequest(BaseModel):
    device_id: str  # Format: "vendor_id:product_id"
PROJECT_ROOT = Path(__file__).parent.parent.parent.parent
PENDING_FILE_JSON = PROJECT_ROOT / "data" / "pending_device.json"

@router.get("/pending-devices")
def get_all_pending_devices():
    """Get all pending devices from JSON"""
    try:
        if PENDING_FILE_JSON.exists() and Path(PENDING_FILE_JSON).stat().st_size > 0:
            with open(PENDING_FILE_JSON) as f:
                device = json.load(f)
                # Return single device as array
                return {"devices": [device]}
        return {"devices": []}
    except (JSONDecodeError, OSError) as e:
        print(f"Error loading pending devices: {e}")
        return {"devices": []}

@router.get("/pending-device")
def pending():
    """Get current pending device (JSON format - for single device approval workflow)"""
    # Return null when file is missing or empty to avoid 500
    if not os.path.exists(PENDING_FILE_JSON):
        return None
    try:
        if Path(PENDING_FILE_JSON).stat().st_size == 0:
            return None
        with open(PENDING_FILE_JSON) as f:
            return json.load(f)
    except (JSONDecodeError, OSError):
        # Gracefully handle invalid JSON or read errors
        return None


@router.post("/disapprove")
def disapprove_pending_device(request: DisapproveRequest):
    """Disapprove/reject a device by ID and remove it"""
    try:
        device_id = request.device_id
        
        # Parse device_id (format: "vendor_id:product_id")
        if ":" not in device_id:
            return {
                "status": "error",
                "message": "Invalid device_id format. Use 'vendor_id:product_id'",
                "device": None
            }
        
        vid, pid = device_id.split(":")
        vid = vid.strip()
        pid = pid.strip()
        
        # Import required modules
        from core.usbguard_control import block_device
        from core.reporting import write_scan_report
        from core.alerts import save_alert
        from core.whitelist import remove_from_whitelist, load_whitelist
        
        # Clear pending device if it matches
        if PENDING_FILE_JSON.exists():
            try:
                with open(PENDING_FILE_JSON) as f:
                    pending_data = json.load(f)
                    if (pending_data.get("vendor_id", "").lower() == vid.lower() and 
                        pending_data.get("product_id", "").lower() == pid.lower()):
                        PENDING_FILE_JSON.unlink(missing_ok=True)
            except:
                pass
        
        # Try to find device in whitelist to get vendor/product names
        vendor = "Unknown"
        product = "Unknown"
        
        try:
            whitelist = load_whitelist()
            for device in whitelist:
                if device.get("vendor_id", "").lower() == vid.lower() and device.get("product_id", "").lower() == pid.lower():
                    vendor = device.get("vendor", "Unknown")
                    product = device.get("product", "Unknown")
                    break
        except:
            pass
        
        # Remove from whitelist
        remove_from_whitelist(vid, pid)
        
        # Block the device
        block_device(vid, pid)
        
        # Generate disapproval alert
        alert = {
            'type': 'DEVICE_DISAPPROVED',
            'severity': 'MEDIUM',
            'message': f"Device '{product}' ({vendor}) was REJECTED by user.",
            'device': {
                'vendor_id': vid,
                'product_id': pid,
                'vendor': vendor,
                'product': product
            },
            'action': 'BLOCKED_AND_REMOVED'
        }
        save_alert(alert)
        
        # Write to scan report
        write_scan_report(
            title="Device Disapproved",
            details=f"User rejected device '{product}' ({vendor}:{pid}). Device has been blocked.",
            device={
                "vendor_id": vid,
                "product_id": pid,
                "vendor": vendor,
                "product": product
            }
        )
        
        return {
            "status": "success",
            "message": f"Device '{product}' ({vid}:{pid}) has been rejected and blocked",
            "device": {
                "vendor_id": vid,
                "product_id": pid,
                "vendor": vendor,
                "product": product
            }
        }
    except Exception as e:
        print(f"Error disapproving device: {e}")
        return {
            "status": "error",
            "message": f"Error disapproving device: {str(e)}",
            "device": None
        }


@router.delete("/pending-device")
def delete_pending_device():
    """Delete/clear the pending device (alias for disapprove)"""
    return disapprove_pending_device()
