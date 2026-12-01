import yaml
import json
import threading
from pathlib import Path
from core.usbguard_control import allow_device
from core.usbguard import get_blocked_devices
from core.reporting import write_scan_report
from core.path_config import WHITELIST_FILE, PENDING_DEVICE_FILE

# Use dynamic path configuration
WL_FILE = WHITELIST_FILE
PENDING_FILE = PENDING_DEVICE_FILE

def load_whitelist():
    with open(WL_FILE) as f:
        return yaml.safe_load(f).get("trusted_devices", [])

def is_whitelisted(vid, pid):
    # Normalize to lowercase for comparison
    vid = str(vid).lower()
    pid = str(pid).lower()
    
    for d in load_whitelist():
        wl_vid = str(d["vendor_id"]).lower()
        wl_pid = str(d["product_id"]).lower()
        
        if wl_vid == vid and wl_pid == pid:
            return True
    return False


def remove_from_whitelist(vid, pid):
    """
    Remove a device from the whitelist by VID and PID
    
    Args:
        vid: Vendor ID
        pid: Product ID
        
    Returns:
        tuple: (success: bool, removed_device: dict or None, message: str)
    """
    vid = str(vid).lower()
    pid = str(pid).lower()
    
    try:
        whitelist = load_whitelist()
        original_count = len(whitelist)
        removed_device = None
        
        # Filter out the device
        updated_whitelist = []
        for device in whitelist:
            wl_vid = str(device["vendor_id"]).lower()
            wl_pid = str(device["product_id"]).lower()
            
            if wl_vid == vid and wl_pid == pid:
                removed_device = device
                print(f"Removing from whitelist: {device.get('name', f'{vid}:{pid}')}")
            else:
                updated_whitelist.append(device)
        
        if len(updated_whitelist) < original_count:
            # Device was found and removed
            with open(WL_FILE, "w") as f:
                yaml.safe_dump({"trusted_devices": updated_whitelist}, f)
            
            message = f"Device {vid}:{pid} removed from whitelist due to malware detection"
            return True, removed_device, message
        else:
            # Device was not on whitelist
            message = f"Device {vid}:{pid} was not on whitelist"
            return False, None, message
            
    except Exception as e:
        message = f"Error removing device from whitelist: {str(e)}"
        print(f" {message}")
        return False, None, message

def unblock_whitelisted_devices():
    """Unblock any whitelisted devices that are currently blocked"""
    blocked_devices = get_blocked_devices()
    whitelist = load_whitelist()
    unblocked_count = 0
    
    for blocked_vid, blocked_pid in blocked_devices:
        for whitelisted_device in whitelist:
            wl_vid = str(whitelisted_device["vendor_id"]).lower()
            wl_pid = str(whitelisted_device["product_id"]).lower()
            
            if wl_vid == blocked_vid and wl_pid == blocked_pid:
                # Unblock this device
                allow_device(wl_vid, wl_pid)
                device_name = whitelisted_device.get("name", f"{wl_vid}:{wl_pid}")
                write_scan_report(
                    title="Whitelisted Device Unblocked",
                    details=f"{device_name} ({wl_vid}:{wl_pid}) was blocked but has been unblocked as it is whitelisted",
                    device={
                        "vendor_id": wl_vid,
                        "product_id": wl_pid,
                        "vendor": None,
                        "product": device_name
                    }
                )
                unblocked_count += 1
    
    return unblocked_count

def approve_pending_device():
    # Load pending device; fail fast if not present or invalid
    with open(PENDING_FILE) as f:
        device = json.load(f)

    # Allow device via USBGuard
    allow_device(device["vendor_id"], device["product_id"])

    # Append to whitelist and persist
    whitelist = load_whitelist()
    whitelist.append(device)

    with open(WL_FILE, "w") as f:
        yaml.safe_dump({"trusted_devices": whitelist}, f)

    # Remove the pending device entry now that it's approved
    try:
        PENDING_FILE.unlink(missing_ok=True)
    except Exception:
        # If deletion fails, truncate file to avoid breaking /pending-device
        try:
            with open(PENDING_FILE, "w") as pf:
                pf.write("")
        except Exception:
            pass

    # Generate approval alert
    from core.alerts import save_alert
    alert = {
        'type': 'DEVICE_APPROVED',
        'severity': 'LOW',
        'message': f"Device '{device.get('product')}' ({device.get('vendor')}) was APPROVED and added to whitelist.",
        'device': {
            'vendor_id': device.get("vendor_id"),
            'product_id': device.get("product_id"),
            'vendor': device.get("vendor"),
            'product': device.get("product")
        },
        'action': 'WHITELISTED'
    }
    save_alert(alert)

    # Trigger scan immediately after approval without requiring replug
    # Import here to avoid circular dependency
    from core.monitor import scan_device
    
    # Run scan in background thread to avoid blocking API response
    scan_thread = threading.Thread(
        target=scan_device,
        args=(device["vendor_id"], device["product_id"], device.get("vendor"), device.get("product")),
        daemon=True
    )
    scan_thread.start()

    return {"status": "approved"}
