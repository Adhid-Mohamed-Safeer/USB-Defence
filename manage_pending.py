#!/usr/bin/env python3
"""
Pending Devices Management Utility

View, approve, reject, or manage pending USB devices awaiting approval.
"""

import yaml
from pathlib import Path
from datetime import datetime

PROJECT_ROOT = Path(__file__).parent
PENDING_FILE = PROJECT_ROOT / "data" / "pending_devices.yml"
TRUSTED_FILE = PROJECT_ROOT / "data" / "trusted_devices.yml"


def load_pending_devices():
    """Load pending devices from YAML"""
    try:
        if PENDING_FILE.exists():
            with open(PENDING_FILE) as f:
                data = yaml.safe_load(f)
                return data.get('pending_devices', []) if data else []
        return []
    except Exception as e:
        print(f"❌ Error loading pending devices: {e}")
        return []


def load_trusted_devices():
    """Load trusted devices from YAML"""
    try:
        if TRUSTED_FILE.exists():
            with open(TRUSTED_FILE) as f:
                data = yaml.safe_load(f)
                return data.get('trusted_devices', []) if data else []
        return []
    except Exception as e:
        print(f"❌ Error loading trusted devices: {e}")
        return []


def save_pending_devices(devices):
    """Save pending devices to YAML"""
    try:
        with open(PENDING_FILE, 'w') as f:
            yaml.safe_dump({'pending_devices': devices}, f, default_flow_style=False)
        return True
    except Exception as e:
        print(f"❌ Error saving pending devices: {e}")
        return False


def save_trusted_devices(devices):
    """Save trusted devices to YAML"""
    try:
        with open(TRUSTED_FILE, 'w') as f:
            yaml.safe_dump({'trusted_devices': devices}, f, default_flow_style=False)
        return True
    except Exception as e:
        print(f"❌ Error saving trusted devices: {e}")
        return False


def list_pending_devices():
    """Display all pending devices"""
    devices = load_pending_devices()
    
    if not devices:
        print("\n✅ No pending devices!")
        return
    
    print("\n" + "="*80)
    print("⏳ PENDING DEVICES")
    print("="*80)
    
    for i, device in enumerate(devices, 1):
        print(f"\n📦 Device #{i}")
        print(f"   Vendor ID: {device.get('vendor_id')}")
        print(f"   Product ID: {device.get('product_id')}")
        print(f"   Vendor: {device.get('vendor')}")
        print(f"   Product: {device.get('product')}")
        print(f"   Timestamp: {device.get('timestamp')}")
        print(f"   Status: {device.get('status')}")
        print(f"   Notes: {device.get('notes', 'N/A')}")
        
        # Show alerts if present
        if 'hid_alerts' in device:
            print(f"   🚨 HID Alerts: {len(device['hid_alerts'])}")
            for alert in device['hid_alerts']:
                print(f"      - {alert.get('type')} ({alert.get('severity')})")


def approve_device(vendor_id, product_id):
    """Approve a pending device and move it to trusted devices"""
    pending = load_pending_devices()
    trusted = load_trusted_devices()
    
    # Find the device
    device_to_approve = None
    remaining = []
    
    for dev in pending:
        if str(dev.get('vendor_id')).lower() == str(vendor_id).lower() and \
           str(dev.get('product_id')).lower() == str(product_id).lower():
            device_to_approve = dev
        else:
            remaining.append(dev)
    
    if not device_to_approve:
        print(f"❌ Device not found: {vendor_id}:{product_id}")
        return False
    
    # Prepare device for trusted list
    trusted_device = {
        'vendor_id': device_to_approve.get('vendor_id'),
        'product_id': device_to_approve.get('product_id'),
        'vendor': device_to_approve.get('vendor'),
        'product': device_to_approve.get('product'),
        'name': device_to_approve.get('product'),
        'approved_at': datetime.now().isoformat()
    }
    
    trusted.append(trusted_device)
    
    # Save changes
    if save_pending_devices(remaining) and save_trusted_devices(trusted):
        print(f"✅ Device approved: {device_to_approve.get('vendor')} {device_to_approve.get('product')}")
        print(f"   Added to trusted devices")
        return True
    else:
        print("❌ Failed to save changes")
        return False


def reject_device(vendor_id, product_id):
    """Reject and remove a pending device"""
    pending = load_pending_devices()
    
    remaining = [d for d in pending 
                 if not (str(d.get('vendor_id')).lower() == str(vendor_id).lower() and 
                         str(d.get('product_id')).lower() == str(product_id).lower())]
    
    if len(remaining) == len(pending):
        print(f"❌ Device not found: {vendor_id}:{product_id}")
        return False
    
    if save_pending_devices(remaining):
        print(f"✅ Device rejected and removed from pending list")
        return True
    else:
        print("❌ Failed to save changes")
        return False


def get_device_by_id(vendor_id, product_id):
    """Get a specific pending device by ID"""
    devices = load_pending_devices()
    
    for dev in devices:
        if str(dev.get('vendor_id')).lower() == str(vendor_id).lower() and \
           str(dev.get('product_id')).lower() == str(product_id).lower():
            return dev
    
    return None


if __name__ == "__main__":
    import sys
    
    if len(sys.argv) > 1:
        command = sys.argv[1].lower()
        
        if command == 'list':
            list_pending_devices()
        
        elif command == 'approve' and len(sys.argv) >= 4:
            vid = sys.argv[2]
            pid = sys.argv[3]
            approve_device(vid, pid)
        
        elif command == 'reject' and len(sys.argv) >= 4:
            vid = sys.argv[2]
            pid = sys.argv[3]
            reject_device(vid, pid)
        
        else:
            print("Usage:")
            print("  python3 manage_pending.py list")
            print("  python3 manage_pending.py approve <vendor_id> <product_id>")
            print("  python3 manage_pending.py reject <vendor_id> <product_id>")
    else:
        list_pending_devices()
