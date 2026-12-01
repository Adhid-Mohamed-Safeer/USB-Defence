import subprocess
import logging

def _find_and_remove_device_rules(vid, pid):
    """Find and remove all existing rules for a device"""
    try:
        # List all rules
        result = subprocess.run(
            ["usbguard", "list-rules"],
            capture_output=True,
            text=True,
            check=False
        )
        
        if result.returncode != 0:
            return False
        
        # Find rule IDs matching this device
        rule_ids = []
        for line in result.stdout.split('\n'):
            if f"id {vid}:{pid}" in line:
                try:
                    rule_id = line.split(':')[0].strip()
                    rule_ids.append(rule_id)
                except (IndexError, ValueError):
                    continue
        
        # Remove each rule
        for rule_id in rule_ids:
            subprocess.run(
                ["usbguard", "remove-rule", rule_id],
                capture_output=True,
                text=True,
                check=False
            )
            logging.info(f"Removed rule {rule_id} for device {vid}:{pid}")
        
        return len(rule_ids) > 0
    except Exception as e:
        logging.error(f"Error removing rules for {vid}:{pid}: {e}")
        return False

def block_device(vid, pid):
    # Validate that we have valid device IDs
    if not vid or not pid:
        logging.error(f"Cannot block device: invalid vendor_id={vid} or product_id={pid}")
        return False
    
    try:
        # First, remove any existing rules for this device
        _find_and_remove_device_rules(vid, pid)
        
        # Then add the block rule
        result = subprocess.run(
            ["usbguard", "append-rule", f"block id {vid}:{pid}"],
            capture_output=True,
            text=True,
            check=False
        )
        
        if result.returncode != 0:
            logging.error(f"Failed to block {vid}:{pid} - {result.stderr}")
            return False
        
        logging.warning(f"Blocked device {vid}:{pid}")
        return True
    except Exception as e:
        logging.error(f"Error blocking device {vid}:{pid}: {e}")
        return False

def allow_device(vid, pid):
    # Validate that we have valid device IDs
    if not vid or not pid:
        logging.error(f"Cannot allow device: invalid vendor_id={vid} or product_id={pid}")
        return False
    
    try:
        # First, remove any existing rules for this device
        _find_and_remove_device_rules(vid, pid)
        
        # Then add the allow rule
        result = subprocess.run(
            ["usbguard", "append-rule", f"allow id {vid}:{pid}"],
            capture_output=True,
            text=True,
            check=False
        )
        
        if result.returncode != 0:
            logging.error(f"Failed to allow {vid}:{pid} - {result.stderr}")
            return False
        
        logging.info(f"Allowed device {vid}:{pid}")
        return True
    except Exception as e:
        logging.error(f"Error allowing device {vid}:{pid}: {e}")
        return False

def get_blocked_devices():
    """Returns a list of blocked devices as (vendor_id, product_id) tuples"""
    try:
        result = subprocess.run(
            ["usbguard", "list-devices"],
            capture_output=True,
            text=True,
            check=False
        )
        blocked_devices = []
        for line in result.stdout.split('\n'):
            if 'block' in line and 'id ' in line:
                # Parse: "id 1d6b:0002" format
                try:
                    id_part = line.split('id ')[1].split()[0]
                    vid, pid = id_part.split(':')
                    # Normalize to lowercase
                    blocked_devices.append((vid.lower(), pid.lower()))
                except (IndexError, ValueError):
                    continue
        return blocked_devices
    except Exception as e:
        logging.error(f"Error getting blocked devices: {e}")
        return []
