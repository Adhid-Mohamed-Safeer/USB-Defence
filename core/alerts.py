import yaml
from pathlib import Path
from datetime import datetime
from core.path_config import ALERTS_FILE

def load_alerts():
    """Load alerts from YAML file"""
    try:
        if ALERTS_FILE.exists():
            with open(ALERTS_FILE) as f:
                data = yaml.safe_load(f)
                return data.get('alerts', []) if data else []
        return []
    except Exception as e:
        print(f"Error loading alerts: {e}")
        return []


def save_alert(alert):
    """Save a new alert to the YAML file"""
    try:
        alerts = load_alerts()
        
        # Add timestamp if not present
        if 'timestamp' not in alert:
            alert['timestamp'] = datetime.now().isoformat()
        
        # Check for duplicate alerts (same type, device, and message within last 60 seconds)
        is_duplicate = False
        alert_time = datetime.fromisoformat(alert['timestamp'])
        
        for existing in alerts[-10:]:  # Check last 10 alerts
            if existing.get('type') == alert.get('type') and \
               existing.get('message') == alert.get('message'):
                # Check if it's for the same device
                if 'device' in existing and 'device' in alert:
                    existing_dev = existing['device']
                    alert_dev = alert['device']
                    if str(existing_dev.get('vendor_id', '')).lower() == str(alert_dev.get('vendor_id', '')).lower() and \
                       str(existing_dev.get('product_id', '')).lower() == str(alert_dev.get('product_id', '')).lower():
                        # Check time difference
                        try:
                            existing_time = datetime.fromisoformat(existing['timestamp'])
                            if (alert_time - existing_time).total_seconds() < 60:
                                is_duplicate = True
                                break
                        except:
                            pass
        
        if is_duplicate:
            print(f"Skipping duplicate alert: {alert['type']} - {alert['message']}")
            return True
        
        alerts.append(alert)
        
        # Keep only last 100 alerts to prevent file from growing too large
        alerts = alerts[-100:]
        
        with open(ALERTS_FILE, 'w') as f:
            yaml.safe_dump({'alerts': alerts}, f, default_flow_style=False)
        
        print(f"Alert saved: {alert['type']} - {alert['message']}")
        return True
    except Exception as e:
        print(f" Error saving alert: {e}")
        return False


def clear_alerts():
    """Clear all alerts"""
    try:
        with open(ALERTS_FILE, 'w') as f:
            yaml.safe_dump({'alerts': []}, f)
        return True
    except Exception as e:
        print(f" Error clearing alerts: {e}")
        return False


def get_alerts_by_device(vid, pid):
    """Get all alerts for a specific device"""
    alerts = load_alerts()
    device_alerts = []
    
    for alert in alerts:
        if 'device' in alert:
            dev = alert['device']
            if str(dev.get('vendor_id')).lower() == str(vid).lower() and \
               str(dev.get('product_id')).lower() == str(pid).lower():
                device_alerts.append(alert)
    
    return device_alerts


def get_critical_alerts():
    """Get all critical severity alerts"""
    alerts = load_alerts()
    return [a for a in alerts if a.get('severity') == 'CRITICAL']


def delete_alert(product_id, timestamp):
    """Delete a specific alert by product_id and timestamp"""
    try:
        alerts = load_alerts()
        
        # Filter out the alert matching product_id and timestamp
        filtered_alerts = []
        deleted_count = 0
        
        for alert in alerts:
            should_delete = False
            
            # Check if alert matches the criteria
            if 'device' in alert and 'timestamp' in alert:
                dev = alert['device']
                if str(dev.get('product_id')).lower() == str(product_id).lower() and \
                   alert['timestamp'] == timestamp:
                    should_delete = True
                    deleted_count += 1
            
            if not should_delete:
                filtered_alerts.append(alert)
        
        # Save the filtered alerts
        with open(ALERTS_FILE, 'w') as f:
            yaml.safe_dump({'alerts': filtered_alerts}, f, default_flow_style=False)
        
        print(f"Deleted {deleted_count} alert(s)")
        return deleted_count > 0
    except Exception as e:
        print(f"Error deleting alert: {e}")
        return False
