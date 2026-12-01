#!/usr/bin/env python3
"""
Test script to demonstrate HID behavior analysis and alert system.

This script shows how the dual-layer security system works:
1. HID behavior monitoring for malicious input patterns
2. ClamAV + YARA static scanning for malware files

Run this to simulate alerts and test the API endpoints.
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))

from core.alerts import save_alert, load_alerts, get_critical_alerts

def create_test_alerts():
    """Generate sample alerts to demonstrate the system"""
    
    # Test Alert 1: Rubber Ducky Detection (CRITICAL)
    rubber_ducky_alert = {
        'type': 'RAPID_TYPING',
        'severity': 'CRITICAL',
        'message': 'Rubber Ducky attack detected - inhuman typing speed',
        'device': {
            'vendor_id': '0c45',
            'product_id': '8603',
            'vendor': 'SONiX',
            'product': 'SI_Gaming_Keyboard'
        },
        'details': {
            'avg_keystroke_interval': '0.008s',
            'threshold': '0.01s',
            'keystrokes_analyzed': 25
        }
    }
    
    # Test Alert 2: High-speed typing (HIGH)
    automated_input_alert = {
        'type': 'HIGH_SPEED_TYPING',
        'severity': 'HIGH',
        'message': 'Automated input detected - suspicious typing speed',
        'device': {
            'vendor_id': '1ea7',
            'product_id': '0066',
            'vendor': 'KTMicro',
            'product': '2.4G_Mouse'
        },
        'details': {
            'avg_keystroke_interval': '0.045s',
            'threshold': '0.05s',
            'keystrokes_analyzed': 15
        }
    }
    
    # Test Alert 3: Suspicious key sequence (HIGH)
    suspicious_sequence_alert = {
        'type': 'SUSPICIOUS_SEQUENCE',
        'severity': 'HIGH',
        'message': 'Suspicious key sequence detected: Windows Run dialog',
        'sequence': ['KEY_LEFTMETA', 'KEY_R'],
        'device': {
            'vendor_id': '0c45',
            'product_id': '8603',
            'vendor': 'SONiX',
            'product': 'SI_Gaming_Keyboard'
        }
    }
    
    # Save test alerts
    print("\n📝 Creating test alerts...")
    save_alert(rubber_ducky_alert)
    save_alert(automated_input_alert)
    save_alert(suspicious_sequence_alert)
    
    print("\n✅ Test alerts created successfully!")


def display_alerts():
    """Display all stored alerts"""
    print("\n" + "="*70)
    print("📋 ALL ALERTS")
    print("="*70)
    
    alerts = load_alerts()
    
    if not alerts:
        print("No alerts found.")
        return
    
    for i, alert in enumerate(alerts, 1):
        severity_icon = {
            'CRITICAL': '🚨',
            'HIGH': '⚠️',
            'MEDIUM': '⚡',
            'LOW': 'ℹ️'
        }.get(alert.get('severity'), '📌')
        
        print(f"\n{severity_icon} Alert #{i}")
        print(f"   Type: {alert.get('type')}")
        print(f"   Severity: {alert.get('severity')}")
        print(f"   Message: {alert.get('message')}")
        print(f"   Timestamp: {alert.get('timestamp')}")
        
        if 'device' in alert:
            dev = alert['device']
            print(f"   Device: {dev.get('product')} ({dev.get('vendor_id')}:{dev.get('product_id')})")
        
        if 'sequence' in alert:
            print(f"   Sequence: {alert.get('sequence')}")


def display_critical_alerts():
    """Display only critical alerts"""
    print("\n" + "="*70)
    print("🚨 CRITICAL ALERTS ONLY")
    print("="*70)
    
    critical = get_critical_alerts()
    
    if not critical:
        print("No critical alerts found.")
        return
    
    for i, alert in enumerate(critical, 1):
        print(f"\n🚨 Critical Alert #{i}")
        print(f"   Type: {alert.get('type')}")
        print(f"   Message: {alert.get('message')}")
        print(f"   Timestamp: {alert.get('timestamp')}")
        
        if 'device' in alert:
            dev = alert['device']
            print(f"   Device: {dev.get('product')} ({dev.get('vendor_id')}:{dev.get('product_id')})")


if __name__ == "__main__":
    print("\n" + "="*70)
    print("🔒 USB DEFENSE - ALERT SYSTEM TEST")
    print("="*70)
    
    # Create test alerts
    create_test_alerts()
    
    # Display all alerts
    display_alerts()
    
    # Display critical alerts only
    display_critical_alerts()
    
    print("\n" + "="*70)
    print("📡 API ENDPOINTS:")
    print("="*70)
    print("GET http://localhost:8000/alerts          - Get all alerts")
    print("GET http://localhost:8000/alerts/critical - Get critical alerts only")
    print("\n✅ Test completed!")
