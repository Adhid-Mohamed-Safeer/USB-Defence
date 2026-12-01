#!/usr/bin/env python3
"""
Test the DELETE alert endpoint

This demonstrates how to delete a specific alert by product_id and timestamp.
"""

import requests
import json

BASE_URL = "http://localhost:8000"

def get_all_alerts():
    """Fetch all alerts"""
    response = requests.get(f"{BASE_URL}/alerts")
    return response.json()

def delete_alert(product_id, timestamp):
    """Delete a specific alert"""
    response = requests.delete(
        f"{BASE_URL}/alerts",
        json={
            "product_id": product_id,
            "timestamp": timestamp
        }
    )
    return response.json()

if __name__ == "__main__":
    print("\n" + "="*70)
    print("📋 CURRENT ALERTS")
    print("="*70)
    
    alerts_data = get_all_alerts()
    alerts = alerts_data.get('alerts', [])
    
    if not alerts:
        print("No alerts found.")
    else:
        for i, alert in enumerate(alerts, 1):
            print(f"\nAlert #{i}")
            print(f"  Product ID: {alert.get('device', {}).get('product_id')}")
            print(f"  Timestamp: {alert.get('timestamp')}")
            print(f"  Type: {alert.get('type')}")
            print(f"  Severity: {alert.get('severity')}")
            print(f"  Message: {alert.get('message')}")
    
    if alerts:
        print("\n" + "="*70)
        print("🗑️  DELETE EXAMPLE")
        print("="*70)
        
        # Delete the first alert as example
        first_alert = alerts[0]
        product_id = first_alert.get('device', {}).get('product_id')
        timestamp = first_alert.get('timestamp')
        
        print(f"\nDeleting alert:")
        print(f"  Product ID: {product_id}")
        print(f"  Timestamp: {timestamp}")
        
        result = delete_alert(product_id, timestamp)
        print(f"\nResult: {result}")
        
        # Show updated alerts
        print("\n" + "="*70)
        print("📋 ALERTS AFTER DELETION")
        print("="*70)
        
        updated_alerts = get_all_alerts()
        remaining = updated_alerts.get('alerts', [])
        print(f"\nRemaining alerts: {len(remaining)}")
    
    print("\n" + "="*70)
    print("📡 USAGE EXAMPLES")
    print("="*70)
    print("\nCURL command:")
    print("curl -X DELETE http://localhost:8000/alerts \\")
    print("  -H 'Content-Type: application/json' \\")
    print("  -d '{\"product_id\": \"8603\", \"timestamp\": \"2026-01-25T14:26:25.826600\"}'")
    print("\nPython:")
    print("requests.delete('http://localhost:8000/alerts',")
    print("    json={'product_id': '8603', 'timestamp': '2026-01-25T14:26:25.826600'})")
    print("")
