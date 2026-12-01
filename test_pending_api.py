#!/usr/bin/env python3
"""
Test script to verify pending devices API endpoints
"""

import requests
import json

BASE_URL = "http://localhost:8000"

def test_pending_devices_api():
    """Test the pending devices endpoints"""
    
    print("\n" + "="*70)
    print("📡 TESTING PENDING DEVICES API")
    print("="*70)
    
    # Test GET /pending-devices (all pending devices)
    print("\n1️⃣  GET /pending-devices")
    print("   (Get all pending devices)")
    try:
        response = requests.get(f"{BASE_URL}/pending-devices")
        data = response.json()
        
        if response.status_code == 200:
            devices = data.get('devices', [])
            print(f"   ✅ Status: {response.status_code}")
            print(f"   📦 Total devices: {len(devices)}")
            
            if devices:
                print("\n   Sample devices:")
                for i, dev in enumerate(devices[:3], 1):
                    vendor = dev.get('vendor', 'Unknown')
                    product = dev.get('product', 'Unknown')
                    vid = dev.get('vendor_id', 'N/A')
                    pid = dev.get('product_id', 'N/A')
                    status = dev.get('status', 'N/A')
                    
                    print(f"   {i}. {vendor} {product}")
                    print(f"      ID: {vid}:{pid}")
                    print(f"      Status: {status}")
                    
                    if dev.get('hid_alerts'):
                        print(f"      🚨 Alerts: {len(dev.get('hid_alerts', []))}")
        else:
            print(f"   ❌ Status: {response.status_code}")
            print(f"   Error: {data}")
    except Exception as e:
        print(f"   ❌ Error: {e}")
    
    # Test GET /pending-device (single device - JSON format)
    print("\n2️⃣  GET /pending-device")
    print("   (Get single pending device - JSON format)")
    try:
        response = requests.get(f"{BASE_URL}/pending-device")
        data = response.json() if response.text else None
        
        print(f"   Status: {response.status_code}")
        if data:
            print(f"   📦 Device: {data}")
        else:
            print(f"   ℹ️  No single pending device (returns null when file empty)")
    except Exception as e:
        print(f"   ❌ Error: {e}")
    
    print("\n" + "="*70)
    print("✅ API Test Complete")
    print("="*70)
    print("\nExample cURL commands:")
    print("  curl http://localhost:8000/pending-devices")
    print("  curl http://localhost:8000/pending-device")
    print("")

if __name__ == "__main__":
    print("\n⚠️  Make sure the backend is running:")
    print("   cd /home/the1020/usb_defence/backend")
    print("   source backend/bin/activate")
    print("   uvicorn api.main:app --reload --host 0.0.0.0 --port 8000")
    print("\nTrying to connect to backend...")
    
    test_pending_devices_api()
