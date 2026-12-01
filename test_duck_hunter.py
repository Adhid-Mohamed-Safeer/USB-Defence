#!/usr/bin/env python3
"""
Duck Hunter Test Script
Tests duck hunter detection capabilities and path configuration
"""

import sys
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from core.path_config import (
    get_project_root, 
    get_absolute_path, 
    ALERTS_FILE,
    YARA_RULES_FILE,
    WHITELIST_FILE,
    PENDING_DEVICE_FILE
)
from core.duck_hunter import DuckHunter, DUCK_SIGNATURES, scan_for_ducks


def test_path_config():
    """Test that path configuration works correctly"""
    print("=" * 60)
    print("PATH CONFIGURATION TEST")
    print("=" * 60)
    
    print(f"\n✓ Project Root: {get_project_root()}")
    print(f"✓ Alerts File: {ALERTS_FILE}")
    print(f"✓ YARA Rules: {YARA_RULES_FILE}")
    print(f"✓ Whitelist File: {WHITELIST_FILE}")
    print(f"✓ Pending Device: {PENDING_DEVICE_FILE}")
    
    # Verify paths are absolute
    paths = [ALERTS_FILE, YARA_RULES_FILE, WHITELIST_FILE, PENDING_DEVICE_FILE]
    all_absolute = all(Path(p).is_absolute() for p in paths)
    
    if all_absolute:
        print("\n✅ All paths are absolute (will work across devices)")
    else:
        print("\n❌ Some paths are relative (may fail if moved)")
    
    return all_absolute


def test_duck_signatures():
    """Test that duck signatures are properly defined"""
    print("\n" + "=" * 60)
    print("DUCK SIGNATURE DATABASE TEST")
    print("=" * 60)
    
    print(f"\nTotal signatures in database: {len(DUCK_SIGNATURES)}")
    
    for device_id, sig_data in DUCK_SIGNATURES.items():
        print(f"\n  Device ID: {device_id}")
        print(f"    Name: {sig_data['name']}")
        print(f"    Risk Level: {sig_data['risk']}")
        print(f"    Type: {sig_data['type']}")
        print(f"    Description: {sig_data['description']}")
    
    return len(DUCK_SIGNATURES) > 0


def test_duck_hunter():
    """Test duck hunter detection"""
    print("\n" + "=" * 60)
    print("DUCK HUNTER DETECTION TEST")
    print("=" * 60)
    
    # Test 1: Signature detection
    print("\n[Test 1] Classic Rubber Ducky Detection")
    duck = DuckHunter("/dev/input/event0", "096d", "0185", "Hak5", "USB Rubber Ducky")
    sig_result = duck.check_signature()
    
    if sig_result:
        print(f"  ✅ Detected: {sig_result['device_name']}")
        print(f"  Risk Level: {sig_result['severity']}")
        print(f"  Description: {sig_result['description']}")
    else:
        print("  ❌ Failed to detect classic rubber ducky signature")
    
    # Test 2: Keystroke timing analysis
    print("\n[Test 2] Keystroke Timing Analysis")
    import time
    
    # Simulate rapid typing (5ms between keys - impossible for humans)
    current_time = time.time()
    timestamps = [current_time + (i * 0.005) for i in range(10)]
    
    timing_result = duck.analyze_keystroke_timing(timestamps)
    if timing_result:
        print(f"  ✅ Detected: {timing_result['type']}")
        print(f"  Min interval: {timing_result['min_interval_ms']}ms")
        print(f"  Avg interval: {timing_result['avg_interval_ms']}ms")
    else:
        print("  ℹ️  No rapid typing detected (expected for slow simulation)")
    
    # Test 3: Attack pattern detection
    print("\n[Test 3] Attack Pattern Detection")
    duck2 = DuckHunter("/dev/input/event1", "1234", "5678", "Unknown", "Unknown")
    
    # Simulate Windows Run dialog (Win+R)
    attack_sequence = ['KEY_LEFTMETA', 'KEY_R']
    pattern_result = duck2.analyze_attack_patterns(attack_sequence)
    
    if pattern_result:
        print(f"  ✅ Detected attack pattern: {pattern_result['pattern_name']}")
        print(f"  Keys: {pattern_result['keys_detected']}")
    
    # Test 4: Device scan
    print("\n[Test 4] Device Scan")
    test_devices = [
        {
            "path": "/dev/input/event0",
            "vid": "096d",
            "pid": "0185",
            "vendor": "Hak5",
            "product": "USB Rubber Ducky"
        },
        {
            "path": "/dev/input/event1",
            "vid": "1d50",
            "pid": "6089",
            "vendor": "OpenDuck",
            "product": "Ducky Keyboard"
        },
        {
            "path": "/dev/input/event2",
            "vid": "abcd",
            "pid": "1234",
            "vendor": "Generic",
            "product": "Generic Keyboard"
        }
    ]
    
    results = scan_for_ducks(test_devices)
    
    suspicious_count = sum(1 for r in results.values() if r.get('is_suspicious'))
    print(f"\n  Devices scanned: {len(results)}")
    print(f"  Suspicious devices found: {suspicious_count}")
    
    for device_id, result in results.items():
        if result['is_suspicious']:
            print(f"\n  🦆 {device_id} - {result['product']}")
            print(f"     Risk Level: {result['risk_level']}")
            print(f"     Detections: {result['detection_count']}")
    
    return suspicious_count > 0


def main():
    """Run all tests"""
    print("\n")
    print("╔" + "=" * 58 + "╗")
    print("║" + " USB DEFENCE - DUCK HUNTER TEST SUITE ".center(58) + "║")
    print("╚" + "=" * 58 + "╝")
    
    results = {
        "Path Config": test_path_config(),
        "Duck Signatures": test_duck_signatures(),
        "Duck Hunter": test_duck_hunter()
    }
    
    print("\n" + "=" * 60)
    print("TEST SUMMARY")
    print("=" * 60)
    
    for test_name, passed in results.items():
        status = "✅ PASSED" if passed else "❌ FAILED"
        print(f"{test_name}: {status}")
    
    all_passed = all(results.values())
    
    print("\n" + "=" * 60)
    if all_passed:
        print("✅ ALL TESTS PASSED")
    else:
        print("❌ SOME TESTS FAILED")
    print("=" * 60 + "\n")
    
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
