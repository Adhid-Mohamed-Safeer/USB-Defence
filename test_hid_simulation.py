#!/usr/bin/env python3
"""
Simulates HID device events to test behavior analysis
Requires: python3-evdev and root privileges
"""
import time
import sys

try:
    from evdev import UInput, ecodes as e
except ImportError:
    print("Install evdev: pip3 install evdev")
    sys.exit(1)

def simulate_rubber_ducky():
    """Simulate rapid typing like a rubber ducky attack"""
    print("[*] Creating virtual keyboard device...")
    
    # Create virtual keyboard
    capabilities = {
        e.EV_KEY: [
            e.KEY_LEFTMETA,
            e.KEY_R,
            e.KEY_A,
            e.KEY_B,
            e.KEY_C,
            e.KEY_ENTER,
            e.KEY_LEFTCTRL,
            e.KEY_LEFTALT,
            e.KEY_T
        ]
    }
    
    with UInput(capabilities, name='test-rubber-ducky', version=0x3) as ui:
        print(f"[*] Virtual device created: {ui.device.path}")
        print("[*] Simulating rubber ducky attack (rapid typing)...")
        
        # Simulate Win+R (Run dialog)
        ui.write(e.EV_KEY, e.KEY_LEFTMETA, 1)
        ui.write(e.EV_KEY, e.KEY_R, 1)
        ui.syn()
        time.sleep(0.005)  # Very fast - like rubber ducky
        
        ui.write(e.EV_KEY, e.KEY_R, 0)
        ui.write(e.EV_KEY, e.KEY_LEFTMETA, 0)
        ui.syn()
        time.sleep(0.005)
        
        # Type rapidly (less than 10ms between keystrokes)
        keys = [e.KEY_C, e.KEY_M, e.KEY_D, e.KEY_ENTER]
        for key in keys:
            ui.write(e.EV_KEY, key, 1)
            ui.syn()
            time.sleep(0.008)  # 8ms - should trigger rapid typing detection
            ui.write(e.EV_KEY, key, 0)
            ui.syn()
            time.sleep(0.008)
        
        print("[+] Simulation complete")
        print("[*] Check HID behavior analysis logs for detection")

def simulate_normal_typing():
    """Simulate normal human typing"""
    print("[*] Creating virtual keyboard device...")
    
    capabilities = {
        e.EV_KEY: [e.KEY_H, e.KEY_E, e.KEY_L, e.KEY_O]
    }
    
    with UInput(capabilities, name='test-keyboard', version=0x3) as ui:
        print(f"[*] Virtual device created: {ui.device.path}")
        print("[*] Simulating normal typing...")
        
        keys = [e.KEY_H, e.KEY_E, e.KEY_L, e.KEY_L, e.KEY_O]
        for key in keys:
            ui.write(e.EV_KEY, key, 1)
            ui.syn()
            time.sleep(0.15)  # 150ms - normal human typing
            ui.write(e.EV_KEY, key, 0)
            ui.syn()
            time.sleep(0.15)
        
        print("[+] Normal typing simulation complete")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage:")
        print("  sudo python3 test_hid_simulation.py ducky   # Simulate rubber ducky attack")
        print("  sudo python3 test_hid_simulation.py normal  # Simulate normal typing")
        sys.exit(1)
    
    mode = sys.argv[1]
    
    if mode == "ducky":
        simulate_rubber_ducky()
    elif mode == "normal":
        simulate_normal_typing()
    else:
        print("Unknown mode. Use 'ducky' or 'normal'")
