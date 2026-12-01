import threading
import json
import pyudev
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from core.whitelist import is_whitelisted
from core.usbguard_control import block_device
from core.reporting import write_scan_report
from core.static_scan import static_scan   
from core.hid_behavior import is_hid_device, find_hid_device_path, HIDMonitor
from core.alerts import save_alert, load_alerts
from core.path_config import PENDING_DEVICE_FILE
from core.threat_detection import get_detection_engine, scan_usb_device_for_threats
# Use dynamic path configuration
PENDING_FILE = PENDING_DEVICE_FILE


def is_hid_udev_device(device):
    """Detect HID devices using udev properties (device class or interfaces)."""
    try:
        device_class = (device.get("ID_USB_CLASS") or "").lower()
        if device_class == "03":
            return True

        class_from_db = (device.get("ID_USB_CLASS_FROM_DATABASE") or "").lower()
        if "human interface device" in class_from_db or "hid" in class_from_db:
            return True

        interfaces = (device.get("ID_USB_INTERFACES") or "").strip(":")
        if interfaces:
            for iface in interfaces.split(":"):
                if iface and iface[:2].lower() == "03":
                    return True
    except Exception:
        return False

    return False

def is_storage_device(device):
    """
    Determine if a USB device is a storage device (not audio, HID, or other interface)
    
    Returns:
        tuple: (is_storage, device_type, reason)
    """
    try:
        # Method 1: Check device class (most reliable)
        device_class = device.get("ID_USB_CLASS")
        device_subclass = device.get("ID_USB_SUBCLASS")
        
        # USB Device Classes:
        # 01 = Audio
        # 03 = HID (Human Interface Device - keyboard, mouse, etc)
        # 06 = Imaging
        # 07 = Printer
        # 08 = Mass Storage (what we want)
        # 09 = Hub
        # 0A = CDC Data
        # 0B = Smart Card
        # 0D = Content Security
        # 0E = Video
        # 0F = Personal Healthcare
        # FE = Application Specific
        # FF = Vendor Specific
        
        if device_class:
            device_class_hex = device_class.lower()
            
            # Only allow Mass Storage (0x08) and Vendor Specific (0xFF) that act as storage
            if device_class_hex == "08":
                return True, "MASS_STORAGE", "USB Mass Storage Device"
            
            elif device_class_hex == "01":
                return False, "AUDIO", "USB Audio Device"
            
            elif device_class_hex == "03":
                return False, "HID", "USB HID Device (Keyboard/Mouse)"
            
            elif device_class_hex == "06":
                return False, "IMAGING", "USB Imaging Device"
            
            elif device_class_hex == "07":
                return False, "PRINTER", "USB Printer Device"
            
            elif device_class_hex == "09":
                return False, "HUB", "USB Hub"
            
            elif device_class_hex == "0a":
                return False, "CDC_DATA", "USB CDC Data Device"
            
            elif device_class_hex == "e0":
                return False, "WIRELESS", "USB Wireless Controller (WiFi/Bluetooth)"
            
            elif device_class_hex == "ff":
                # Vendor-specific: check if it has storage characteristics
                # Look for DEVTYPE=disk or similar mount properties
                if "disk" in device.get("DEVTYPE", "").lower():
                    return True, "VENDOR_STORAGE", "Vendor-Specific Storage Device"
                else:
                    return False, "VENDOR_OTHER", "Vendor-Specific Device - non-storage"
            
            else:
                return False, f"CLASS_{device_class_hex.upper()}", f"USB Device Class {device_class_hex}"
        
        # Method 2: Fallback - Check interface classes for HID
        if is_hid_udev_device(device):
            return False, "HID", "USB HID Device (Keyboard/Mouse)"

        # Method 3: Fallback - Check DEVTYPE and other properties
        devtype = device.get("DEVTYPE", "").lower()
        
        # If it's a block device or disk, it's likely storage
        if devtype in ["disk", "partition", "usb_device"]:
            # Double-check it's not an excluded device
            product = device.get("ID_MODEL", "").lower()
            
            # Skip if it's clearly not storage
            if any(excluded in product for excluded in ["audio", "speaker", "headset", "microphone"]):
                return False, "AUDIO_DEVICE", "Audio device detected from model name"
            
            # If we have a mount point, it's definitely storage
            if device.get("ID_FS_TYPE") or device.get("ID_FS_LABEL"):
                return True, "BLOCK_STORAGE", "Block device with filesystem - USB Storage"
            
            # Check parent device properties
            parent = device.find_parent("usb_device")
            if parent:
                parent_class = parent.get("ID_USB_CLASS", "").lower()
                if parent_class == "08":
                    return True, "MASS_STORAGE_PARENT", "Parent is Mass Storage class"
        
        # Method 4: Check vendor ID against known storage manufacturers
        vendor_id = device.get("ID_VENDOR_ID", "").lower()
        product = device.get("ID_MODEL", "").lower()
        
        # Known storage-only vendors
        known_storage_vendors = {
            "0781": "SanDisk",
            "0951": "Kingston",
            "1b1c": "Corsair",
            "0480": "Toshiba",
            "0930": "Toshiba",
            "18a5": "Verbatim",
            "058f": "Alcor Micro",
            "04e8": "Samsung",
            "05ac": "Apple",
            "0409": "NEC",
            "0457": "Silicon Integrated Systems",
            "1058": "Western Digital",
            "0d49": "Maxtor",
            "1f75": "Innostor",
            "90ae": "Kingston",
            "8087": "Intel",
        }
        
        # Note: Realtek (0bda) removed - they make both storage AND network devices
        # Must check product name for Realtek devices
        
        if vendor_id in known_storage_vendors:
            vendor_name = known_storage_vendors[vendor_id]
            return True, "KNOWN_STORAGE_VENDOR", f"{vendor_name} storage device (ID: {vendor_id})"
        
        # Method 5: Check if it looks like storage based on model/vendor strings
        vendor = device.get("ID_VENDOR", "").lower()
        product = device.get("ID_MODEL", "").lower()
        
        # Known storage vendors/products keywords
        storage_keywords = [
            "sandisk", "cruzer", "kingston", "corsair", "seagate", "wd", "western digital",
            "usb flash", "usb stick", "pendrive", "pen drive", "flash drive", "usb drive",
            "thumb drive", "mass storage", "removable", "external", "portable", "datatraveler",
            "voyager", "ironkey", "flashdrive", "stick", "toshiba", "verbatim", "samsung"
        ]
        
        # Known non-storage keywords (network, wireless, etc.)
        non_storage_keywords = [
            "nic", "network", "wireless", "wifi", "bluetooth", "802.11", "ethernet",
            "adapter", "dongle", "rtl", "wlan", "lan"
        ]
        
        if any(keyword in device_name for keyword in non_storage_keywords):
            return False, "NETWORK_DEVICE", f"Network device detected: {vendor} {product}"
        
        device_name = f"{vendor} {product}".lower()
        if any(keyword in device_name for keyword in storage_keywords):
            return True, "STORAGE_KEYWORD", f"Detected as storage device: {vendor} {product}"
        
        # Method 6: If it's a USB device with vendor/product IDs, assume it's storage
        # Many USB storage devices don't report class properly but will have IDs
        if device.get("ID_VENDOR_ID") or device.get("ID_MODEL_ID"):
            # It's a USB device but no class info
            # Safe default: assume it might be storage
            # Better to scan a non-storage as storage than miss a storage device
            vendor = device.get("ID_VENDOR", "unknown")
            product = device.get("ID_MODEL", "unknown")
            vendor_id = device.get("ID_VENDOR_ID", "")
            model_id = device.get("ID_MODEL_ID", "")
            return True, "USB_DEVICE_FALLBACK", f"USB device (Vendor: {vendor}, Product: {product}) - scanning as storage"
        
        return False, "UNKNOWN", "Could not determine device type"
    
    except Exception as e:
        return True, "DETECTION_ERROR", f"Error in device detection, scanning as storage: {str(e)}"


def find_usb_mount_path(device_path, vid, pid):
    """Find the mount path for a given USB device by reading /proc/mounts and searching by common prefixes"""
    try:
        # Read /proc/mounts to find all mount points
        with open("/proc/mounts", "r") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    mount_point = parts[1]
                    # Return the deepest mount path (prefer /media/user/label over /media/user)
                    if os.path.exists(mount_point):
                        yield (mount_point.count(os.sep), mount_point)
    except Exception as e:
        pass
    
    return None


def run_behavior_analysis(vid, pid, vendor, product, duration_seconds=30):
    """Run HID behavior analysis in a dedicated thread and return alerts/status."""
    is_hid, hid_path = is_hid_device(vid, pid)

    if not is_hid:
        return {"status": "not_hid", "alerts": [], "blocked": False}

    if not hid_path:
        hid_path = find_hid_device_path(vid, pid)

    if not hid_path:
        print("⚠️ Could not find HID device path for monitoring")
        write_scan_report(
            title="HID Scan Failed - Device Path Not Found",
            details=f"Could not find HID device path for {product or 'USB device'}.",
            device={
                "vendor_id": vid,
                "product_id": pid,
                "vendor": vendor,
                "product": product
            }
        )
        return {"status": "not_hid", "alerts": [], "blocked": False}

    print(f"🖱️  Device is HID (keyboard/mouse) - Starting behavior analysis at {hid_path}...")
    monitor = HIDMonitor(hid_path, vid, pid, vendor, product)
    monitor.start()

    print(f"⏱️  Monitoring HID behavior for {duration_seconds} seconds...")
    time.sleep(duration_seconds)
    monitor.stop()

    alerts = monitor.alerts or []
    blocked = False

    if alerts:
        for alert in alerts:
            save_alert(alert)

        critical_alerts = [a for a in alerts if a.get("severity") == "CRITICAL"]
        if critical_alerts:
            print("🚫 BLOCKING DEVICE due to critical malicious behavior")
            block_device(vid, pid)
            blocked = True
            write_scan_report(
                title="CRITICAL: Malicious HID Behavior Detected",
                details=f"{product} exhibited malicious behavior and has been blocked",
                hid_alerts=alerts,
                device={
                    "vendor_id": vid,
                    "product_id": pid,
                    "vendor": vendor,
                    "product": product
                }
            )
            return {"status": "malicious", "alerts": alerts, "blocked": True}

        print("⚠️ Suspicious HID behavior detected")
        write_scan_report(
            title="WARNING: Suspicious HID Behavior",
            details=f"{product} showed suspicious patterns",
            hid_alerts=alerts,
            device={
                "vendor_id": vid,
                "product_id": pid,
                "vendor": vendor,
                "product": product
            }
        )
        return {"status": "suspicious", "alerts": alerts, "blocked": blocked}

    print("✅ HID behavior appears normal")
    return {"status": "clean", "alerts": alerts, "blocked": blocked}


def _collect_mount_path(vid, pid, device_name=None):
    """Resolve the most recent USB mount point for a specific device."""
    usb_mount_path = None
    common_mount_prefixes = ["/media", "/mnt", "/run/media"]

    print("   Waiting for mount to be ready (max 5 seconds)...")
    for attempt in range(5):
        print(f"   [Attempt {attempt + 1}/5] Searching for mount points...")
        all_mounts = []

        try:
            # Get the most recent mounts by checking mount timestamps
            with open("/proc/mounts", "r") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2:
                        device_path = parts[0]
                        mount_point = parts[1]
                        
                        # Only consider USB-related mounts
                        if os.path.exists(mount_point) and (
                            "/dev/sd" in device_path or 
                            "/dev/disk/" in device_path or
                            device_path.startswith("/dev/")
                        ):
                            for prefix in common_mount_prefixes:
                                if mount_point.startswith(prefix):
                                    try:
                                        # Get mount time to find the newest mount
                                        stat_info = os.stat(mount_point)
                                        mount_time = stat_info.st_mtime
                                        depth = mount_point.count(os.sep)
                                        all_mounts.append((mount_time, depth, mount_point))
                                        print(f"      Found mount: {mount_point} (device: {device_path})")
                                    except OSError:
                                        pass
        except OSError as e:
            print(f"   Error reading /proc/mounts: {e}")

        if all_mounts:
            # Sort by mount time (newest first), then by depth (deepest first)
            all_mounts.sort(key=lambda x: (-x[0], -x[1]))
            usb_mount_path = all_mounts[0][2]
            print(f"   Selected most recent mount: {usb_mount_path}")
            break

        print("   ⏳ No mounts found yet, retrying in 1 second...")
        time.sleep(1)

    return usb_mount_path


def run_static_scan(vid, pid, vendor, product):
    """Run a multi-threaded static scan across all mounted files for the device."""
    static_results = []
    usb_mount_path = _collect_mount_path(vid, pid, product)
    blocked = False
    first_detection = None

    if not usb_mount_path:
        print(f"USB mount path not found for device {vid}:{pid}")
        return {"results": static_results, "blocked": blocked, "detection": first_detection}

    print(f"📍 Found USB mount at: {usb_mount_path}")

    file_paths = []
    for root, dirs, files in os.walk(usb_mount_path):
        for file in files:
            file_paths.append(os.path.join(root, file))

    if not file_paths:
        print("ℹ No files found on device to scan")
        return {"results": static_results, "blocked": blocked, "detection": first_detection}

    max_workers = min(8, max(2, (os.cpu_count() or 4)))
    print(f" Starting multi-threaded static scan with {max_workers} workers across {len(file_paths)} files")

    # Run comprehensive threat detection using YARA rules
    print(" Loading threat detection engine...")
    detection_engine = get_detection_engine()
    
    threat_scan_results = scan_usb_device_for_threats(
        usb_mount_path,
        vid,
        pid,
        vendor,
        product,
        write_report=False
    )

    report_written = False

    if threat_scan_results['detections'] > 0:
        print(f" Threat Detection Engine found {threat_scan_results['detections']} malware indicators!")
        blocked = True
        
        # If device was whitelisted, remove it due to malware detection
        from core.whitelist import remove_from_whitelist, is_whitelisted
        if is_whitelisted(vid, pid):
            success, removed_device, msg = remove_from_whitelist(vid, pid)
            if success:
                # Generate alert for whitelisted device compromise
                alert = {
                    'type': 'WHITELISTED_DEVICE_COMPROMISED',
                    'severity': 'CRITICAL',
                    'message': f"Device '{removed_device.get('name', f'{vid}:{pid}')}' was on whitelist but malware detected. Device has been REMOVED from whitelist.",
                    'device': {
                        'vendor_id': vid,
                        'product_id': pid,
                        'vendor': vendor,
                        'product': product,
                        'device_name': removed_device.get('name', f'{vid}:{pid}')
                    },
                    'action': 'REMOVED_FROM_WHITELIST',
                    'malware_detections': threat_scan_results['detections']
                }
                save_alert(alert)
                
        
        # Generate alert for malware detection
        alert = {
            'type': 'MALWARE_DETECTED',
            'severity': 'CRITICAL',
            'message': f"Threat Detection Engine identified {threat_scan_results['detections']} malicious indicators",
            'device': {
                'vendor_id': vid,
                'product_id': pid,
                'vendor': vendor,
                'product': product
            },
            'detection_count': threat_scan_results['detections'],
            'summary': threat_scan_results.get('summary', {})
        }
        save_alert(alert)
        
        
        if threat_scan_results['summary'].get('by_level', {}).get('CRITICAL'):
            block_device(vid, pid)

        # Generate detailed threat message
        details_msg = f"Threat Detection Engine identified {threat_scan_results['detections']} malicious indicators"
        if threat_scan_results.get('detection_details'):
            first_detection = threat_scan_results['detection_details'][0]
            file_name = Path(first_detection['file_path']).name
            threat_type = first_detection['rule_name']
            details_msg = f"{threat_type} found in {file_name}"

        write_scan_report(
            title="CRITICAL: Malware Detected",
            details=details_msg,
            static_scan=threat_scan_results['summary'],
            device={
                "vendor_id": vid,
                "product_id": pid,
                "vendor": vendor,
                "product": product
            }
        )
        report_written = True
    else:
        print("✅ No malware signatures detected by threat detection engine")

    # Also run traditional static scan
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {executor.submit(static_scan, path): path for path in file_paths}

        for future in as_completed(future_map):
            path = future_map[future]
            try:
                scan_result = future.result()
            except Exception as e:
                scan_result = {"file": path, "verdict": "error", "error": str(e)}

            static_results.append(scan_result)

            if scan_result.get("verdict") == "malicious" and not first_detection:
                first_detection = scan_result
                
                # If device was whitelisted, remove it due to malware detection
                from core.whitelist import remove_from_whitelist, is_whitelisted
                if is_whitelisted(vid, pid):
                    success, removed_device, msg = remove_from_whitelist(vid, pid)
                    if success:
                        # Generate alert for whitelisted device compromise
                        alert = {
                            'type': 'WHITELISTED_DEVICE_COMPROMISED',
                            'severity': 'CRITICAL',
                            'message': f"Device '{removed_device.get('name', f'{vid}:{pid}')}' was on whitelist but malware detected: {Path(path).name}. Device has been REMOVED from whitelist.",
                            'device': {
                                'vendor_id': vid,
                                'product_id': pid,
                                'vendor': vendor,
                                'product': product,
                                'device_name': removed_device.get('name', f'{vid}:{pid}')
                            },
                            'action': 'REMOVED_FROM_WHITELIST',
                            'threat': {
                                'file': Path(path).name,
                                'detection': scan_result.get('detection', 'Unknown')
                            }
                        }
                        save_alert(alert)
                
                # Generate alert for malware detection
                alert = {
                    'type': 'MALWARE_DETECTED',
                    'severity': 'CRITICAL',
                    'message': f"Threat found in file: {Path(path).name}",
                    'device': {
                        'vendor_id': vid,
                        'product_id': pid,
                        'vendor': vendor,
                        'product': product
                    },
                    'threat': {
                        'file': Path(path).name,
                        'detection': scan_result.get('detection', 'Unknown'),
                        'scan_result': scan_result
                    }
                }
                save_alert(alert)
                
                if not report_written:
                    write_scan_report(
                        title="Static Malware Detected",
                        details=f"Threat found in file: {Path(path).name}",
                        static_scan=scan_result,
                        device={
                            "vendor_id": vid,
                            "product_id": pid,
                            "vendor": vendor,
                            "product": product
                        }
                    )
                    report_written = True
                print("🚨 Malware Detected → USB should be blocked!")
                block_device(vid, pid)
                blocked = True

    if not first_detection and threat_scan_results['detections'] == 0:
        print("✅ Scan Completed. Device appears clean.")
        write_scan_report(
            title="Static Scan Completed",
            details=f"No known malware signatures detected on {product or 'USB device'}",
            static_scan=static_results,
            device={
                "vendor_id": vid,
                "product_id": pid,
                "vendor": vendor,
                "product": product
            }
        )

    return {"results": static_results, "blocked": blocked, "detection": first_detection, "threat_engine": threat_scan_results}


def scan_device(vid, pid, vendor, product):
    """Scan a storage device with static malware analysis (HID already done)."""
    print("📦 Running static malware scan on storage device...")

    device_blocked = False
    
    # Run only static scan (HID behavior analysis already completed in monitor_loop)
    static_result = run_static_scan(vid, pid, vendor, product)

    device_blocked = static_result.get("blocked", False)
    static_detection = static_result.get("detection")

    if device_blocked:
        print(f"🚨 Malware detected on storage device - device blocked")
    elif static_detection:
        print(f"⚠️ Threat detected during scan")
    else:
        print(f"✅ Storage device scan complete - no threats detected")

    return {"blocked": device_blocked, "detection": static_detection}


# ============================================================
# GET CONNECTED USB DEVICES (UI DISPLAY)
# ============================================================
def get_connected_devices():
    context = pyudev.Context()
    devices = []

    for dev in context.list_devices(subsystem="usb", DEVTYPE="usb_device"):
        devices.append({
            "vendor_id": dev.get("ID_VENDOR_ID"),
            "product_id": dev.get("ID_MODEL_ID"),
            "vendor": dev.get("ID_VENDOR"),
            "product": dev.get("ID_MODEL")
        })

    return devices


# ============================================================
# USB MONITOR LOOP (ALWAYS RUNNING)
# ============================================================
def monitor_loop():
    context = pyudev.Context()

    monitor = pyudev.Monitor.from_netlink(context)
    monitor.filter_by("usb")

    print("✅ USB Monitor Started... Waiting for device insertions.")

    for action, device in monitor:
        if action != "add":
            continue

        vid = device.get("ID_VENDOR_ID")
        pid = device.get("ID_MODEL_ID")

        vendor = device.get("ID_VENDOR")
        product = device.get("ID_MODEL")

        print(f"\n🔌 USB Inserted: {vendor} {product} ({vid}:{pid})")

        # Validate device IDs
        if not vid or not pid:
            print(f"⚠️ Device has invalid IDs - vendor_id={vid}, product_id={pid}")
            continue

        # ============================================================
        # STEP 1: CHECK WHITELIST
        # ============================================================
        if not is_whitelisted(vid, pid):

            print("⚠️ Device NOT whitelisted → Blocking via usbguard")

            # Block device immediately
            block_result = block_device(vid, pid)
            if not block_result:
                print(f"❌ Failed to block device {vid}:{pid}")
            else:
                print(f"✅ Successfully blocked {vid}:{pid}")

            # Save pending device for UI approval
            pending = {
                "vendor_id": vid,
                "product_id": pid,
                "vendor": vendor,
                "product": product
            }

            with open(PENDING_FILE, "w") as f:
                json.dump(pending, f, indent=2)

            # Report approval requirement as alert (not scan result)
            alert = {
                "type": "UNTRUSTED_USB_BLOCKED",
                "severity": "MEDIUM",
                "message": "Device requires user approval",
                "device": {
                    "vendor_id": vid,
                    "product_id": pid,
                    "vendor": vendor,
                    "product": product
                },
                "action": "BLOCKED_PENDING_APPROVAL"
            }
            save_alert(alert)

            continue  # Stop further scanning until approved

        # ============================================================
        # STEP 2: CHECK DEVICE TYPE FIRST - CLASSIFY THE DEVICE
        # ============================================================
        is_storage, device_type, reason = is_storage_device(device)
        print(f"📊 Device Type: {device_type} - {reason}")
        
        # Check if it's HID via USB class/interfaces
        is_hid_by_class = is_hid_udev_device(device)
        is_hid_by_function, _ = is_hid_device(vid, pid)
        
        # ============================================================
        # STEP 3: SKIP NON-STORAGE, NON-HID DEVICES (e.g., NICs, Audio)
        # ============================================================
        if not is_storage and not is_hid_by_class and not is_hid_by_function:
            print(f"⏭️  Skipping scan for non-storage, non-HID device: {device_type}")
            write_scan_report(
                title=f"Device Recognized - {device_type}",
                details=f"{reason}. No scanning required for this device type.",
                device={
                    "vendor_id": vid,
                    "product_id": pid,
                    "vendor": vendor,
                    "product": product
                }
            )
            print()
            continue

        # ============================================================
        # STEP 4: RUN HID BEHAVIOR ANALYSIS (FOR HID AND STORAGE DEVICES)
        # ============================================================
        print("✅ Device is whitelisted → Running HID behavior analysis...")
        
        behavior_result = run_behavior_analysis(vid, pid, vendor, product)
        if behavior_result.get("blocked"):
            print(f"🚨 Device BLOCKED by behavior analysis")
            continue
        
        if behavior_result.get("alerts"):
            print(f"⚠️  Behavior alerts detected: {len(behavior_result['alerts'])} alerts")

        # ============================================================
        # STEP 5: HID DEVICES DON'T NEED STATIC SCAN (e.g., mouse/keyboard)
        # ============================================================
        if is_hid_by_function or is_hid_by_class:
            hid_detection_method = "USB class" if is_hid_by_class else "device function"
            print(f"ℹ️  HID device detected (via {hid_detection_method}); Initial behavior analysis complete.")
            if not behavior_result.get("alerts"):
                write_scan_report(
                    title="HID Device - No Issues Detected",
                    details=f"HID device detected (via {hid_detection_method}) and behavior is normal. Initial analysis complete.",
                    device={
                        "vendor_id": vid,
                        "product_id": pid,
                        "vendor": vendor,
                        "product": product
                    }
                )
            print()
            continue

        # ============================================================
        # STEP 6: STORAGE DEVICE → RUN STATIC SCAN
        # ============================================================
        if not is_storage:
            print(f"⏭️  Device is not storage, skipping static scan")
            print()
            continue
        print("📦 Storage device detected → Proceeding to static malware scan...")
        
        # Call the reusable scan function
        scan_device(vid, pid, vendor, product)


# ============================================================
# START MONITOR THREAD
# ============================================================
def start_monitor():
    t = threading.Thread(target=monitor_loop, daemon=True)
    t.start()
