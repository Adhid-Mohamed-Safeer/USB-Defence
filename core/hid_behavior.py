import time
import threading
import glob
from pathlib import Path
from collections import defaultdict, deque
from datetime import datetime

try:
    from evdev import InputDevice, categorize, ecodes
    EVDEV_AVAILABLE = True
except ImportError:
    EVDEV_AVAILABLE = False
    print(" evdev not available - HID behavior analysis disabled")

from core.duck_hunter import DuckHunter
from core.alerts import save_alert

# Behavior analysis thresholds
RAPID_TYPING_THRESHOLD = 0.01  # 10ms between keystrokes (rubber ducky)
HIGH_SPEED_THRESHOLD = 0.05    # 50ms between keystrokes (automated)
SUSPICIOUS_KEY_SEQUENCES = [
    # Common attack patterns
    ['KEY_LEFTMETA', 'KEY_R'],  # Windows Run dialog
    ['KEY_LEFTALT', 'KEY_F2'],  # Alt+F2 (Linux run)
    ['KEY_LEFTCTRL', 'KEY_LEFTSHIFT', 'KEY_ESC'],  # Task manager bypass
    ['KEY_F11'],  # Fullscreen (hide activity)
]

class HIDMonitor:
    """Monitor HID device behavior for malicious activity and rubber ducky attacks"""
    
    def __init__(self, device_path, vid, pid, vendor, product):
        self.device_path = device_path
        self.vid = vid
        self.pid = pid
        self.vendor = vendor
        self.product = product
        self.keystroke_timestamps = deque(maxlen=100)
        self.key_sequence = deque(maxlen=10)
        self.running = False
        self.thread = None
        self.alerts = []
        
        # Initialize duck hunter for this device
        self.duck_hunter = DuckHunter(device_path, str(vid), str(pid), vendor, product)
        
        # Check for known duck signatures immediately
        signature_result = self.duck_hunter.check_signature()
        if signature_result:
            alert = {
                'type': 'RUBBER_DUCKY_SIGNATURE',
                'severity': 'CRITICAL',
                'message': f'Rubber Ducky device detected: {signature_result.get("device_name")}',
                'timestamp': datetime.now().isoformat(),
                'device': {
                    'vendor_id': self.vid,
                    'product_id': self.pid,
                    'vendor': self.vendor,
                    'product': self.product
                },
                'details': signature_result
            }
            self.alerts.append(alert)
            save_alert(alert)  # Save to alerts file
            print(f"🦆 CRITICAL: {signature_result.get('device_name')} detected!")
        
    def is_rapid_typing(self):
        """Detect rubber ducky-style rapid automated input"""
        if len(self.keystroke_timestamps) < 5:
            return False
        
        recent = list(self.keystroke_timestamps)[-5:]
        intervals = [recent[i+1] - recent[i] for i in range(len(recent)-1)]
        avg_interval = sum(intervals) / len(intervals)
        
        return avg_interval < RAPID_TYPING_THRESHOLD
    
    def is_high_speed_typing(self):
        """Detect suspiciously fast but not quite rubber ducky speed"""
        if len(self.keystroke_timestamps) < 10:
            return False
        
        recent = list(self.keystroke_timestamps)[-10:]
        intervals = [recent[i+1] - recent[i] for i in range(len(recent)-1)]
        avg_interval = sum(intervals) / len(intervals)
        
        return avg_interval < HIGH_SPEED_THRESHOLD
    
    def detect_suspicious_sequences(self):
        """Detect known malicious key sequences"""
        current_sequence = list(self.key_sequence)
        
        for suspicious_seq in SUSPICIOUS_KEY_SEQUENCES:
            if len(current_sequence) >= len(suspicious_seq):
                # Check if suspicious sequence appears in recent keys
                for i in range(len(current_sequence) - len(suspicious_seq) + 1):
                    if current_sequence[i:i+len(suspicious_seq)] == suspicious_seq:
                        return True, suspicious_seq
        return False, None
    
    def monitor_device(self):
        """Monitor device for malicious behavior"""
        if not EVDEV_AVAILABLE:
            return
        
        try:
            device = InputDevice(self.device_path)
            print(f"🔍 Monitoring HID device: {device.name} at {self.device_path}")
            
            for event in device.read_loop():
                if not self.running:
                    break
                
                # Only track key press events
                if event.type == ecodes.EV_KEY:
                    key_event = categorize(event)
                    if key_event.keystate == 1:  # Key down
                        current_time = time.time()
                        self.keystroke_timestamps.append(current_time)
                        
                        # Track key name for sequence detection
                        key_name = ecodes.KEY.get(event.code, f'KEY_{event.code}')
                        self.key_sequence.append(key_name)
                        
                        # Check for rapid typing (rubber ducky)
                        # Record keystroke in duck hunter
                        self.duck_hunter.record_keystroke(key_name)
                        
                        # Check for rapid typing (rubber ducky)
                        if self.is_rapid_typing():
                            # Also check with duck hunter
                            timing_result = self.duck_hunter.analyze_keystroke_timing(
                                list(self.keystroke_timestamps)
                            )
                            
                            alert = {
                                'type': 'RAPID_TYPING',
                                'severity': 'CRITICAL',
                                'message': f'Rubber Ducky attack detected on {self.product}',
                                'timestamp': datetime.now().isoformat(),
                                'device': {
                                    'vendor_id': self.vid,
                                    'product_id': self.pid,
                                    'vendor': self.vendor,
                                    'product': self.product
                                },
                                'details': timing_result
                            }
                            self.alerts.append(alert)
                            save_alert(alert)  # Save to alerts file
                            print(f"🦆 CRITICAL: Rubber Ducky attack detected on {self.product}")
                            return 'MALICIOUS'
                        
                        # Check for high-speed typing
                        if self.is_high_speed_typing():
                            alert = {
                                'type': 'HIGH_SPEED_TYPING',
                                'severity': 'HIGH',
                                'message': f'Automated input detected on {self.product}',
                                'timestamp': datetime.now().isoformat(),
                                'device': {
                                    'vendor_id': self.vid,
                                    'product_id': self.pid,
                                    'vendor': self.vendor,
                                    'product': self.product
                                }
                            }
                            self.alerts.append(alert)
                            save_alert(alert)  # Save to alerts file
                            print(f" HIGH: Automated input on {self.product}")
                        
                        # Check for suspicious key sequences
                        is_suspicious, sequence = self.detect_suspicious_sequences()
                        if is_suspicious:
                            # Also check with duck hunter
                            pattern_result = self.duck_hunter.analyze_attack_patterns(
                                list(self.key_sequence)
                            )
                            
                            # Add detailed explanation
                            sequence_details = self._explain_sequence(sequence)
                            
                            alert = {
                                'type': 'SUSPICIOUS_SEQUENCE',
                                'severity': 'HIGH',
                                'message': f'Suspicious key sequence detected: {sequence}',
                                'timestamp': datetime.now().isoformat(),
                                'sequence': sequence,
                                'device': {
                                    'vendor_id': self.vid,
                                    'product_id': self.pid,
                                    'vendor': self.vendor,
                                    'product': self.product
                                },
                                'details': {
                                    'explanation': sequence_details,
                                    'pattern_analysis': pattern_result,
                                    'threat_level': 'HIGH',
                                    'recommendation': 'This key combination is commonly used in automated attacks. Monitor device closely.'
                                }
                            }
                            self.alerts.append(alert)
                            save_alert(alert)  # Save to alerts file
                            print(f"🦆 Suspicious sequence detected: {sequence}")
                            return 'SUSPICIOUS'
        
        except Exception as e:
            print(f" Error monitoring HID device: {e}")
        
        return 'CLEAN'
    
    def start(self):
        """Start monitoring in background thread"""
        self.running = True
        self.thread = threading.Thread(target=self.monitor_device, daemon=True)
        self.thread.start()
    
    def stop(self):
        """Stop monitoring"""
        self.running = False
        if self.thread:
            self.thread.join(timeout=2)
    
    def _explain_sequence(self, sequence):
        """Explain what a suspicious key sequence does"""
        explanations = {
            ('KEY_LEFTMETA', 'KEY_R'): 'Opens Windows Run dialog - commonly used to execute commands',
            ('KEY_LEFTALT', 'KEY_F2'): 'Opens Linux run dialog (Alt+F2) - used to execute system commands',
            ('KEY_LEFTCTRL', 'KEY_LEFTSHIFT', 'KEY_ESC'): 'Task Manager bypass attempt',
            ('KEY_F11',): 'Fullscreen mode - may hide malicious activity from user'
        }
        
        key_tuple = tuple(sequence)
        explanation = explanations.get(key_tuple, 'Unknown attack pattern')
        
        return explanation


def detect_ducky(timestamps):
    """Legacy function for backward compatibility"""
    if len(timestamps) < 5:
        return False

    intervals = [
        timestamps[i+1] - timestamps[i]
        for i in range(len(timestamps)-1)
    ]
    return sum(intervals)/len(intervals) < RAPID_TYPING_THRESHOLD


def is_hid_device(vid, pid):
    """Check if a USB device is a HID (Human Interface Device)"""
    import pyudev
    
    try:
        context = pyudev.Context()
        # Look for input devices with matching VID/PID
        for device in context.list_devices(subsystem='input'):
            parent = device.parent
            if parent:
                parent_vid = parent.get('ID_VENDOR_ID', '').lower()
                parent_pid = parent.get('ID_MODEL_ID', '').lower()
                
                if parent_vid == str(vid).lower() and parent_pid == str(pid).lower():
                    # Check if it has input capabilities
                    if device.device_node and '/dev/input/event' in device.device_node:
                        return True, device.device_node
        
        return False, None
    except Exception as e:
        print(f" Error checking HID status: {e}")
        return False, None


def find_hid_device_path(vid, pid):
    """Find the /dev/input/eventX path for a HID device"""
    if not EVDEV_AVAILABLE:
        return None
    
    try:
        # Try to find the device in /dev/input/
        for event_path in glob.glob('/dev/input/event*'):
            try:
                device = InputDevice(event_path)
                # Check device info matches our VID/PID
                # This is a simplified check - might need adjustment
                if hasattr(device, 'info'):
                    dev_vendor = hex(device.info.vendor)[2:].zfill(4)
                    dev_product = hex(device.info.product)[2:].zfill(4)
                    
                    if dev_vendor == str(vid).lower() and dev_product == str(pid).lower():
                        return event_path
            except (OSError, PermissionError):
                continue
    except Exception as e:
        print(f"⚠️ Error finding HID device: {e}")
    
    return None
