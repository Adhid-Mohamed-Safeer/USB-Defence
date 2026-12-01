"""
Duck Hunter - Rubber Ducky Detection Module
Detects Rubber Ducky and similar USB keystroke injection devices.
Provides enhanced detection for HID-based attack devices.
"""

import time
from collections import deque
from datetime import datetime
from typing import Dict, List, Optional, Tuple

# Known rubber ducky and clone device signatures
DUCK_SIGNATURES = {
    # Classic Rubber Ducky
    "096d:0185": {
        "name": "Rubber Ducky",
        "risk": "CRITICAL",
        "type": "HID_KEYSTROKE",
        "description": "Malicious keystroke injection device"
    },
    # Alternative Ducky models/clones
    "1d50:6089": {
        "name": "Ducky Keyboard",
        "risk": "CRITICAL",
        "type": "HID_KEYSTROKE",
        "description": "Programmable keystroke injection device"
    },
    # BadUSB generic signatures
    "16c0:27d8": {
        "name": "BadUSB Compatible",
        "risk": "CRITICAL",
        "type": "HID_KEYSTROKE",
        "description": "BadUSB-compatible keystroke device"
    },
    # Teensy with HID payload
    "16c0:0483": {
        "name": "Teensy HID",
        "risk": "HIGH",
        "type": "HID_KEYSTROKE",
        "description": "Teensy board capable of HID attacks"
    },
}

# Behavioral detection thresholds
ULTRA_RAPID_THRESHOLD = 0.005  # 5ms - Physically impossible for humans
RAPID_TYPING_THRESHOLD = 0.01  # 10ms - Rubber ducky typical speed
HIGH_SPEED_THRESHOLD = 0.05    # 50ms - Unusually fast typing

# Patterns that indicate keystroke injection attacks
ATTACK_PATTERNS = {
    "run_cmd": ["KEY_LEFTMETA", "KEY_R"],  # Windows Run dialog
    "cmd_shell": ["KEY_LEFTCTRL", "KEY_LEFTSHIFT", "KEY_ESC"],  # Task manager
    "powershell": ["KEY_LEFTCTRL", "KEY_LEFTSHIFT", "KEY_E"],  # PowerShell
    "force_quit": ["KEY_LEFTALT", "KEY_F4"],  # Close window
    "admin_escalation": ["KEY_LEFTCTRL", "KEY_LEFTSHIFT", "KEY_ENTER"],  # Run as admin
    "screenshot": ["KEY_PRINT"],  # Print screen
    "reverse_shell": ["KEY_C", "KEY_M", "KEY_D"],  # cmd indicator
}


class DuckHunter:
    """Detects rubber ducky and similar USB HID keystroke injection devices"""
    
    def __init__(self, device_path: str, vid: str, pid: str, vendor: str = "", product: str = ""):
        self.device_path = device_path
        self.vid = vid.lower() if vid else ""
        self.pid = pid.lower() if pid else ""
        self.vendor = vendor
        self.product = product
        
        # Detection state
        self.keystroke_times = deque(maxlen=200)
        self.key_sequence = deque(maxlen=50)
        self.detections = []
        self.is_suspicious = False
        
    def check_signature(self) -> Optional[Dict]:
        """Check if device matches known duck signatures"""
        device_id = f"{self.vid}:{self.pid}"
        
        for sig_id, sig_data in DUCK_SIGNATURES.items():
            if device_id == sig_id:
                detection = {
                    "type": "SIGNATURE_MATCH",
                    "severity": sig_data["risk"],
                    "device_id": device_id,
                    "device_name": sig_data["name"],
                    "attack_type": sig_data["type"],
                    "description": sig_data["description"],
                    "timestamp": datetime.now().isoformat()
                }
                self.detections.append(detection)
                self.is_suspicious = True
                return detection
        
        return None
    
    def analyze_keystroke_timing(self, timestamps: List[float]) -> Optional[Dict]:
        """Analyze keystroke timing patterns for inhuman speeds"""
        if len(timestamps) < 5:
            return None
        
        recent = list(timestamps)[-10:]
        intervals = [recent[i+1] - recent[i] for i in range(len(recent)-1)]
        avg_interval = sum(intervals) / len(intervals)
        min_interval = min(intervals)
        
        # Check for ultra-rapid (impossible human) typing
        if min_interval < ULTRA_RAPID_THRESHOLD:
            detection = {
                "type": "ULTRA_RAPID_TYPING",
                "severity": "CRITICAL",
                "min_interval_ms": round(min_interval * 1000, 2),
                "avg_interval_ms": round(avg_interval * 1000, 2),
                "description": "Keystroke timing physically impossible for humans - consistent with rubber ducky",
                "timestamp": datetime.now().isoformat()
            }
            self.detections.append(detection)
            self.is_suspicious = True
            return detection
        
        # Check for rubber ducky typical speed
        elif avg_interval < RAPID_TYPING_THRESHOLD:
            detection = {
                "type": "RAPID_TYPING_PATTERN",
                "severity": "CRITICAL",
                "avg_interval_ms": round(avg_interval * 1000, 2),
                "description": "Typing speed consistent with rubber ducky keystroke injection",
                "timestamp": datetime.now().isoformat()
            }
            self.detections.append(detection)
            self.is_suspicious = True
            return detection
        
        # Check for suspiciously fast typing
        elif avg_interval < HIGH_SPEED_THRESHOLD:
            detection = {
                "type": "HIGH_SPEED_TYPING",
                "severity": "HIGH",
                "avg_interval_ms": round(avg_interval * 1000, 2),
                "description": "Unusually fast typing pattern detected",
                "timestamp": datetime.now().isoformat()
            }
            self.detections.append(detection)
            self.is_suspicious = True
            return detection
        
        return None
    
    def analyze_attack_patterns(self, key_sequence: List[str]) -> Optional[Dict]:
        """Detect known attack key sequences"""
        current_seq = list(key_sequence)
        
        for pattern_name, pattern_keys in ATTACK_PATTERNS.items():
            # Check for exact sequence match
            if len(current_seq) >= len(pattern_keys):
                for i in range(len(current_seq) - len(pattern_keys) + 1):
                    if current_seq[i:i+len(pattern_keys)] == pattern_keys:
                        detection = {
                            "type": "ATTACK_PATTERN",
                            "severity": "HIGH",
                            "pattern_name": pattern_name,
                            "keys_detected": pattern_keys,
                            "description": f"Known attack pattern detected: {pattern_name}",
                            "timestamp": datetime.now().isoformat()
                        }
                        self.detections.append(detection)
                        self.is_suspicious = True
                        return detection
        
        return None
    
    def record_keystroke(self, key_name: str):
        """Record a keystroke event"""
        current_time = time.time()
        self.keystroke_times.append(current_time)
        self.key_sequence.append(key_name)
    
    def get_risk_level(self) -> str:
        """Get overall risk level based on detections"""
        if not self.detections:
            return "LOW"
        
        severity_levels = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}
        max_severity = max(
            severity_levels.get(d.get("severity", "LOW"), 0) 
            for d in self.detections
        )
        
        if max_severity == 3:
            return "CRITICAL"
        elif max_severity == 2:
            return "HIGH"
        elif max_severity == 1:
            return "MEDIUM"
        return "LOW"
    
    def get_summary(self) -> Dict:
        """Get detection summary"""
        return {
            "device_path": self.device_path,
            "device_id": f"{self.vid}:{self.pid}",
            "vendor": self.vendor,
            "product": self.product,
            "is_suspicious": self.is_suspicious,
            "risk_level": self.get_risk_level(),
            "detection_count": len(self.detections),
            "detections": self.detections,
            "timestamp": datetime.now().isoformat()
        }
    
    def generate_alerts(self):
        """
        Generate system alerts for all detected threats
        
        Returns:
            List of alert dicts generated
        """
        from core.alerts import save_alert
        
        alerts_generated = []
        
        for detection in self.detections:
            alert = {
                'type': 'RUBBER_DUCKY_DETECTION',
                'severity': detection.get('severity', 'HIGH'),
                'detection_type': detection.get('type', 'UNKNOWN'),
                'message': detection.get('description', 'Unknown threat detected'),
                'timestamp': detection.get('timestamp', datetime.now().isoformat()),
                'device': {
                    'vendor_id': self.vid,
                    'product_id': self.pid,
                    'vendor': self.vendor,
                    'product': self.product,
                    'device_path': self.device_path
                },
                'details': detection
            }
            
            # Add pattern-specific info
            if detection.get('type') == 'SIGNATURE_MATCH':
                alert['attack_type'] = detection.get('attack_type', 'HID_KEYSTROKE')
                alert['device_name'] = detection.get('device_name', 'Unknown Device')
            elif detection.get('type') == 'ULTRA_RAPID_TYPING':
                alert['timing_analysis'] = {
                    'min_interval_ms': detection.get('min_interval_ms'),
                    'avg_interval_ms': detection.get('avg_interval_ms')
                }
            elif detection.get('type') == 'RAPID_TYPING_PATTERN':
                alert['timing_analysis'] = {
                    'avg_interval_ms': detection.get('avg_interval_ms')
                }
            elif detection.get('type') == 'ATTACK_PATTERN':
                alert['pattern_name'] = detection.get('pattern_name', 'Unknown')
                alert['keys_detected'] = detection.get('keys_detected', [])
            
            # Save alert to system
            save_alert(alert)
            alerts_generated.append(alert)
        
        return alerts_generated


def scan_for_ducks(devices: List[Dict]) -> Dict[str, Dict]:
    """
    Scan a list of USB devices for rubber ducky signatures
    
    Args:
        devices: List of device dicts with 'vid', 'pid', 'vendor', 'product'
    
    Returns:
        Dictionary of device_id -> detection results
    """
    results = {}
    
    for device in devices:
        duck = DuckHunter(
            device.get("path", ""),
            device.get("vid", ""),
            device.get("pid", ""),
            device.get("vendor", ""),
            device.get("product", "")
        )
        
        # Check signature first (fastest)
        sig_result = duck.check_signature()
        
        device_id = f"{duck.vid}:{duck.pid}"
        results[device_id] = duck.get_summary()
    
    return results
