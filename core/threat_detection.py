"""
Threat Detection Rule Integration Module
Integrates YARA, Sysmon, and Sigma rules into the USB defense system

This module provides:
- YARA rule loading and file scanning
- Rule management and versioning
- Detection result aggregation
- Automated response based on threat level
"""

import yara
import json
import logging
import os
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from enum import Enum
from datetime import datetime
from core.alerts import save_alert
from core.usbguard_control import block_device
from core.reporting import write_scan_report
from core.path_config import YARA_RULES_FILE, FALSE_POSITIVE_WHITELIST, get_project_root

# Use dynamic path configuration
PROJECT_ROOT = get_project_root()
RULES_DIR = PROJECT_ROOT / "data"

logger = logging.getLogger(__name__)


class ThreatLevel(Enum):
    """Threat severity classification"""
    CRITICAL = 4
    HIGH = 3
    MEDIUM = 2
    LOW = 1
    CLEAN = 0


class DetectionResult:
    """Represents a single malware detection result"""
    
    def __init__(self, rule_name: str, threat_level: ThreatLevel, 
                 file_path: str, mitre_techniques: List[str] = None,
                 matched_strings: List = None):
        self.rule_name = rule_name
        self.threat_level = threat_level
        self.file_path = file_path
        self.mitre_techniques = mitre_techniques or []
        self.matched_strings = matched_strings or []
        self.timestamp = datetime.now().isoformat()
        
    def to_dict(self):
        return {
            'rule': self.rule_name,
            'threat_level': self.threat_level.name,
            'file_path': self.file_path,
            'mitre_techniques': self.mitre_techniques,
            'timestamp': self.timestamp,
            'matched_indicators': len(self.matched_strings)
        }


class ThreatDetectionEngine:
    """
    Core threat detection engine integrating multiple rule types
    Provides unified detection, logging, and response
    """
    
    def __init__(self):
        self.yara_rules = None
        self.detection_results = []
        self.false_positive_whitelist = self._load_whitelist()
        self.threat_intelligence = {}
        
    def _load_whitelist(self) -> Dict:
        """Load false positive whitelist"""
        whitelist_file = FALSE_POSITIVE_WHITELIST
        if whitelist_file.exists():
            try:
                with open(whitelist_file) as f:
                    return json.load(f)
            except Exception as e:
                logger.warning(f"Could not load whitelist: {e}")
        
        # Default whitelist for common legitimate software
        return {
            'persistence-runkey-001': [
                'System32',
                'Program Files',
                'Windows\\SoftwareDistribution',
            ],
            'exec-psh-encode-001': [
                'Program Files\\Splunk',
                'Program Files\\Microsoft Monitoring Agent',
            ],
            'credaccess-lsass-001': [
                'System32\\svchost.exe',
                'System32\\wininit.exe',
            ]
        }
    
    def load_yara_rules(self, force_reload: bool = False) -> bool:
        """
        Load YARA rules from file
        
        Args:
            force_reload: Force reload even if already loaded
            
        Returns:
            bool: True if successful, False otherwise
        """
        if self.yara_rules and not force_reload:
            return True
            
        try:
            if not YARA_RULES_FILE.exists():
                logger.error(f"YARA rules file not found: {YARA_RULES_FILE}")
                return False
                
            self.yara_rules = yara.compile(str(YARA_RULES_FILE))
            logger.info(f"Loaded YARA rules from {YARA_RULES_FILE}")
            return True
        except Exception as e:
            logger.error(f"Error loading YARA rules: {e}")
            return False
    
    def scan_file(self, file_path: str) -> Optional[DetectionResult]:
        """
        Scan a single file for malware using YARA rules
        
        Args:
            file_path: Full path to file to scan
            
        Returns:
            DetectionResult if threat found, None if clean
        """
        file_path = str(file_path)

        if not self.yara_rules:
            if not self.load_yara_rules():
                logger.error(f"Failed to load YARA rules, skipping scan of {file_path}")
                return None
        
        try:
            # Skip if file doesn't exist or is not readable
            if not os.path.isfile(file_path):
                return None
            
            # Skip symlinks
            if os.path.islink(file_path):
                return None
                
            matches = self.yara_rules.match(file_path)
            
            if not matches:
                return None  # File is clean
            
            # Process matches
            for match in matches:
                threat_level = self._extract_threat_level(match)
                
                # Check whitelist
                if self._is_whitelisted(match.rule, file_path):
                    logger.info(f"Detection whitelisted: {match.rule} in {file_path}")
                    continue
                
                mitre_value = match.meta.get('mitre') or match.meta.get('mitre_technique', '')
                mitre_techniques = str(mitre_value).split(',') if mitre_value else []
                mitre_techniques = [t.strip() for t in mitre_techniques if t.strip()]
                
                result = DetectionResult(
                    rule_name=match.rule,
                    threat_level=threat_level,
                    file_path=file_path,
                    mitre_techniques=mitre_techniques,
                    matched_strings=match.strings
                )
                
                self.detection_results.append(result)
                logger.warning(f"Threat detected: {match.rule} ({threat_level.name})")
                
                return result
        
        except yara.Error as e:
            logger.error(f"YARA scan error on {file_path}: {e}")
            return None
        except PermissionError:
            logger.debug(f"Permission denied scanning: {file_path}")
            return None
        except Exception as e:
            logger.error(f"Error scanning {file_path}: {e}")
            return None
        
        return None
    
    def scan_directory(self, directory: str, recursive: bool = True) -> List[DetectionResult]:
        """
        Scan entire directory for malware
        
        Args:
            directory: Path to directory
            recursive: Scan subdirectories
            
        Returns:
            List of detection results
        """
        detections = []
        path = Path(directory)
        
        if recursive:
            file_list = path.rglob('*')
        else:
            file_list = path.glob('*')
        
        for file_path in file_list:
            if file_path.is_file():
                try:
                    result = self.scan_file(str(file_path))
                    if result:
                        detections.append(result)
                except Exception as e:
                    logger.error(f"Error scanning {file_path}: {e}")
        
        return detections
    
    def _extract_threat_level(self, match) -> ThreatLevel:
        """Extract threat level from YARA rule metadata"""
        threat_level_str = match.meta.get('threat_level', 'MEDIUM').upper()
        try:
            return ThreatLevel[threat_level_str]
        except KeyError:
            return ThreatLevel.MEDIUM
    
    def _is_whitelisted(self, rule_name: str, file_path: str) -> bool:
        """Check if detection is whitelisted"""
        if rule_name not in self.false_positive_whitelist:
            return False
        
        patterns = self.false_positive_whitelist[rule_name]
        return any(pattern.lower() in file_path.lower() for pattern in patterns)
    
    def handle_detection(self, detection: DetectionResult, vid: str = None, 
                        pid: str = None, vendor: str = None, product: str = None,
                        write_report: bool = True):
        """
        Handle a detection result based on threat level
        
        Args:
            detection: DetectionResult object
            vid, pid, vendor, product: Device info if from USB scan
        """
        threat_level = detection.threat_level
        
        # Log to alert system
        alert = {
            'type': 'MALWARE_DETECTION',
            'severity': threat_level.name,
            'rule': detection.rule_name,
            'file': detection.file_path,
            'mitre_techniques': detection.mitre_techniques,
            'timestamp': detection.timestamp,
            'message': f"Malware detected: {detection.rule_name} ({threat_level.name})"
        }
        
        if vid and pid:
            alert['device'] = {
                'vendor_id': vid,
                'product_id': pid,
                'vendor': vendor,
                'product': product
            }
        
        save_alert(alert)
        
        # Take action based on threat level
        if threat_level == ThreatLevel.CRITICAL:
            self._handle_critical_threat(detection, alert, write_report=write_report)
        elif threat_level == ThreatLevel.HIGH:
            self._handle_high_threat(detection, alert, write_report=write_report)
        elif threat_level == ThreatLevel.MEDIUM:
            self._handle_medium_threat(detection, alert)
        else:
            self._handle_low_threat(detection, alert)
    
    def _handle_critical_threat(self, detection: DetectionResult, alert: Dict, write_report: bool = True):
        """Handle CRITICAL level threat"""
        logger.critical(f"CRITICAL THREAT: {detection.rule_name}")
        
        # Block device if from USB
        if 'device' in alert:
            vid = alert['device']['vendor_id']
            pid = alert['device']['product_id']
            block_device(vid, pid)
            logger.info(f"Device {vid}:{pid} blocked due to critical threat")
        
        # Write scan report
        if write_report:
            write_scan_report(
                title="CRITICAL: Malware Detected",
                details=f"Threat: {detection.rule_name} in {detection.file_path}",
                static_scan={
                    'threat': detection.rule_name,
                    'mitre_techniques': detection.mitre_techniques
                },
                device=alert.get('device')
            )
    
    def _handle_high_threat(self, detection: DetectionResult, alert: Dict, write_report: bool = True):
        """Handle HIGH level threat"""
        logger.error(f"HIGH THREAT: {detection.rule_name}")
        
        if write_report:
            write_scan_report(
                title="HIGH: Malicious Indicators Detected",
                details=f"Threat: {detection.rule_name}",
                static_scan={
                    'threat': detection.rule_name,
                    'mitre_techniques': detection.mitre_techniques
                },
                device=alert.get('device')
            )
    
    def _handle_medium_threat(self, detection: DetectionResult, alert: Dict):
        """Handle MEDIUM level threat"""
        logger.warning(f"MEDIUM THREAT: {detection.rule_name}")
    
    def _handle_low_threat(self, detection: DetectionResult, alert: Dict):
        """Handle LOW level threat (usually needs context)"""
        logger.info(f"LOW-LEVEL INDICATOR: {detection.rule_name}")
    
    def get_summary_report(self) -> Dict:
        """Generate summary of all detections"""
        if not self.detection_results:
            return {
                'total_detections': 0,
                'by_level': {},
                'by_rule': {}
            }
        
        summary = {
            'total_detections': len(self.detection_results),
            'by_level': {},
            'by_rule': {},
            'mitre_techniques': set()
        }
        
        for result in self.detection_results:
            # Count by threat level
            level_name = result.threat_level.name
            summary['by_level'][level_name] = summary['by_level'].get(level_name, 0) + 1
            
            # Count by rule
            summary['by_rule'][result.rule_name] = summary['by_rule'].get(result.rule_name, 0) + 1
            
            # Collect MITRE techniques
            summary['mitre_techniques'].update(result.mitre_techniques)
        
        # Convert set to list for JSON serialization
        summary['mitre_techniques'] = list(summary['mitre_techniques'])
        
        return summary
    
    def export_detections(self, output_file: str) -> bool:
        """Export all detections to JSON file"""
        try:
            export_data = {
                'timestamp': datetime.now().isoformat(),
                'summary': self.get_summary_report(),
                'detections': [d.to_dict() for d in self.detection_results]
            }
            
            with open(output_file, 'w') as f:
                json.dump(export_data, f, indent=2)
            
            logger.info(f"Detections exported to {output_file}")
            return True
        except Exception as e:
            logger.error(f"Error exporting detections: {e}")
            return False


# Global engine instance
_detection_engine = None


def get_detection_engine() -> ThreatDetectionEngine:
    """Get or create global detection engine instance"""
    global _detection_engine
    if _detection_engine is None:
        _detection_engine = ThreatDetectionEngine()
        _detection_engine.load_yara_rules()
    return _detection_engine


def scan_usb_device_for_threats(mount_path: str, vid: str, pid: str, 
                                vendor: str, product: str,
                                write_report: bool = True) -> Dict:
    """
    Comprehensive threat scan of USB device
    
    Args:
        mount_path: Mount point of USB device
        vid, pid, vendor, product: Device identifiers
        
    Returns:
        Dict with scan results and statistics
    """
    engine = get_detection_engine()
    
    logger.info(f"Starting comprehensive threat scan of {mount_path}")
    
    detections = engine.scan_directory(mount_path, recursive=True)
    
    # Handle each detection
    for detection in detections:
        engine.handle_detection(detection, vid, pid, vendor, product, write_report=write_report)
    
    # Generate report
    summary = engine.get_summary_report()
    
    # Collect detection details for reporting
    detection_details = []
    for detection in detections:
        detection_details.append({
            'rule_name': detection.rule_name,
            'file_path': detection.file_path,
            'threat_level': detection.threat_level.name,
            'mitre_techniques': detection.mitre_techniques
        })
    
    return {
        'mount_path': mount_path,
        'device': {'vid': vid, 'pid': pid, 'vendor': vendor, 'product': product},
        'total_files_scanned': sum(1 for _ in Path(mount_path).rglob('*') if _.is_file()),
        'detections': len(detections),
        'detection_details': detection_details,
        'summary': summary,
        'timestamp': datetime.now().isoformat()
    }


# Example usage
if __name__ == "__main__":
    # Configure logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    # Test detection engine
    engine = get_detection_engine()
    
    print("Threat Detection Engine Ready")
    print(f"YARA Rules Loaded: {engine.yara_rules is not None}")
    print(f"Detection Results: {len(engine.detection_results)}")
