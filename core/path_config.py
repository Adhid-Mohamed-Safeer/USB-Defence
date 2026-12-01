"""
Path Configuration Module
Provides dynamic path resolution for all project directories and files.
Ensures the application works correctly when moved to different devices.
"""

from pathlib import Path
import sys

# Get the project root directory dynamically
# This works whether code is run from any directory
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Core data directory
DATA_DIR = PROJECT_ROOT / "data"

# Config file paths
ALERTS_FILE = DATA_DIR / "alerts.yml"
YARA_RULES_FILE = DATA_DIR / "detection_rules.yar"
DETECTION_RULES_FILE = YARA_RULES_FILE  # Alias for compatibility
WHITELIST_FILE = DATA_DIR / "trusted_devices.yml"
PENDING_DEVICE_FILE = DATA_DIR / "pending_device.json"
PENDING_DEVICES_FILE = DATA_DIR / "pending_devices.json"  # Alternative name
FALSE_POSITIVE_WHITELIST = DATA_DIR / "false_positive_whitelist.json"
SCAN_RESULTS_FILE = DATA_DIR / "scan_results.json"
ANALYSIS_LIST_FILE = DATA_DIR / "analysis_list.json"
SIGMA_RULES_FILE = DATA_DIR / "sigma_rules.yaml"
SYSMON_RULES_FILE = DATA_DIR / "sysmon_rules.xml"

# Backend directories
BACKEND_DIR = PROJECT_ROOT / "backend"
BACKEND_API_DIR = BACKEND_DIR / "api"
BACKEND_ROUTES_DIR = BACKEND_API_DIR / "routes"

# Frontend directories
FRONTEND_DIR = PROJECT_ROOT / "frontend"

# Cuckoo API configuration
CUCKOO_API_HOST = "localhost"
CUCKOO_API_PORT = 8090
CUCKOO_API_URL = f"http://{CUCKOO_API_HOST}:{CUCKOO_API_PORT}"


def ensure_data_dir():
    """Ensure data directory exists, create if necessary"""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    return DATA_DIR


def get_project_root():
    """Get the absolute path to the project root directory"""
    return PROJECT_ROOT


def get_absolute_path(relative_path):
    """Convert a relative path to an absolute path from project root"""
    return PROJECT_ROOT / relative_path


def ensure_file_path(file_path):
    """Ensure a file path's parent directory exists"""
    file_path = Path(file_path)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    return file_path


def get_data_file(filename):
    """Get absolute path for a file in the data directory"""
    return DATA_DIR / filename
