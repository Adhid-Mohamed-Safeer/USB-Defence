import json
import time
from pathlib import Path
from core.mitre import map_to_mitre, resolve_mitre_technique
from core.path_config import SCAN_RESULTS_FILE

# Use dynamic path configuration
SCAN_FILE = SCAN_RESULTS_FILE


def _collect_mitre_ids(static_scan):
    ids = set()

    def add_id(value):
        if not value:
            return
        if isinstance(value, str):
            ids.add(value)
        elif isinstance(value, dict):
            for key in ("id", "technique", "name"):
                if value.get(key):
                    ids.add(str(value.get(key)))
                    break

    def walk(entry):
        if isinstance(entry, list):
            for item in entry:
                walk(item)
            return

        if isinstance(entry, dict):
            if isinstance(entry.get("mitre_techniques"), list):
                for t in entry.get("mitre_techniques"):
                    add_id(t)

            if isinstance(entry.get("mitre"), list):
                for t in entry.get("mitre"):
                    add_id(t)

            if isinstance(entry.get("yara"), list):
                for yara_item in entry.get("yara"):
                    if isinstance(yara_item, dict):
                        mitre_val = yara_item.get("mitre")
                        if isinstance(mitre_val, list):
                            for t in mitre_val:
                                add_id(t)
                        else:
                            add_id(mitre_val)

    walk(static_scan)
    return ids


def write_scan_report(title, details, static_scan=None, device=None, hid_alerts=None):
    """
    Appends scan report to history. Each report is stored with timestamp and device info.
    Multiple scan reports are maintained until explicitly cleared via DELETE route.
    """

    base_mitre = map_to_mitre(title)
    extra_mitre_ids = _collect_mitre_ids(static_scan)
    combined_mitre = []
    seen = set()

    if isinstance(base_mitre, list):
        for item in base_mitre:
            if isinstance(item, dict):
                key = item.get("id") or item.get("technique") or item.get("name")
                if key and key not in seen:
                    seen.add(key)
                    combined_mitre.append(item)
            elif isinstance(item, str) and item not in seen:
                seen.add(item)
                resolved = resolve_mitre_technique(item)
                if resolved:
                    combined_mitre.append(resolved)

    for mitre_id in sorted(extra_mitre_ids):
        if mitre_id not in seen:
            seen.add(mitre_id)
            resolved = resolve_mitre_technique(mitre_id)
            if resolved:
                combined_mitre.append(resolved)

    report = {
        "date": time.strftime("%Y-%m-%d"),
        "time": time.strftime("%H:%M:%S"),
        "title": title,
        "details": details,
        "device": device,
        "static_scan": static_scan,
        "hid_alerts": hid_alerts,  # Add HID alerts
        "process_tree": {
            "name": "N/A",
            "children": []
        },
        "mitre": combined_mitre
    }

    # Load existing scan history or initialize
    scan_history = []
    if SCAN_FILE.exists():
        try:
            with open(SCAN_FILE, "r") as f:
                data = json.load(f)
                # Handle both old format (single report) and new format (array)
                if isinstance(data, list):
                    scan_history = data
                elif isinstance(data, dict):
                    # Migrate old single-report format to array
                    scan_history = [data]
        except (json.JSONDecodeError, IOError):
            scan_history = []

    # Append new report
    scan_history.append(report)

    # Write updated history
    with open(SCAN_FILE, "w") as f:
        json.dump(scan_history, f, indent=2)
