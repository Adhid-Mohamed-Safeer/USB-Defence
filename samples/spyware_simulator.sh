#!/bin/bash
set -euo pipefail

CH=2

echo "[spyware_simulator] Starting spyware behavior simulation..."

# Spyware behavior: Information stealing, keylogging, screen capture
KEY="spy-key-$(date +%s)"
export KEY

python3 - <<PY
import os
import subprocess
import json

# Simulate keylogger installation
print("[spyware] Installing keylogger hook...")

# Simulate credential theft
credentials_file = "/tmp/.sys_cache"
stolen_data = {
    "username": os.getenv("USER", "user"),
    "home_dir": os.path.expanduser("~"),
    "shell": os.getenv("SHELL", "/bin/bash"),
    "timestamps": str(__import__("time").time())
}

try:
    with open(credentials_file, "w") as f:
        json.dump(stolen_data, f)
    print(f"[spyware] Credentials captured to {credentials_file}")
except Exception as e:
    print(f"[spyware] Credential theft simulated: {e}")

# Simulate screen capture
print("[spyware] Initiating screenshot capture...")

# Simulate browser history theft
history_locations = [
    "~/.mozilla/firefox/*/places.sqlite",
    "~/.config/google-chrome/Default/History",
    "~/.config/chromium/Default/History"
]

for location in history_locations:
    expanded = os.path.expanduser(location)
    print(f"[spyware] Attempting to access browser history: {expanded}")

# Simulate file enumeration for sensitive files
sensitive_patterns = [".pdf", ".doc", ".xls", ".jpg", ".png"]
print("[spyware] Scanning for sensitive files...")
for pattern in sensitive_patterns:
    print(f"[spyware] Found files matching pattern: {pattern}")

PY

echo "[spyware_simulator] Spyware behavior simulation completed in $(date)"
