#!/bin/bash
set -euo pipefail

CH=0

DEVICE_SUBDIR="${DEVICE_ID:-}"

if [[ -z "${DEVICE_SUBDIR}" ]]; then
  DEVICE_SUBDIR=$(find /samples -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | head -n 1 || true)
fi

if [[ -z "${DEVICE_SUBDIR}" ]]; then
  echo "[ransomware_simulator] No device directory found under /samples"
  exit 0
fi

TARGET_DIR="/samples/${DEVICE_SUBDIR}/victim_data"

if [[ ! -d "${TARGET_DIR}" ]]; then
  echo "[ransomware_simulator] Target directory not found: ${TARGET_DIR}"
  exit 0
fi

KEY="demo-key-$(date +%s)"
export KEY
export TARGET_DIR="${TARGET_DIR}"

python3 - <<PY
import base64
import os
from pathlib import Path

key = os.environ.get("KEY", "demo-key")
key_bytes = key.encode()

target = Path(os.environ.get("TARGET_DIR", "."))
for path in target.glob("**/*"):
    if path.is_file() and not path.name.endswith(".enc") and not path.name.endswith(".bak"):
        data = path.read_bytes()
        xored = bytes(b ^ key_bytes[i % len(key_bytes)] for i, b in enumerate(data))
        enc = base64.b64encode(xored)
        enc_path = path.with_suffix(path.suffix + ".enc")
        bak_path = path.with_suffix(path.suffix + ".bak")
        path.rename(bak_path)
        enc_path.write_bytes(enc)
PY

cat > "${TARGET_DIR}/README_RESTORE.txt" <<EOF
Your files have been encrypted (simulation).
To restore, reverse the demo process with key: ${KEY}
EOF

echo "[ransomware_simulator] Simulation completed in ${TARGET_DIR}"
