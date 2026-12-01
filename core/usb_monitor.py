import pyudev
import json
from pathlib import Path
from core.whitelist import is_whitelisted
from core.usbguard import block_device, allow_device
from core.path_config import PENDING_DEVICES_FILE

# Use dynamic path configuration
PENDING = str(PENDING_DEVICES_FILE)

def monitor_usb():
    context = pyudev.Context()
    monitor = pyudev.Monitor.from_netlink(context)
    monitor.filter_by("usb")

    for d in monitor:
        if d.action != "add":
            continue

        vid = d.get("ID_VENDOR_ID")
        pid = d.get("ID_MODEL_ID")

        if not is_whitelisted(vid, pid):
            block_device(vid, pid)

            pending = {
                "vendor_id": vid,
                "product_id": pid,
                "vendor": d.get("ID_VENDOR"),
                "product": d.get("ID_MODEL")
            }
            with open(PENDING, "w") as f:
                json.dump(pending, f, indent=2)
