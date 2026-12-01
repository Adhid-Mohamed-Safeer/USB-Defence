import pyudev
import yaml
import os

WHITELIST_FILE = "data/trusted_devices.yml"


def get_all_connected_usb_devices():
    """
    Returns all currently connected USB devices (VID, PID, Name).
    """
    context = pyudev.Context()
    devices = []

    for dev in context.list_devices(subsystem="usb", DEVTYPE="usb_device"):
        vid = dev.get("ID_VENDOR_ID")
        pid = dev.get("ID_MODEL_ID")

        if not vid or not pid:
            continue

        devices.append({
            "name": f"{dev.get('ID_VENDOR', 'Unknown')} {dev.get('ID_MODEL', 'Unknown')}",
            "vendor_id": vid,
            "product_id": pid
        })

    return devices


def load_existing_whitelist():
    """
    Loads existing trusted devices from YAML if present.
    """
    if not os.path.exists(WHITELIST_FILE):
        return []

    with open(WHITELIST_FILE, "r") as f:
        data = yaml.safe_load(f) or {}

    return data.get("trusted_devices", [])


def whitelist_all_devices():
    """
    Adds all connected USB devices into trusted_devices.yml
    without duplicates.
    """

    # Get current connected devices
    current_devices = get_all_connected_usb_devices()

    if not current_devices:
        print("❌ No USB devices detected.")
        return

    # Load existing trusted devices
    trusted_devices = load_existing_whitelist()

    # Create a set of already trusted VID:PID pairs
    existing_ids = {
        f"{d['vendor_id']}:{d['product_id']}"
        for d in trusted_devices
    }

    added_count = 0

    # Add only new devices
    for dev in current_devices:
        dev_id = f"{dev['vendor_id']}:{dev['product_id']}"

        if dev_id not in existing_ids:
            trusted_devices.append(dev)
            existing_ids.add(dev_id)
            added_count += 1

    # Save back to YAML
    os.makedirs(os.path.dirname(WHITELIST_FILE), exist_ok=True)

    with open(WHITELIST_FILE, "w") as f:
        yaml.safe_dump({"trusted_devices": trusted_devices}, f)

    print("\n✅ Whitelist Updated Successfully!\n")

    if added_count == 0:
        print("⚠️ No new devices added (all already trusted).")
    else:
        print(f"✔ Added {added_count} new trusted devices:\n")

        for d in current_devices:
            print(f"✔ Trusted: {d['name']} ({d['vendor_id']}:{d['product_id']})")


if __name__ == "__main__":
    whitelist_all_devices()
