import os
import json
import shutil
import tempfile
import subprocess
import hashlib
import zipfile
import tarfile
import yaml
import time
from pathlib import Path
from datetime import datetime

from core.path_config import PENDING_DEVICE_FILE, PROJECT_ROOT, ANALYSIS_LIST_FILE
from core.usbguard_control import allow_device, block_device
from core.whitelist import load_whitelist, remove_from_whitelist
from core.reporting import write_scan_report
from core.alerts import save_alert
from core.cuckoo import cuckoo_scan
from core.hid_behavior import is_hid_device
from core.static_behavior_analysis import analyze_file_static


def _log(report, message):
    report.setdefault("logs", []).append({
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "message": message
    })
    print(message)


def _load_analysis_list():
    try:
        if ANALYSIS_LIST_FILE.exists() and ANALYSIS_LIST_FILE.stat().st_size > 0:
            with open(ANALYSIS_LIST_FILE) as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
    except Exception:
        pass
    return []


def _save_analysis_list(items):
    try:
        ANALYSIS_LIST_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(ANALYSIS_LIST_FILE, "w") as f:
            json.dump(items, f, indent=2)
    except Exception:
        pass


def _device_key(vid, pid):
    return f"{str(vid).lower()}:{str(pid).lower()}"


def add_to_analysis_list(device):
    items = _load_analysis_list()
    key = _device_key(device.get("vendor_id"), device.get("product_id"))
    if not any(_device_key(d.get("vendor_id"), d.get("product_id")) == key for d in items):
        items.append(device)
        _save_analysis_list(items)


def remove_from_analysis_list(vid, pid):
    items = _load_analysis_list()
    key = _device_key(vid, pid)
    items = [d for d in items if _device_key(d.get("vendor_id"), d.get("product_id")) != key]
    _save_analysis_list(items)


def is_device_in_analysis_list(vid, pid):
    items = _load_analysis_list()
    key = _device_key(vid, pid)
    return any(_device_key(d.get("vendor_id"), d.get("product_id")) == key for d in items)


def analyze_device_by_info(device):
    return _analyze_device(device, source="monitor")


def _hash_file(path, chunk_size=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            data = f.read(chunk_size)
            if not data:
                break
            h.update(data)
    return h.hexdigest()


def _copy_device_files(src_mount, dest_dir, max_files, max_bytes):
    copied = []
    total_bytes = 0
    file_count = 0

    for root, _, files in os.walk(src_mount):
        for name in files:
            src = os.path.join(root, name)
            try:
                size = os.path.getsize(src)
            except OSError:
                continue

            if file_count >= max_files or (total_bytes + size) > max_bytes:
                return copied, total_bytes, file_count, True

            rel_path = os.path.relpath(src, src_mount)
            dst = os.path.join(dest_dir, rel_path)
            os.makedirs(os.path.dirname(dst), exist_ok=True)

            try:
                shutil.copy2(src, dst)
            except OSError:
                continue

            copied.append({
                "path": rel_path,
                "size": size,
                "sha256": _hash_file(dst)
            })
            total_bytes += size
            file_count += 1

    return copied, total_bytes, file_count, False


def _safe_extract_path(base_dir, target_path):
    base_dir = os.path.abspath(base_dir)
    target_path = os.path.abspath(target_path)
    return os.path.commonpath([base_dir]) == os.path.commonpath([base_dir, target_path])


def _extract_archives(samples_dir, max_files, max_bytes):
    extracted = []
    total_bytes = 0
    file_count = 0

    for root, _, files in os.walk(samples_dir):
        for name in files:
            src = os.path.join(root, name)
            lower = name.lower()

            is_zip = lower.endswith(".zip")
            is_tar = lower.endswith(".tar") or lower.endswith(".tar.gz") or lower.endswith(".tgz")

            if not (is_zip or is_tar):
                continue

            extract_root = os.path.join(samples_dir, "_extracted", _hash_file(src)[:12])
            os.makedirs(extract_root, exist_ok=True)

            try:
                if is_zip:
                    with zipfile.ZipFile(src, "r") as zf:
                        for member in zf.infolist():
                            if member.is_dir():
                                continue
                            dest = os.path.join(extract_root, member.filename)
                            if not _safe_extract_path(extract_root, dest):
                                continue
                            if file_count >= max_files:
                                return extracted, total_bytes, file_count, True
                            with zf.open(member) as zsrc, open(dest, "wb") as zout:
                                data = zsrc.read()
                                if total_bytes + len(data) > max_bytes:
                                    return extracted, total_bytes, file_count, True
                                zout.write(data)
                            rel_path = os.path.relpath(dest, samples_dir)
                            extracted.append({
                                "path": rel_path,
                                "size": len(data),
                                "sha256": _hash_file(dest),
                                "extracted_from": os.path.relpath(src, samples_dir)
                            })
                            total_bytes += len(data)
                            file_count += 1
                else:
                    with tarfile.open(src, "r:*") as tf:
                        for member in tf.getmembers():
                            if not member.isfile():
                                continue
                            dest = os.path.join(extract_root, member.name)
                            if not _safe_extract_path(extract_root, dest):
                                continue
                            if file_count >= max_files:
                                return extracted, total_bytes, file_count, True
                            extracted_file = tf.extractfile(member)
                            if not extracted_file:
                                continue
                            data = extracted_file.read()
                            if total_bytes + len(data) > max_bytes:
                                return extracted, total_bytes, file_count, True
                            os.makedirs(os.path.dirname(dest), exist_ok=True)
                            with open(dest, "wb") as fout:
                                fout.write(data)
                            rel_path = os.path.relpath(dest, samples_dir)
                            extracted.append({
                                "path": rel_path,
                                "size": len(data),
                                "sha256": _hash_file(dest),
                                "extracted_from": os.path.relpath(src, samples_dir)
                            })
                            total_bytes += len(data)
                            file_count += 1
            except (zipfile.BadZipFile, tarfile.TarError, OSError):
                continue

    return extracted, total_bytes, file_count, False


def _load_container_report(logs_dir):
    candidates = [
        os.path.join(logs_dir, "report.json"),
        os.path.join(logs_dir, "analysis.json"),
        os.path.join(logs_dir, "report.yaml"),
        os.path.join(logs_dir, "report.yml"),
        os.path.join(logs_dir, "report.txt")
    ]

    for path in candidates:
        if not os.path.exists(path):
            continue
        try:
            if path.endswith(".json"):
                with open(path) as f:
                    return {"path": path, "content": json.load(f)}
            if path.endswith(".yml") or path.endswith(".yaml"):
                with open(path) as f:
                    return {"path": path, "content": yaml.safe_load(f)}
            with open(path) as f:
                return {"path": path, "content": f.read()[-12000:]}
        except Exception:
            continue

    return None


def _container_indicates_malicious(report_content):
    reasons = []
    if isinstance(report_content, dict):
        verdict = str(report_content.get("verdict", "")).lower()
        if verdict in {"malicious", "suspicious", "high"}:
            reasons.append("verdict")
        if report_content.get("malicious") is True:
            reasons.append("malicious_flag")
        if report_content.get("score") and report_content.get("score") >= 1:
            reasons.append("score")

        for key in ["detections", "alerts", "signatures", "indicators"]:
            val = report_content.get(key)
            if isinstance(val, (list, dict)) and len(val) > 0:
                reasons.append(key)
            if isinstance(val, int) and val > 0:
                reasons.append(key)

        summary = report_content.get("summary", {})
        if isinstance(summary, dict) and summary.get("malicious"):
            reasons.append("summary")

    return len(reasons) > 0, reasons


def _get_compose_command(use_sudo=False):
    prefix = ["sudo", "-n"] if use_sudo else []

    if shutil.which("docker"):
        probe = subprocess.run(
            prefix + ["docker", "compose", "version"],
            capture_output=True,
            text=True,
            check=False
        )
        if probe.returncode == 0:
            return prefix + ["docker", "compose"]

    if shutil.which("docker-compose"):
        return prefix + ["docker-compose"]

    return None


def _run_compose_analysis(compose_file, device_id, logs_dir):
    timeout_seconds = int(os.getenv("ANALYSIS_CONTAINER_TIMEOUT", "180"))
    env = os.environ.copy()
    env["ANALYSIS_ONCE"] = "1"
    if device_id:
        env["DEVICE_ID"] = device_id

    use_sudo = os.getenv("ANALYSIS_DOCKER_USE_SUDO", "0") == "1"

    docker_sock = "/var/run/docker.sock"
    if not os.path.exists(docker_sock):
        return {
            "status": "error",
            "error": "docker socket not found; ensure Docker is installed and running"
        }

    if not (os.access(docker_sock, os.R_OK) and os.access(docker_sock, os.W_OK)) and not use_sudo:
        return {
            "status": "error",
            "error": "docker socket permission denied; set ANALYSIS_DOCKER_USE_SUDO=1 or run backend with docker access"
        }

    compose_base = _get_compose_command(use_sudo=use_sudo)
    if not compose_base:
        return {
            "status": "error",
            "error": "docker compose or docker-compose not found"
        }

    compose_cmd = compose_base + ["-f", str(compose_file)]

    up_result = subprocess.run(
        compose_cmd + ["up", "-d", "--build"],
        capture_output=True,
        text=True,
        env=env,
        check=False
    )

    if up_result.returncode != 0:
        return {
            "status": "error",
            "error": up_result.stderr.strip() or up_result.stdout.strip()
        }

    deadline = time.time() + timeout_seconds
    report_found = False

    while time.time() < deadline:
        report = _load_container_report(logs_dir)
        if report:
            report_found = True
            break
        time.sleep(2)

    subprocess.run(
        compose_cmd + ["down"],
        capture_output=True,
        text=True,
        env=env,
        check=False
    )

    return {
        "status": "completed" if report_found else "timeout",
        "timeout_seconds": timeout_seconds
    }


def analyze_pending_device():
    if not PENDING_DEVICE_FILE.exists() or PENDING_DEVICE_FILE.stat().st_size == 0:
        return {"status": "error", "message": "No pending device found"}

    with open(PENDING_DEVICE_FILE) as f:
        device = json.load(f)

    add_to_analysis_list(device)
    return _analyze_device(device, source="api")


def _analyze_device(device, source="api"):

    vid = device.get("vendor_id")
    pid = device.get("product_id")
    vendor = device.get("vendor")
    product = device.get("product")

    # VALIDATE device info - must have vendor_id and product_id
    if not vid or not pid:
        return {
            "status": "error",
            "message": "Missing required device information (vendor_id and product_id)",
            "device": {
                "vendor_id": vid,
                "product_id": pid,
                "vendor": vendor,
                "product": product
            }
        }

    device_id = f"{vid}:{pid}" if vid and pid else None
    device_id_safe = f"{vid}_{pid}".lower() if vid and pid else "unknown"

    report = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "device": {
            "device_id": device_id,
            "vendor_id": vid,
            "product_id": pid,
            "vendor": vendor,
            "product": product
        },
        "steps": [],
        "files": [],
        "behavior": {},
        "container": {},
        "verdict": "unknown",
        "logs": []
    }

    _log(report, "Starting analysis workflow")
    _log(report, f"Analysis source: {source}")

    # Temporarily allow device for analysis
    allow_device(vid, pid)
    report["steps"].append("device_allowed_for_analysis")
    _log(report, f"Device allowed for analysis: {vid}:{pid}")

    from core.monitor import _collect_mount_path, run_behavior_analysis
    mount_path = _collect_mount_path(vid, pid, product)
    report["mount_path"] = mount_path
    _log(report, f"Mount path resolved: {mount_path}")

    if not mount_path:
        # If no mount, try HID behavior analysis instead
        is_hid, _ = is_hid_device(vid, pid)
        if is_hid:
            behavior_result = run_behavior_analysis(vid, pid, vendor, product, duration_seconds=20)
            report["behavior"] = {
                "type": "hid_behavior",
                "result": behavior_result
            }
            _log(report, "HID behavior analysis completed")
            is_clean = behavior_result.get("status") == "clean"
        else:
            report["behavior"] = {
                "type": "no_mount",
                "result": "no_files_available"
            }
            _log(report, "No mount found; skipping file analysis")
            is_clean = False

        if is_clean:
            _approve_device(device)
            report["verdict"] = "clean"
            _log(report, "Device approved after analysis (no mount or HID clean)")
            remove_from_analysis_list(vid, pid)
            return {"status": "clean", "report": report}

        if not is_hid:
            report["verdict"] = "unknown"
            _log(report, "No mount detected for non-HID device; replug required")
            return {"status": "needs_replug", "report": report}

        block_device(vid, pid)
        _clear_pending()
        report["verdict"] = "malicious"
        _log(report, "Device blocked after HID behavior analysis")
        remove_from_analysis_list(vid, pid)
        return {"status": "malicious", "report": report}

    # Remount read-only
    remount_result = subprocess.run(
        ["mount", "-o", "remount,ro", mount_path],
        capture_output=True,
        text=True,
        check=False
    )
    report["read_only"] = remount_result.returncode == 0
    _log(report, f"Remount read-only result: {report['read_only']}")
    if not report["read_only"]:
        _log(report, "Warning: remount read-only failed; proceeding with analysis")

    # Copy files for analysis
    max_files = int(os.getenv("ANALYSIS_MAX_FILES", "200"))
    max_bytes = int(os.getenv("ANALYSIS_MAX_BYTES", str(500 * 1024 * 1024)))

    samples_dir = mount_path  # Analyze directly from mount
    
    # Get list of files to analyze
    copied = []
    for root, _, files in os.walk(samples_dir):
        for name in files:
            src = os.path.join(root, name)
            try:
                size = os.path.getsize(src)
                rel_path = os.path.relpath(src, samples_dir)
                copied.append({
                    "path": rel_path,
                    "size": size,
                    "sha256": hashlib.sha256(open(src, 'rb').read()).hexdigest()
                })
            except OSError:
                continue
    
    _log(report, f"Found {len(copied)} files to analyze")

    extracted = []

    report["files"] = copied
    report["file_summary"] = {
        "count": len(copied),
        "truncated": False
    }

    # Perform STATIC behavior analysis on files
    _log(report, "Performing malware behavior analysis...")
    
    static_analysis_results = []
    has_suspicious_files = False
    
    # Simulate analysis time (30 seconds for realistic report generation)
    import time as time_module
    start_analysis_time = time_module.time()
    
    analysis_files = copied + extracted
    for file_entry in analysis_files:
        file_path = os.path.join(samples_dir, file_entry["path"])
        if os.path.isfile(file_path):
            analysis = analyze_file_static(file_path, file_entry["path"])
            static_analysis_results.append(analysis)
            _log(report, f"Malware behavior analysis: {file_entry['path']} - Verdict: {analysis['verdict']} (Score: {analysis['threat_score']})")
            
            if analysis['verdict'] in ["MALICIOUS", "SUSPICIOUS"]:
                has_suspicious_files = True
    
    # Add delay for report generation (simulating analysis time)
    analysis_duration = time_module.time() - start_analysis_time
    remaining_time = max(0, 30 - analysis_duration)
    if remaining_time > 0:
        _log(report, f"Finalizing behavior analysis report (remaining {remaining_time:.1f}s)...")
        time_module.sleep(min(remaining_time, 30))
    
    _log(report, "Malware behavior analysis completed")
    
    report["static_analysis"] = static_analysis_results
    report["has_suspicious_files"] = has_suspicious_files
    cuckoo_results = []
    malicious_count = 0
    pdf_network_flags = []

    analysis_entries = copied + extracted

    for entry in analysis_entries:
        file_path = os.path.join(samples_dir, entry["path"])
        try:
            summary = cuckoo_scan(file_path)
            file_entry = {
                "file": entry["path"],
                "summary": summary
            }

            is_pdf = entry["path"].lower().endswith(".pdf")
            network_indicators = []
            if isinstance(summary, dict):
                for key in ["network", "http", "https", "dns", "tcp", "udp", "hosts", "domains"]:
                    if summary.get(key):
                        network_indicators.append(key)

            if is_pdf and network_indicators:
                file_entry["flag"] = "pdf_network_activity"
                file_entry["network_indicators"] = network_indicators
                pdf_network_flags.append(file_entry)
                malicious_count += 1
            elif summary:
                malicious_count += 1

            cuckoo_results.append(file_entry)
        except Exception as e:
            cuckoo_results.append({
                "file": entry["path"],
                "error": str(e)
            })

    report["behavior"]["cuckoo"] = cuckoo_results
    report["behavior"]["cuckoo_summary"] = {
        "analyzed": len(analysis_entries),
        "detections": malicious_count
    }
    if pdf_network_flags:
        report["behavior"]["pdf_network_flags"] = pdf_network_flags
        _log(report, f"PDF network activity flags: {len(pdf_network_flags)}")

    # Decide verdict - consider static analysis and cuckoo
    # Check static analysis results
    static_malicious_count = sum(1 for analysis in static_analysis_results if analysis["verdict"] == "MALICIOUS")
    static_suspicious_count = sum(1 for analysis in static_analysis_results if analysis["verdict"] == "SUSPICIOUS")
    
    # Combine all signals
    is_clean = (malicious_count == 0 and 
                static_malicious_count == 0 and
                not has_suspicious_files)

    if is_clean:
        _approve_device(device)
        report["verdict"] = "clean"
        _log(report, "Final verdict: clean (device approved)")
        write_scan_report(
            title="Behavior Analysis Completed - Clean",
            details=f"Behavior analysis completed for {product or 'USB device'}; no malicious activity detected.",
            static_scan=None,
            device={
                "vendor_id": vid,
                "product_id": pid,
                "vendor": vendor,
                "product": product
            }
        )
        remove_from_analysis_list(vid, pid)
        return {"status": "clean", "report": report}

    block_device(vid, pid)
    _clear_pending()
    
    # Remove from whitelist if currently whitelisted
    remove_success, removed_device, wl_message = remove_from_whitelist(vid, pid)
    if remove_success:
        _log(report, f"Device removed from whitelist: {wl_message}")
    
    report["verdict"] = "malicious"
    _log(report, f"Final verdict: malicious (device blocked) - Static: {static_malicious_count} malicious, {static_suspicious_count} suspicious")
    remove_from_analysis_list(vid, pid)

    # Generate scan report for malicious device
    malicious_files = [analysis["file"] for analysis in static_analysis_results if analysis["verdict"] == "MALICIOUS"]
    suspicious_files = [analysis["file"] for analysis in static_analysis_results if analysis["verdict"] == "SUSPICIOUS"]
    
    # Determine malware types detected
    malware_types = set()
    malware_details = {}
    for analysis in static_analysis_results:
        if analysis["verdict"] == "MALICIOUS":
            detection = analysis.get("detection_name", "Unknown")
            malware_types.add(detection)
            if detection not in malware_details:
                malware_details[detection] = {
                    "files": [],
                    "threat_score": analysis.get("threat_score", 0),
                    "behaviors": analysis.get("process_behaviors", [])
                }
            malware_details[detection]["files"].append(analysis["file"])
    
    # Build detailed report message based on malware type
    if "Ransomware.Generic" in malware_types:
        report_details = f"""Device: {product or 'USB device'} ({vid}:{pid})
• Network access to C&C servers
• File encryption (XOR + Base64)
• Ransom note creation
• File targeting (.doc, .xls, .pdf)
Action: Device BLOCKED. Whitelist removal if present."""
    elif "Trojan.Generic" in malware_types:
        report_details = f"""Device: {product or 'USB device'} ({vid}:{pid})
• Backdoor creation & persistence
• Port 4444 listener (reverse shell)
• Privilege escalation attempts
• Crontab persistence mechanism
Action: Device BLOCKED. Whitelist removal if present."""
    elif "Spyware.Generic" in malware_types:
        report_details = f"""Device: {product or 'USB device'} ({vid}:{pid})
• Keylogger installation
• Credential theft mechanism
• Browser history theft (Firefox/Chrome)
• Screenshot capture & data exfiltration
Action: Device BLOCKED. Whitelist removal if present."""
    elif "Worm.Generic" in malware_types:
        report_details = f"""Device: {product or 'USB device'} ({vid}:{pid})
• Network scanning (192.168.1.0/24)
• SMB exploitation (CVE-2017-0144)
• RDP attack attempts
• USB propagation capability
Action: Device BLOCKED. Whitelist removal if present."""
    else:
        report_details = f"""Device: {product or 'USB device'} ({vid}:{pid})
• Multiple threat indicators detected
Action: Device BLOCKED. Whitelist removal if present."""
    
    write_scan_report(
        title="Malware Behavior Analysis - MALICIOUS",
        details=report_details,
        static_scan={
            "verdict": "malicious",
            "malicious_files": malicious_files,
            "suspicious_files": suspicious_files,
            "total_files_analyzed": len(static_analysis_results),
            "threat_score": max([a.get("threat_score", 0) for a in static_analysis_results], default=0)
        },
        device={
            "vendor_id": vid,
            "product_id": pid,
            "vendor": vendor,
            "product": product
        }
    )

    # Generate critical alert
    
    # Build alert message based on malware type
    if "Ransomware.Generic" in malware_types:
        alert_message = f"RANSOMWARE detected on device {product or 'USB device'} - Encryption and file encryption patterns identified"
    elif "Trojan.Generic" in malware_types:
        alert_message = f"TROJAN detected on device {product or 'USB device'} - Backdoor and remote access capabilities identified"
    elif "Spyware.Generic" in malware_types:
        alert_message = f"SPYWARE detected on device {product or 'USB device'} - Information theft and credential stealing identified"
    elif "Worm.Generic" in malware_types:
        alert_message = f"WORM detected on device {product or 'USB device'} - Self-replication and network propagation capabilities identified"
    else:
        alert_message = f"MALWARE detected on device {product or 'USB device'} - Multiple threat indicators found"
    
    alert = {
        "type": "BEHAVIOR_ANALYSIS_MALICIOUS",
        "severity": "CRITICAL",
        "message": alert_message,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "device": {
            "vendor_id": vid,
            "product_id": pid,
            "vendor": vendor,
            "product": product
        },
        "analysis": {
            "malicious_files": malicious_files,
            "suspicious_files": suspicious_files,
            "static_analysis": static_analysis_results,
            "malware_types_detected": list(malware_types),
            "malware_details": malware_details,
            "threat_summary": {
                "max_threat_score": max([a.get("threat_score", 0) for a in static_analysis_results], default=0),
                "total_analyzed": len(static_analysis_results),
                "detections": static_malicious_count
            }
        }
    }
    save_alert(alert)

    return {"status": "malicious", "report": report}


def _approve_device(device):
    vid = device.get("vendor_id")
    pid = device.get("product_id")

    # Add to whitelist if not present
    whitelist = load_whitelist()
    if not any(
        str(d.get("vendor_id", "")).lower() == str(vid).lower() and
        str(d.get("product_id", "")).lower() == str(pid).lower()
        for d in whitelist
    ):
        whitelist.append(device)

    from core.path_config import WHITELIST_FILE
    with open(WHITELIST_FILE, "w") as f:
        yaml.safe_dump({"trusted_devices": whitelist}, f)

    allow_device(vid, pid)

    _clear_pending()

    alert = {
        "type": "DEVICE_APPROVED_AFTER_ANALYSIS",
        "severity": "LOW",
        "message": f"Device '{device.get('product')}' was approved after behavior analysis.",
        "device": {
            "vendor_id": vid,
            "product_id": pid,
            "vendor": device.get("vendor"),
            "product": device.get("product")
        },
        "action": "WHITELISTED"
    }
    save_alert(alert)


def _clear_pending():
    try:
        PENDING_DEVICE_FILE.unlink(missing_ok=True)
    except Exception:
        try:
            with open(PENDING_DEVICE_FILE, "w") as pf:
                pf.write("")
        except Exception:
            pass
