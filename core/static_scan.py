import subprocess
import yara
import os
from pathlib import Path
from core.path_config import YARA_RULES_FILE

# Use dynamic path configuration
# Path to YARA rules file


def clamav_scan(file_path: str):
    """
    Runs ClamAV scan on a file.
    Returns detection string if malicious, else None.
    """
    try:
        result = subprocess.run(
            ["clamscan", "--no-summary", file_path],
            capture_output=True,
            text=True
        )

        if "FOUND" in result.stdout:
            return result.stdout.strip()

    except Exception as e:
        return f"ClamAV error: {e}"

    return None


def yara_scan(file_path: str):
    """
    Runs YARA scan on a file.
    Returns list of matched rule details (rule name + MITRE techniques).
    """
    if not os.path.exists(YARA_RULES_FILE):
        return []

    try:
        rules = yara.compile(filepath=str(YARA_RULES_FILE))
        matches = rules.match(file_path)
        results = []
        for m in matches:
            mitre_raw = m.meta.get("mitre") or m.meta.get("mitre_technique") or ""
            mitre = [t.strip() for t in str(mitre_raw).split(",") if t.strip()]
            results.append({
                "rule": m.rule,
                "mitre": mitre
            })
        return results

    except Exception as e:
        # Do not treat errors as detections
        try:
            import logging
            logging.getLogger(__name__).error(f"YARA scan error on {file_path}: {e}")
        except Exception:
            pass
        return []

    return []


def static_scan(file_path: str):
    """
    Full static scan: ClamAV + YARA
    Returns scan report dictionary.
    """
    clamav_result = clamav_scan(file_path)
    yara_matches = yara_scan(file_path)

    verdict = "clean"

    if clamav_result or yara_matches:
        verdict = "malicious"

    return {
        "file": file_path,
        "clamav": clamav_result,
        "yara": yara_matches,
        "verdict": verdict
    }
