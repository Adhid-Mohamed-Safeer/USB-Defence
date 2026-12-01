#!/bin/bash
set -e

DEVICE_SUBDIR="${DEVICE_ID:-default}"
ANALYSE_ROOT="/analyse/${DEVICE_SUBDIR}"
LOG_ROOT="/logs/${DEVICE_SUBDIR}"

mkdir -p "${ANALYSE_ROOT}" "${LOG_ROOT}"

echo "[*] Analyzing USB device files from analyse volume"
echo "[*] Device: ${DEVICE_SUBDIR}"

mkdir -p "${ANALYSE_ROOT}/victim_data"

echo "[*] Listing incoming USB samples"
ls -R "${ANALYSE_ROOT}" > "${LOG_ROOT}/sample_listing.txt"

echo "[*] Monitoring filesystem changes..."
inotifywait -m -r "${ANALYSE_ROOT}" > "${LOG_ROOT}/filesystem_activity.log" 2>&1 &
INOTIFY_PID=$!

echo "[*] Executing samples"
EXEC_LOG="${LOG_ROOT}/execution.log"
ERROR_LOG="${LOG_ROOT}/execution_errors.log"
> "${EXEC_LOG}"
> "${ERROR_LOG}"

execute_sample() {
	local file="$1"
	local ext="${file##*.}"

	if [[ "${file}" == *"/victim_data/"* ]]; then
		return
	fi

	if [[ -x "${file}" && ! -d "${file}" ]]; then
		echo "[EXEC] ${file}" >> "${EXEC_LOG}"
		timeout 30s "${file}" >> "${EXEC_LOG}" 2>> "${ERROR_LOG}" || true
		return
	fi

	case "${ext,,}" in
		sh)
			echo "[EXEC] bash ${file}" >> "${EXEC_LOG}"
			timeout 30s bash "${file}" >> "${EXEC_LOG}" 2>> "${ERROR_LOG}" || true
			;;
		py)
			echo "[EXEC] python3 ${file}" >> "${EXEC_LOG}"
			timeout 30s python3 "${file}" >> "${EXEC_LOG}" 2>> "${ERROR_LOG}" || true
			;;
		*)
			:
			;;
	esac
}

find "${ANALYSE_ROOT}" -type f -maxdepth 6 -print0 | while IFS= read -r -d '' f; do
	execute_sample "${f}"
done

echo "[*] Running ransomware sample with STRACE"
if [[ -f "${ANALYSE_ROOT}/ransomware_simulator.py" ]]; then
	strace -ff -o "${LOG_ROOT}/strace.log" python3 "${ANALYSE_ROOT}/ransomware_simulator.py" || true
fi

echo "[*] Capturing system state"
ps aux > "${LOG_ROOT}/processes.txt"
netstat -tulpn > "${LOG_ROOT}/network_connections.txt"
lsof > "${LOG_ROOT}/open_files.txt"

kill $INOTIFY_PID

echo "[*] Analysis finished"

REPORT_FILE="${LOG_ROOT}/report.txt"
REPORT_JSON="${LOG_ROOT}/report.json"

encrypted_count=$(find "${ANALYSE_ROOT}/victim_data" -type f -name "*.enc" 2>/dev/null | wc -l | tr -d ' ')
note_count=$(find "${ANALYSE_ROOT}/victim_data" -type f -name "*README*" 2>/dev/null | wc -l | tr -d ' ')
fs_encrypt_events=$(grep -E "\.enc$|README" "${LOG_ROOT}/filesystem_activity.log" 2>/dev/null | wc -l | tr -d ' ')
exec_count=$(grep -c "\[EXEC\]" "${EXEC_LOG}" 2>/dev/null || true)
errors_count=$(wc -l < "${ERROR_LOG}" 2>/dev/null || echo 0)

detections=0
indicators=()

if [[ "${encrypted_count}" -gt 0 ]]; then
	detections=$((detections + 1))
	indicators+=("encrypted_files")
fi
if [[ "${note_count}" -gt 0 ]]; then
	detections=$((detections + 1))
	indicators+=("ransom_note")
fi
if [[ "${fs_encrypt_events}" -gt 0 ]]; then
	detections=$((detections + 1))
	indicators+=("filesystem_encrypt_activity")
fi

verdict="clean"
if [[ "${detections}" -gt 0 ]]; then
	verdict="suspicious"
fi

export REPORT_DEVICE_ID="${DEVICE_ID:-unknown}"
export REPORT_ANALYSE_ROOT="${ANALYSE_ROOT}"
export REPORT_EXECUTED_COUNT="${exec_count}"
export REPORT_ERRORS_COUNT="${errors_count}"
export REPORT_ENCRYPTED_FILES="${encrypted_count}"
export REPORT_RANSOM_NOTES="${note_count}"
export REPORT_FS_ENCRYPT_EVENTS="${fs_encrypt_events}"
export REPORT_DETECTIONS="${detections}"
export REPORT_VERDICT="${verdict}"
export REPORT_INDICATORS="$(IFS=,; echo "${indicators[*]}")"
export REPORT_JSON_PATH="${REPORT_JSON}"

{
	echo "device_id=${REPORT_DEVICE_ID}"
	echo "analyse_root=${REPORT_ANALYSE_ROOT}"
	echo "executed_count=${REPORT_EXECUTED_COUNT}"
	echo "errors_count=${REPORT_ERRORS_COUNT}"
	echo "encrypted_files=${REPORT_ENCRYPTED_FILES}"
	echo "ransom_notes=${REPORT_RANSOM_NOTES}"
	echo "filesystem_encrypt_events=${REPORT_FS_ENCRYPT_EVENTS}"
	echo "execution_log=${EXEC_LOG}"
	echo "errors_log=${ERROR_LOG}"
	echo "filesystem_activity=${LOG_ROOT}/filesystem_activity.log"
	echo "processes=${LOG_ROOT}/processes.txt"
	echo "network_connections=${LOG_ROOT}/network_connections.txt"
	echo "open_files=${LOG_ROOT}/open_files.txt"
} > "${REPORT_FILE}"

python3 - <<'PY'
import json
import os

indicators_raw = os.environ.get("REPORT_INDICATORS", "")
indicators = [i for i in indicators_raw.split(",") if i]

report = {
		"device_id": os.environ.get("REPORT_DEVICE_ID", "unknown"),
		"analyse_root": os.environ.get("REPORT_ANALYSE_ROOT", ""),
		"executed_count": int(os.environ.get("REPORT_EXECUTED_COUNT", "0")),
		"errors_count": int(os.environ.get("REPORT_ERRORS_COUNT", "0")),
		"encrypted_files": int(os.environ.get("REPORT_ENCRYPTED_FILES", "0")),
		"ransom_notes": int(os.environ.get("REPORT_RANSOM_NOTES", "0")),
		"filesystem_encrypt_events": int(os.environ.get("REPORT_FS_ENCRYPT_EVENTS", "0")),
		"detections": int(os.environ.get("REPORT_DETECTIONS", "0")),
		"indicators": indicators,
		"verdict": os.environ.get("REPORT_VERDICT", "clean"),
}

report_json_path = os.environ.get("REPORT_JSON_PATH", "report.json")
with open(report_json_path, "w") as f:
		json.dump(report, f, indent=2)

print(f"[✓] Report saved to {report_json_path}")
PY

# Cleanup: remove the input samples after analysis
echo "[*] Cleaning up input samples..."
rm -rf "${ANALYSE_ROOT:?}"/*
echo "[✓] Cleanup complete"
