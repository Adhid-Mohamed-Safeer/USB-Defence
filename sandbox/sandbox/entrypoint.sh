#!/bin/bash
echo "=============================="
echo "  USB Malware Sandbox Started"
echo "=============================="

service cron start
service auditd start

# Wait for FakeNet services
echo "[*] Waiting for fake internet..."
sleep 10

echo "[*] Starting packet capture..."
tcpdump -i eth0 -w /logs/network.pcap &
TCP_PID=$!

echo "[*] Running malware analysis..."
/run_analysis.sh

echo "[*] Stopping capture..."
kill $TCP_PID

echo "✅ Analysis Completed"
if [[ "${ANALYSIS_ONCE}" == "1" ]]; then
	exit 0
fi

sleep infinity
