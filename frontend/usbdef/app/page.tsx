"use client";

import { useEffect, useState } from "react";
import { fetchPendingDevices, approveDevice, fetchScanResults, fetchDevices, clearScanResult, fetchAlerts, clearAlert } from "../services/api";
import PendingDevicePanel from "../components/PendingDevicePanel";
import ScanResultsPanel from "../components/ScanResultsPanel";
import ConnectedDevicesPanel from "../components/ConnectedDevicesPanel";
import AlertPanel from "../components/AlertPanel";

interface Device {
  vendor: string;
  product: string;
  vendor_id: string;
  product_id: string;
  notes?: string;
  status?: string;
  timestamp?: string;
  hid_alerts?: Array<{
    message: string;
    severity: string;
    timestamp: string;
    type: string;
    sequence?: string[];
  }>;
}

interface ProcessTree {
  name: string;
  children?: ProcessTree[];
}

interface MitreTechnique {
  id?: string;
  name?: string;
}

interface StaticScan {
  file: string;
  clamav: string | null;
  yara: string[];
  verdict: string;
}

interface ScanResult {
  date: string;
  time: string;
  title: string;
  details: string;
  device?: Device;
  static_scan?: StaticScan[];
  process_tree: ProcessTree;
  mitre: (string | MitreTechnique)[];
}

interface Alert {
  type: string;
  severity: string;
  message: string;
  timestamp: string;
  device?: Device;
}

export default function Home() {
  const [pendingDevices, setPendingDevices] = useState<Device[]>([]);
  const [scans, setScans] = useState<ScanResult[]>([]);
  const [devices, setDevices] = useState<Device[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [approvalStatus, setApprovalStatus] = useState<'idle' | 'pending' | 'success' | 'error'>('idle');
  const [approvalMessage, setApprovalMessage] = useState('');

  async function loadData() {
    const pendingData = await fetchPendingDevices();
    const scanData = await fetchScanResults();
    const devicesData = await fetchDevices();
    const alertsData = await fetchAlerts();

    
    setPendingDevices(Array.isArray(pendingData) ? pendingData : []);
    setScans(Array.isArray(scanData) ? scanData : scanData ? [scanData] : []);
    setDevices(Array.isArray(devicesData) ? devicesData : []);
    setAlerts(
      Array.isArray(alertsData)
        ? alertsData
        : Array.isArray(alertsData?.alerts)
        ? alertsData.alerts
        : []
    );
    setLoading(false);
  }

  useEffect(() => {
    (async () => {
      await loadData();
    })();
    const interval = setInterval(loadData, 2000);
    return () => clearInterval(interval);
  }, []);

  async function handleApprove(product_id: string) {
    try {
      setApprovalStatus('pending');
      setApprovalMessage('Approving device...');
      await approveDevice(product_id);
      setApprovalStatus('idle');
      setApprovalMessage('');
      await loadData();
    } catch {
      setApprovalStatus('error');
      setApprovalMessage('Failed to approve device. Please try again.');
    }
  }

  async function handleClearScan(product_id: string, date: string, time: string) {
    const response = await clearScanResult(product_id, date, time);
    await loadData();
    return response;
  }

  async function handleClearAlert(product_id: string, timestamp: string) {
    await clearAlert(product_id, timestamp);
    await loadData();
  }

  if (loading) return <p className="p-10 text-white">Loading...</p>;

  return (
    <div className="p-8 bg-gray-900">
      <h1 className="text-4xl font-bold text-white mb-8 sticky top-0 bg-gray-900 py-2 z-20">
         USB Defense System
      </h1>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-2">
        {/* Column 1 */}
        <div className="flex flex-col gap-2">
          <div className="overflow-y-auto max-h-[420px] pr-2 space-y-4">
            <AlertPanel alerts={alerts} onClear={handleClearAlert} />
            
          </div>
          <div className="overflow-y-auto max-h-[900px] min-h-[900px] pr-2">
            <ScanResultsPanel scans={scans} onClear={handleClearScan} />
          </div>
        </div>

        {/* Column 2 */}
          <div className="grid grid-cols-1 lg:grid-cols-1  grid-row-2 lg:grid-row-2 gap-2">
          <div className="overflow-y-auto max-h-[420px] pr-2 space-y-4">
           <PendingDevicePanel
              pending={pendingDevices}
              onApprove={handleApprove}
              approvalStatus={approvalStatus}
              approvalMessage={approvalMessage}
            />
          </div>
         
          <div className="overflow-y-auto max-h-[900px] min-h-[900px] pr-2">
          <ConnectedDevicesPanel devices={devices} />
        </div>
        </div>
        
      </div>

    </div>
  );
}
