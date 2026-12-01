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

import { disapproveDevice, analyseDevice } from "../services/api";
import { useState } from "react";

interface PendingDevicePanelProps {
  pending: Device[];
  onApprove: (product_id: string) => void;
  approvalStatus?: 'idle' | 'pending' | 'success' | 'error';
  approvalMessage?: string;
}

export default function PendingDevicePanel({ pending, onApprove, approvalStatus = 'idle', approvalMessage = '' }: PendingDevicePanelProps) {
  const [disapproveStatus, setDisapproveStatus] = useState<'idle' | 'pending' | 'success' | 'error'>('idle');
  const [analyseStatus, setAnalyseStatus] = useState<'idle' | 'pending' | 'success' | 'error'>('idle');

  const handleAnalyse = async (device: Device) => {
    try {
      setAnalyseStatus('pending');
      await analyseDevice({ vendor_id: device.vendor_id, product_id: device.product_id });
      setAnalyseStatus('success');
    } catch (error) {
      console.error('Error during analyse:', error);
      setAnalyseStatus('error');
    }
  };

  const handleApproveWithAnalyse = async (device: Device) => {
    try {
      await analyseDevice({ vendor_id: device.vendor_id, product_id: device.product_id });
      await onApprove(device.product_id);
    } catch (error) {
      console.error('Error during analyse and approve:', error);
    }
  };

  const handleDisapprove = async (vendorId: string, productId: string) => {
    try {
      setDisapproveStatus('pending');
      await disapproveDevice(vendorId, productId);
      setDisapproveStatus('success');
    } catch {
      setDisapproveStatus('error');
    }
  };
  return (
    <div className="bg-gray-800 p-6 rounded-lg shadow text-white">
      <h2 className="text-2xl font-bold mb-4 text-white sticky top-0 bg-gray-800 py-2 -mx-6 px-6 z-10">Pending Devices{pending.length > 2 ? ` (${pending.length})` : ''}</h2>
      {pending.length === 0 ? (
        <p className="text-gray-400">No pending devices</p>
      ) : (
        <div className="space-y-4">
          {pending.map((device) => (
            <div key={`${device.vendor_id}-${device.product_id}`} className="bg-gray-900 border border-gray-700 rounded-lg p-4 space-y-2">
              <p className="text-lg">
                <span className="font-semibold">Vendor:</span> {device.vendor}
              </p>
              <p className="text-lg">
                <span className="font-semibold">Product:</span> {device.product}
              </p>
              <p className="text-sm text-gray-400 font-mono">
                {device.vendor_id}:{device.product_id}
              </p>
              {device.notes && <p className="text-sm text-gray-300">{device.notes}</p>}
              {device.timestamp && <p className="text-xs text-gray-500">Detected at {device.timestamp}</p>}
              {device.hid_alerts?.length ? (
                <div className="text-sm text-gray-200 border border-red-800 bg-red-900/40 rounded p-2 space-y-1">
                  <p className="font-semibold text-red-200">HID Alerts</p>
                  {device.hid_alerts.map((alert, idx) => (
                    <div key={idx} className="space-y-1">
                      <p>{alert.message} ({alert.severity})</p>
                      {alert.sequence && <p className="text-xs text-gray-300">Sequence: {alert.sequence.join(', ')}</p>}
                    </div>
                  ))}
                </div>
              ) : null}
              <button
                onClick={() => handleApproveWithAnalyse(device)}
                disabled={approvalStatus === 'pending'}
                className={`mt-2 px-6 py-2 rounded-lg text-white transition-colors mr-2 ${
                  approvalStatus === 'pending'
                    ? 'bg-gray-400 cursor-not-allowed'
                    : 'bg-green-600 hover:bg-green-700'
                }`}
              >
                {approvalStatus === 'pending' ? 'Approving...' : 'Approve Device'}
              </button>
              <button
                onClick={() => handleDisapprove(device.vendor_id, device.product_id)}
                disabled={disapproveStatus === 'pending'}
                className={`mt-2 px-6 py-2 rounded-lg text-white transition-colors ${
                  disapproveStatus === 'pending'
                    ? 'bg-gray-400 cursor-not-allowed'
                    : 'bg-yellow-600 hover:bg-yellow-700'
                }`}
              >
                {disapproveStatus === 'pending' ? 'Clearing...' : 'Clear'}
              </button>
            </div>
          ))}

          {approvalMessage && (
            <div
              className={`mt-1 p-3 rounded-md text-sm ${
                approvalStatus === 'success'
                  ? 'bg-green-900 text-green-300'
                  : approvalStatus === 'error'
                  ? 'bg-red-900 text-red-300'
                  : 'bg-blue-900 text-blue-300'
              }`}
            >
              {approvalMessage}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
