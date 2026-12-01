import { Device } from "../types";
import { useState } from "react";
import { disapproveDevice, analyseDevice } from "../services/api";

interface ApprovalPanelProps {
  device: Device | null;
  onApprove: () => void;
}

export default function ApprovalPanel({ device, onApprove }: ApprovalPanelProps) {
  const [approvalStatus, setApprovalStatus] = useState<'pending' | 'approved' | 'error'>('pending');
  const [message, setMessage] = useState('');

  if (!device) return null;

  const handleApprove = async () => {
    try {
      setApprovalStatus('pending');
      setMessage('Processing approval...');
      await onApprove();
      setApprovalStatus('approved');
      setMessage('Device approved successfully!');
    } catch {
      setApprovalStatus('error');
      setMessage('Failed to approve device. Please try again.');
    }
  };

  const handleDisapprove = async () => {
    try {
      setApprovalStatus('pending');
      setMessage('Processing disapproval...');
      await disapproveDevice(device.vendor_id, device.product_id);
      setApprovalStatus('approved');
      setMessage('Device disapproved successfully!');
    } catch {
      setApprovalStatus('error');
      setMessage('Failed to disapprove device. Please try again.');
    }
  };

  const handleAnalyse = async () => {
    try {
      setApprovalStatus('pending');
      setMessage('Analysing device...');
      await analyseDevice({ vendor_id: device.vendor_id, product_id: device.product_id });
      setApprovalStatus('approved');
      setMessage('Device analysed successfully!');
    } catch {
      setApprovalStatus('error');
      setMessage('Failed to analyse device. Please try again.');
    }
  };

  return (
    <div className={`p-4 rounded-xl shadow ${
      approvalStatus === 'approved' ? 'bg-green-100' : 
      approvalStatus === 'error' ? 'bg-red-100' : 'bg-red-100'
    }`}>
      <h2 className={`text-xl font-bold ${
        approvalStatus === 'approved' ? 'text-green-700' : 
        approvalStatus === 'error' ? 'text-red-700' : 'text-red-700'
      }`}>
        {approvalStatus === 'approved' ? 'Device Approved' : 'Approval Required'}
      </h2>

      <p className="mt-2">
        {approvalStatus === 'approved' ? 'Device has been trusted:' : 'Untrusted USB Device Detected:'}
      </p>

      <p className="font-mono mt-2">
        {device.vendor_id}:{device.product_id} — {device.product}
      </p>

      {message && (
        <div className={`mt-3 p-3 rounded-lg ${
          approvalStatus === 'approved' ? 'bg-green-200 text-green-800' :
          approvalStatus === 'error' ? 'bg-red-200 text-red-800' :
          'bg-blue-200 text-blue-800'
        }`}>
          {message}
        </div>
      )}

      <div className="mt-4 flex gap-3">
        <button
          onClick={handleApprove}
          disabled={approvalStatus === 'pending'}
          className={`px-4 py-2 rounded-lg transition-colors ${
            approvalStatus === 'pending' 
              ? 'bg-gray-400 cursor-not-allowed' 
              : 'bg-green-600 hover:bg-green-700'
          } text-white`}
        >
          {approvalStatus === 'pending' ? 'Processing...' : 'Approve & Trust Device'}
        </button>
        <button
          onClick={handleAnalyse}
          disabled={approvalStatus === 'pending'}
          className={`px-4 py-2 rounded-lg transition-colors ${
            approvalStatus === 'pending' 
              ? 'bg-gray-400 cursor-not-allowed' 
              : 'bg-blue-600 hover:bg-blue-700'
          } text-white`}
        >
          {approvalStatus === 'pending' ? 'Processing...' : 'Analyse Device'}
        </button>
        <button
          onClick={handleDisapprove}
          disabled={approvalStatus === 'pending'}
          className={`px-4 py-2 rounded-lg transition-colors ${
            approvalStatus === 'pending' 
              ? 'bg-gray-400 cursor-not-allowed' 
              : 'bg-yellow-600 hover:bg-yellow-700'
          } text-white`}
        >
          {approvalStatus === 'pending' ? 'Processing...' : 'Clear'}
        </button>
        <button
          onClick={handleDisapprove}
          disabled={approvalStatus === 'pending'}
          className={`px-4 py-2 rounded-lg transition-colors ${
            approvalStatus === 'pending' 
              ? 'bg-gray-400 cursor-not-allowed' 
              : 'bg-red-600 hover:bg-red-700'
          } text-white`}
        >
          {approvalStatus === 'pending' ? 'Processing...' : 'Disapprove Device'}
        </button>
      </div>
    </div>
  );
}
