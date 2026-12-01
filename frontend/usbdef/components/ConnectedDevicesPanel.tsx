'use client';

import { useState, useEffect } from 'react';

interface Device {
  vendor: string;
  product: string;
  vendor_id: string;
  product_id: string;
}

interface ConnectedDevicesPanelProps {
  devices: Device[];
}

interface SnackbarMessage {
  message: string;
  type: 'success' | 'error';
}

const isUsbStorageDevice = (device: Device): boolean => {
  const storageKeywords = ['storage', 'mass storage', 'disk', 'drive', 'usb device'];
  const deviceString = `${device.product} ${device.vendor}`.toLowerCase();
  return storageKeywords.some(keyword => deviceString.includes(keyword));
};

export default function ConnectedDevicesPanel({ devices }: ConnectedDevicesPanelProps) {
  const [showModal, setShowModal] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [snackbar, setSnackbar] = useState<SnackbarMessage | null>(null);

  const storageDevices = devices.filter(isUsbStorageDevice);

  useEffect(() => {
    if (snackbar) {
      const timer = setTimeout(() => {
        setSnackbar(null);
      }, 3000);
      return () => clearTimeout(timer);
    }
  }, [snackbar]);

  const handleAnalyzeClick = () => {
    if (storageDevices.length === 0) {
      setSnackbar({
        message: 'No USB storage devices found',
        type: 'error',
      });
      return;
    }
    setShowModal(true);
  };

  const handleDeviceSelect = async (device: Device) => {
    setIsAnalyzing(true);
    setShowModal(false);

    try {
      const response = await fetch('http://localhost:8000/analyse', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          product: device.product,
          product_id: device.product_id,
          vendor: device.vendor,
          vendor_id: device.vendor_id,
        }),
      });

      if (!response.ok) {
        throw new Error(`Analysis failed: ${response.statusText}`);
      }

      const data = await response.json();
      console.log('Analysis result:', data);
      setSnackbar({
        message: 'Analysis completed successfully',
        type: 'success',
      });
    } catch (error) {
      console.error('Analysis error:', error);
      setSnackbar({
        message: 'Analysis failed. Please try again.',
        type: 'error',
      });
    } finally {
      setIsAnalyzing(false);
    }
  };

  return (
    <div className="bg-gray-800 p-6 rounded-lg shadow">
      <div className="flex justify-between items-center mb-4 sticky top-0 bg-gray-800 py-2 -mx-6 px-6 z-10">
        <h2 className="text-2xl font-bold text-white">
          Connected USB Devices{devices.length > 2 ? ` (${devices.length})` : ''}
        </h2>
        <button
          onClick={handleAnalyzeClick}
          disabled={storageDevices.length === 0 || isAnalyzing}
          className="px-4 py-2 bg-blue-600 hover:bg-blue-700 disabled:bg-gray-600 text-white rounded-lg font-semibold transition-colors"
        >
          {isAnalyzing ? 'Analyzing...' : 'Analyze in Isolated Environment'}
        </button>
      </div>

      {devices.length > 0 ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {devices.map((d, i) => (
            <div key={i} className="p-4 bg-gray-700 rounded-lg border border-gray-600">
              <p className="font-semibold text-white">{d.vendor}</p>
              <p className="text-sm text-gray-300">{d.product}</p>
              <p className="text-xs font-mono text-gray-400 mt-2">
                {d.vendor_id}:{d.product_id}
              </p>
            </div>
          ))}
        </div>
      ) : (
        <p className="text-gray-400">No devices connected</p>
      )}

      {/* Modal */}
      {showModal && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
          <div className="bg-gray-800 rounded-lg shadow-lg p-6 max-w-md w-full mx-4">
            <h3 className="text-xl font-bold text-white mb-4">
              Select USB Storage Device to Analyze
            </h3>
            <div className="space-y-2 max-h-96 overflow-y-auto">
              {storageDevices.length > 0 ? (
                storageDevices.map((d, i) => (
                  <button
                    key={i}
                    onClick={() => handleDeviceSelect(d)}
                    disabled={isAnalyzing}
                    className="w-full p-3 bg-gray-700 hover:bg-gray-600 disabled:bg-gray-600 text-white rounded-lg text-left transition-colors border border-gray-600"
                  >
                    <p className="font-semibold">{d.vendor}</p>
                    <p className="text-sm text-gray-300">{d.product}</p>
                    <p className="text-xs font-mono text-gray-400">
                      {d.vendor_id}:{d.product_id}
                    </p>
                  </button>
                ))
              ) : (
                <p className="text-gray-400 text-center py-4">No USB storage devices found</p>
              )}
            </div>
            <button
              onClick={() => setShowModal(false)}
              disabled={isAnalyzing}
              className="w-full mt-4 px-4 py-2 bg-gray-700 hover:bg-gray-600 disabled:bg-gray-600 text-white rounded-lg font-semibold transition-colors"
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {/* Loading overlay */}
      {isAnalyzing && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
          <div className="bg-gray-800 rounded-lg shadow-lg p-8 text-center relative">
            <button
              onClick={() => setIsAnalyzing(false)}
              className="absolute top-4 right-4 text-gray-400 hover:text-white transition-colors"
            >
              <svg
                className="w-6 h-6"
                fill="none"
                stroke="currentColor"
                viewBox="0 0 24 24"
              >
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeWidth={2}
                  d="M6 18L18 6M6 6l12 12"
                />
              </svg>
            </button>
            <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-500 mx-auto mb-4"></div>
            <p className="text-white text-lg font-semibold">Analyzing device...</p>
            <p className="text-gray-400 text-sm mt-2">Please wait while the analysis completes</p>
          </div>
        </div>
      )}

      {/* Snackbar */}
      {snackbar && (
        <div
          className={`fixed bottom-4 left-4 right-4 md:left-auto md:right-4 md:max-w-md px-6 py-4 rounded-lg shadow-lg flex items-center gap-3 animate-slide-up z-50 ${
            snackbar.type === 'success'
              ? 'bg-green-600 text-white'
              : 'bg-red-600 text-white'
          }`}
        >
          {snackbar.type === 'success' ? (
            <svg
              className="w-5 h-5 flex-shrink-0"
              fill="currentColor"
              viewBox="0 0 20 20"
            >
              <path
                fillRule="evenodd"
                d="M10 18a8 8 0 100-16 8 8 0 000 16zm3.707-9.293a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z"
                clipRule="evenodd"
              />
            </svg>
          ) : (
            <svg
              className="w-5 h-5 flex-shrink-0"
              fill="currentColor"
              viewBox="0 0 20 20"
            >
              <path
                fillRule="evenodd"
                d="M10 18a8 8 0 100-16 8 8 0 000 16zM8.707 7.293a1 1 0 00-1.414 1.414L8.586 10l-1.293 1.293a1 1 0 101.414 1.414L10 11.414l1.293 1.293a1 1 0 001.414-1.414L11.414 10l1.293-1.293a1 1 0 00-1.414-1.414L10 8.586 8.707 7.293z"
                clipRule="evenodd"
              />
            </svg>
          )}
          <span className="text-sm font-medium">{snackbar.message}</span>
        </div>
      )}

      <style>{`
        @keyframes slide-up {
          from {
            opacity: 0;
            transform: translateY(10px);
          }
          to {
            opacity: 1;
            transform: translateY(0);
          }
        }
        .animate-slide-up {
          animation: slide-up 0.3s ease-out;
        }
      `}</style>
    </div>
  );
}
