import { useMemo, useState } from "react";

interface Device {
  vendor_id: string;
  product_id: string;
  vendor?: string;
  product?: string;
}

export interface Alert {
  type: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | string;
  message: string;
  timestamp: string;
  device?: Device;
}

interface AlertPanelProps {
  alerts: Alert[];
  onClear: (product_id: string, timestamp: string) => Promise<void>;
}

function formatTimestamp(ts: string) {
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) return ts;
  return date.toLocaleString("en-IN", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
  });
}

function severityColor(severity: string) {
  switch (severity) {
    case "CRITICAL":
      return "bg-red-900 text-red-200 border-red-600";
    case "HIGH":
      return "bg-orange-900 text-orange-200 border-orange-600";
    case "MEDIUM":
      return "bg-yellow-900 text-yellow-200 border-yellow-600";
    case "LOW":
      return "bg-green-900 text-green-200 border-green-600";
    default:
      return "bg-gray-800 text-gray-200 border-gray-600";
  }
}

function severityTextColor(severity: string) {
  switch (severity) {
    case "CRITICAL":
      return "text-red-300";
    case "HIGH":
      return "text-orange-300";
    case "MEDIUM":
      return "text-yellow-300";
    case "LOW":
      return "text-green-300";
    default:
      return "text-gray-200";
  }
}

function truncateText(text?: string, maxLength = 120) {
  if (!text) return "";
  if (text.length <= maxLength) return text;
  return `${text.slice(0, maxLength).trim()}...`;
}

export default function AlertPanel({ alerts, onClear }: AlertPanelProps) {
  const [openIndex, setOpenIndex] = useState<number | null>(null);
  const [selectedSeverity, setSelectedSeverity] = useState<string>("ALL");

  const filteredAlerts = useMemo(() => {
    if (selectedSeverity === "ALL") return alerts;
    return alerts.filter((alert) => alert.severity === selectedSeverity);
  }, [alerts, selectedSeverity]);

  const ordered = useMemo(() => {
    return [...filteredAlerts].sort(
      (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()
    );
  }, [filteredAlerts]);
  const openAlert = openIndex !== null ? ordered[openIndex] : null;

  const handleClearAll = async () => {
    for (const alert of ordered) {
      await onClear(alert.device?.product_id || "", alert.timestamp);
    }
  };

  return (
    <div className="bg-gray-800 p-6 rounded-lg shadow text-white">
      <div className="sticky top-0 bg-gray-800 py-2 -mx-6 px-6 z-10 mb-4">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-2xl font-bold text-white">Alerts{ordered.length > 2 ? ` (${ordered.length})` : ''}</h2>
          {ordered.length > 0 && (
            <button
              onClick={handleClearAll}
              className="text-xs px-3 py-1 rounded bg-red-600 hover:bg-red-700 text-white transition-colors"
            >
              Clear All
            </button>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {[
            "ALL",
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW",
          ].map((level) => (
            <button
              key={level}
              onClick={() => setSelectedSeverity(level)}
              className={`text-xs px-3 py-1 rounded border transition-colors ${
                selectedSeverity === level
                  ? "bg-blue-900 text-blue-100 border-blue-700"
                  : "bg-gray-900 text-gray-300 border-gray-700 hover:border-gray-600"
              }`}
            >
              {level}
            </button>
          ))}
        </div>
      </div>
      
      {ordered.length === 0 ? (
        <p className="text-gray-400">No active alerts</p>
      ) : (
        <div className="space-y-4">
          {ordered.map((alert, idx) => (
            <div key={`${alert.timestamp}-${idx}`} className="relative rounded-md p-3 bg-gray-900 border border-gray-700">
              <div className="flex flex-wrap items-center gap-2 mb-1">
                <span className={`text-xs font-semibold uppercase tracking-wide ${severityTextColor(alert.severity)}`}>{alert.type}</span>
              </div>
              <p className="text-sm font-semibold mb-1 text-white">{truncateText(alert.message, 120)}</p>
              <p className="text-xs text-gray-300 mb-2">{formatTimestamp(alert.timestamp)} (IST)</p>

              <div className="flex items-center justify-between gap-2">
                <button
                  onClick={() => onClear(alert.device?.product_id || "", alert.timestamp)}
                  className="text-xs px-2 py-1 rounded bg-red-600 hover:bg-red-700 text-white transition-colors"
                  aria-label="Clear alert"
                >
                  Clear
                </button>
                <button
                  onClick={() => setOpenIndex(idx)}
                  className="text-blue-300 hover:text-blue-200 p-2 "
                  aria-label="View details"
                >
                  <svg
                    xmlns="http://www.w3.org/2000/svg"
                    viewBox="0 0 20 20"
                    fill="currentColor"
                    className="h-4 w-4"
                    aria-hidden="true"
                  >
                    <path d="M10 3.5c-4.2 0-7.6 2.6-8.9 6.3a1.02 1.02 0 000 .4C2.4 13.9 5.8 16.5 10 16.5s7.6-2.6 8.9-6.3a1.02 1.02 0 000-.4C17.6 6.1 14.2 3.5 10 3.5zm0 11a4.5 4.5 0 110-9 4.5 4.5 0 010 9zm0-7a2.5 2.5 0 100 5 2.5 2.5 0 000-5z" />
                  </svg>
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      {openAlert && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="bg-gray-900 border border-gray-700 rounded-lg w-full max-w-2xl max-h-[90vh] overflow-y-auto p-6">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-xl font-semibold text-white">Alert Details</h3>
              <button
                onClick={() => setOpenIndex(null)}
                className="text-sm text-gray-300 hover:text-white px-3 py-2 "
              >
                <span className="inline-flex items-center gap-2">
                  <svg
                    xmlns="http://www.w3.org/2000/svg"
                    viewBox="0 0 20 20"
                    fill="currentColor"
                    className="h-4 w-4"
                    aria-hidden="true"
                  >
                    <path
                      fillRule="evenodd"
                      d="M4.293 4.293a1 1 0 011.414 0L10 8.586l4.293-4.293a1 1 0 111.414 1.414L11.414 10l4.293 4.293a1 1 0 01-1.414 1.414L10 11.414l-4.293 4.293a1 1 0 01-1.414-1.414L8.586 10 4.293 5.707a1 1 0 010-1.414z"
                      clipRule="evenodd"
                    />
                  </svg>
                  
                </span>
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2 mb-3">
              <span className={`text-sm font-semibold uppercase tracking-wide ${severityTextColor(openAlert.severity)}`}>{openAlert.type}</span>
            </div>
            <p className="text-lg font-semibold mb-1 text-white">{openAlert.message}</p>
            <p className="text-sm text-gray-300 mb-4">{formatTimestamp(openAlert.timestamp)} (IST)</p>

            {openAlert.device && (
              <div className="space-y-1 text-sm text-gray-200 mb-4">
                <p>
                  <span className="font-semibold">Vendor:</span> {openAlert.device.vendor || "Unknown Vendor"}
                </p>
                <p>
                  <span className="font-semibold">Product:</span> {openAlert.device.product || "Unknown Product"}
                </p>
                <p className="text-gray-400 font-mono">{openAlert.device.vendor_id}:{openAlert.device.product_id}</p>
              </div>
            )}

            <div className="flex items-center justify-end gap-2">
              <button
                onClick={() => onClear(openAlert.device?.product_id || "", openAlert.timestamp)}
                className="px-4 py-2 rounded-lg text-white bg-red-600 hover:bg-red-700 transition-colors text-sm"
              >
                Clear 
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
