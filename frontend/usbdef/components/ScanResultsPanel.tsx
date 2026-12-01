import { useState } from "react";
import { getMitreTechniqueInfo } from "@/utils/mitre-mapping";

interface TimelineEvent {
  time: string;
  title: string;
  details: string;
}

interface HidAlertDetails {
  explanation?: string | null;
  pattern_analysis?: string | null;
  threat_level?: string | null;
  recommendation?: string | null;
}

interface HidAlertDevice {
  vendor_id?: string;
  product_id?: string;
  vendor?: string;
  product?: string;
}

interface HidAlert {
  type: string;
  severity: string;
  message: string;
  timestamp: string;
  sequence?: string[];
  device?: HidAlertDevice;
  details?: HidAlertDetails;
}

interface DeviceInfo {
  vendor?: string;
  product?: string;
  vendor_id?: string;
  product_id?: string;
}

interface ProcessTree {
  name: string;
  children?: ProcessTree[];
}

interface MitreTechnique {
  id?: string;
  name?: string;
  tactic?: string;
  technique?: string;
  technique_id?: string;
  subtechnique?: string;
  subtechnique_id?: string;
  confidence?: string;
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
  device?: DeviceInfo;
  static_scan?: StaticScan | StaticScan[] | null;
  process_tree: ProcessTree;
  mitre: (string | MitreTechnique)[];
  timeline?: TimelineEvent[];
  scanned_at?: string;
  hid_alerts?: HidAlert[];
}

interface ScanResultsPanelProps {
  scans: ScanResult[];
  onClear: (product_id: string, date: string, time: string) => Promise<void>;
}

function formatToIST(timestamp?: string) {
  if (!timestamp) return "Not available";
  const date = new Date(timestamp);
  if (isNaN(date.getTime())) return timestamp;

  return new Intl.DateTimeFormat("en-IN", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
  }).format(date);
}

function formatTimeIST(timeStr?: string): string {
  if (!timeStr) return "Not available";
  
  try {
    const [hours, minutes, seconds] = timeStr.split(':').map(Number);
    const date = new Date();
    date.setHours(hours, minutes, seconds);
    
    return new Intl.DateTimeFormat("en-IN", {
      timeZone: "Asia/Kolkata",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: true,
    }).format(date);
  } catch {
    return timeStr;
  }
}

function truncateText(text?: string, maxLength = 140) {
  if (!text) return "";
  if (text.length <= maxLength) return text;
  return `${text.slice(0, maxLength).trim()}...`;
}

// Helper function to normalize static_scan to array
function normalizeStaticScan(staticScan: StaticScan | StaticScan[] | null | undefined): StaticScan[] {
  if (!staticScan) return [];
  if (Array.isArray(staticScan)) return staticScan;
  return [staticScan];
}

// Helper function to normalize mitre data
function normalizeMitre(mitre: any[] | undefined): MitreTechnique[] {
  if (!mitre || !Array.isArray(mitre)) return [];
  return mitre.filter(item => item && (item.id || item.name));
}

export default function ScanResultsPanel({ scans, onClear }: ScanResultsPanelProps) {
  const [openIndex, setOpenIndex] = useState<number | null>(null);

  // Sort scans to show latest first
  const sortedScans = [...scans].sort((a, b) => {
    const dateA = new Date(`${a.date} ${a.time}`).getTime();
    const dateB = new Date(`${b.date} ${b.time}`).getTime();
    return dateB - dateA; // Latest first
  });

  const openScan = openIndex !== null ? sortedScans[openIndex] : null;

  const renderDetails = (scan: ScanResult) => (
    <>
      {/* Event Title and Details */}
      {(scan.title || scan.details) && (
        <div className="mb-4 bg-blue-900 p-3 rounded border-l-4 border-blue-400">
          {scan.title && <p className="font-semibold text-blue-100">{scan.title}</p>}
          {scan.details && <p className="text-sm text-blue-200 mt-1">{scan.details}</p>}
        </div>
      )}

      {/* Scan Timeline Events */}
      {scan.timeline && scan.timeline.length > 0 && (
        <div className="mb-4">
          <h3 className="text-lg font-semibold mb-3 text-white">Scan Timeline</h3>
          <div className="space-y-2 pl-4 border-l-2 border-yellow-500">
            {scan.timeline.map((event: TimelineEvent, i: number) => (
              <div key={i} className="pb-3">
                <div className="flex items-start gap-3">
                  <div className="mt-1 w-3 h-3 bg-yellow-500 rounded-full -ml-5.5 flex-shrink-0"></div>
                  <div className="flex-1">
                    <p className="font-mono text-xs text-gray-400">{formatTimeIST(event.time)}</p>
                    <p className="font-semibold text-yellow-200">{event.title}</p>
                    <p className="text-sm text-gray-300 mt-1">{event.details}</p>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* HID Alerts */}
      {scan.hid_alerts && scan.hid_alerts.length > 0 && (
        <div className="mb-4">
          <h3 className="text-lg font-semibold mb-3 text-white">HID Alerts</h3>
          <div className="space-y-3">
            {scan.hid_alerts.map((alert, i) => (
              <div key={i} className="bg-red-900/40 border border-red-800 rounded p-3">
                <div className="flex items-center justify-between">
                  <p className="text-sm font-semibold text-red-200">{alert.type}</p>
                  <span className="text-xs font-semibold px-2 py-1 rounded bg-red-900 text-red-200">
                    {alert.severity}
                  </span>
                </div>
                <p className="text-sm text-gray-200 mt-2">{alert.message}</p>
                {alert.timestamp && (
                  <p className="text-xs text-gray-400 mt-1">{formatToIST(alert.timestamp)}</p>
                )}
                {alert.sequence && alert.sequence.length > 0 && (
                  <p className="text-xs text-gray-300 mt-2">
                    Sequence: {alert.sequence.join(', ')}
                  </p>
                )}
                {(alert.details?.explanation || alert.details?.recommendation || alert.details?.threat_level) && (
                  <div className="mt-3 text-xs text-gray-300 space-y-1">
                    {alert.details?.threat_level && (
                      <p>
                        <span className="text-gray-400">Threat level:</span> {alert.details.threat_level}
                      </p>
                    )}
                    {alert.details?.explanation && (
                      <p>
                        <span className="text-gray-400">Explanation:</span> {alert.details.explanation}
                      </p>
                    )}
                    {alert.details?.recommendation && (
                      <p>
                        <span className="text-gray-400">Recommendation:</span> {alert.details.recommendation}
                      </p>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Static Scan Results */}
      {normalizeStaticScan(scan.static_scan).length > 0 && (
        <div className="mb-4">
          <h3 className="text-lg font-semibold mb-3 text-white">Security Scan Results</h3>
          <div className="space-y-3">
            {normalizeStaticScan(scan.static_scan).map((staticScan, i) => {
              const isClean = staticScan.verdict === 'clean';
              const fileName = staticScan.file.split('/').pop() || staticScan.file;
              const filePath = staticScan.file.substring(0, staticScan.file.lastIndexOf('/'));
              
              return (
                <div key={i} className={`p-4 rounded-lg border-2 ${isClean ? 'bg-green-900 border-green-600' : 'bg-red-900 border-red-600'}`}>
                  {/* File Name */}
                  <div className="mb-3">
                    <p className="text-sm text-gray-100 mb-1">Scanned File:</p>
                    <p className="font-semibold text-white">{fileName}</p>
                    {filePath && (
                      <p className="text-xs text-gray-100 mt-1 break-all">
                        Location: {filePath}
                      </p>
                    )}
                  </div>

                  {/* Overall Verdict */}
                  <div className={`p-3 rounded-lg ${isClean ? 'bg-green-800 border border-green-600' : 'bg-red-800 border border-red-600'}`}>
                    <p className="text-xs font-semibold text-gray-300 mb-1">Final Verdict:</p>
                    <p className={`text-lg font-bold ${isClean ? 'text-green-200' : 'text-red-200'}`}>
                      {isClean ? 'SAFE - File is clean' : 'WARNING - Threat detected'}
                    </p>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Timeline */}
      {scan.timeline && scan.timeline.length > 0 && (
        <div className="mb-4">
          <h3 className="text-lg font-semibold mb-2 text-white">Timeline</h3>
          <div className="space-y-2">
            {scan.timeline.map((event: TimelineEvent, i: number) => (
              <div
                key={i}
                className="p-3 bg-gray-800 rounded border-l-4 border-blue-500"
              >
                <p className="font-mono text-sm text-gray-400">{event.time}</p>
                <p className="font-semibold text-white">{event.title}</p>
                <p className="text-sm text-gray-300">{event.details}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Process Tree */}
      {scan.process_tree && scan.process_tree?.name && scan.process_tree.name !== "N/A" && (
        <div className="bg-emerald-900 p-4 rounded-lg border border-emerald-700 mb-4">
          <h3 className="text-lg font-semibold mb-3 text-emerald-100">Process Tree</h3>
          <div className="bg-gray-800 p-3 rounded border border-emerald-600 font-mono text-sm text-emerald-200">
            <p className="font-semibold">{scan.process_tree.name}</p>
            {scan.process_tree.children && scan.process_tree.children.length > 0 && (
              <div className="mt-2 ml-4 text-xs text-gray-400">
                <p>+ {scan.process_tree.children.length} child process(es)</p>
              </div>
            )}
          </div>
        </div>
      )}

      {/* MITRE */}
      <div className="bg-purple-900 p-4 rounded-lg border border-purple-700">
        <h3 className="text-lg font-semibold mb-3 text-purple-100">MITRE ATT&CK Techniques</h3>
        {scan.mitre && scan.mitre.length > 0 ? (
          <div className="space-y-3">
            {scan.mitre.map((tech: any, i: number) => {
              // Handle both simple format {id, name} and detailed format {tactic, technique, etc}
              const techniqueId = tech.id || tech.technique_id;
              const techniqueName = tech.name || tech.technique;
              const hasTactic = tech.tactic;
              const hasSubtechnique = tech.subtechnique || tech.subtechnique_id;
              
              // Look up technique info from mapping if only ID is provided
              const mappedInfo = techniqueId ? getMitreTechniqueInfo(techniqueId) : null;
              const displayName = techniqueName || mappedInfo?.name || techniqueId;
              const displayDescription = mappedInfo?.description;
              const displayTactic = hasTactic || mappedInfo?.tactic;
              
              return (
                <div key={i} className="bg-gray-800 p-4 rounded border border-purple-600">
                  {/* Tactic (if available) */}
                  {displayTactic && (
                    <p className="text-xs font-semibold text-purple-400 uppercase tracking-wide mb-2">{displayTactic}</p>
                  )}
                  
                  {/* Technique Name */}
                  {displayName && (
                    <p className="text-base font-semibold text-purple-100 mb-2">{displayName}</p>
                  )}
                  
                  {/* Description */}
                  {displayDescription && (
                    <p className="text-sm text-gray-300 mb-3 leading-relaxed">{displayDescription}</p>
                  )}
                  
                  {/* Technique ID (small, secondary) */}
                  {techniqueId && (
                    <p className="text-xs text-gray-400 mb-2">
                      Technique ID: <span className="font-mono text-purple-300">{techniqueId}</span>
                    </p>
                  )}
                  
                  {/* Subtechnique ID (if available) */}
                  {tech.subtechnique_id && (
                    <p className="text-xs text-gray-400 mb-2">
                      Sub-technique ID: <span className="font-mono text-purple-300">{tech.subtechnique_id}</span>
                    </p>
                  )}
                  
                  {/* Subtechnique */}
                  {hasSubtechnique && tech.subtechnique && (
                    <p className="text-xs text-gray-300 mb-2">
                      <span className="text-gray-400">Sub-technique:</span> {tech.subtechnique}
                    </p>
                  )}
                  
                  {/* Confidence Badge */}
                  {tech.confidence && (
                    <div className="flex items-center gap-2">
                      <span className="text-xs text-gray-400">Confidence:</span>
                      <span className={`text-xs font-semibold px-2 py-1 rounded ${
                        tech.confidence === 'high' ? 'bg-red-900 text-red-200' :
                        tech.confidence === 'medium' ? 'bg-yellow-900 text-yellow-200' :
                        'bg-blue-900 text-blue-200'
                      }`}>
                        {tech.confidence.toUpperCase()}
                      </span>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        ) : (
          <p className="text-gray-400 italic">No MITRE techniques detected</p>
        )}
      </div>
    </>
  );

  return (
    <div className="bg-gray-800 p-6 rounded-lg shadow-xl text-gray-100 border border-gray-700">
     
      {sortedScans && sortedScans.length > 0 ? (
        <div className="space-y-6">
           <h2 className="text-2xl font-bold mb-4 text-white  sticky top-0 py-2 z-10 bg-gray-800 ">Scan Results{sortedScans.length > 2 ? ` (${sortedScans.length})` : ''}</h2>
          {sortedScans.map((scan, index) => (
            <div key={index} className="border border-gray-600 rounded-lg p-4 bg-gray-900 relative">
           
                 {/* Clear Button */}
              {scan.device?.product_id && scan.date && scan.time && (
                <button
                  onClick={() => onClear(scan.device!.product_id!, scan.date, scan.time)}
                  className="absolute top-4 right-4 text-red-600 hover:text-red-700  px-3 py-2 rounded-lg text-sm font-medium transition-colors duration-200 flex items-center gap-2"
                  title="Clear this scan result"
                >
                  <svg xmlns="http://www.w3.org/2000/svg" className="h-4 w-4 " fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
                  </svg>
                
                </button>
              )}
              {/* Metadata */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 border-l-4 border-gray-700 bg-gray-800 p-4 rounded  mb-4">
                <div>
                  <p className="text-sm text-gray-400">Scanned Device</p>
                  {scan.device ? (
                    <div className="mt-1 text-gray-100">
                      <p className="font-semibold text-white">{scan.device.vendor || "Unknown Vendor"}</p>
                      <p className="text-sm text-gray-300">{scan.device.product || "Unknown Product"}</p>
                      <p className="text-xs font-mono text-gray-500 mt-1">
                        {scan.device.vendor_id || "----"}:{scan.device.product_id || "----"}
                      </p>
                    </div>
                  ) : (
                    <p className="text-gray-400">Not specified</p>
                  )}
                </div>
                <div>
                  <p className="text-sm text-gray-400">Scan Timeline</p>
                  <p className="mt-1 text-white font-semibold">
                    {scan.date} | {formatTimeIST(scan.time)}
                  </p>
                  <p className="text-xs text-gray-500 mt-1">
                    {scan.scanned_at ? formatToIST(scan.scanned_at) : ''}
                  </p>
                </div>
              </div>

              {/* Summary */}
              {(scan.title || scan.details) && (
                <div className="mb-4 bg-blue-900 p-3 rounded border-l-4 border-blue-400">
                  {scan.title && <p className="font-semibold text-blue-100">{scan.title}</p>}
                  {scan.details && (
                    <p className="text-sm text-blue-200 mt-1">
                      {truncateText(scan.details, 140)}
                    </p>
                  )}
                </div>
              )}

              <div className="flex items-center justify-end">
                <button
                  onClick={() => setOpenIndex(index)}
                  className="text-sm text-blue-300 hover:text-blue-200 px-3 py-2 rounded border border-blue-700 bg-blue-950"
                >
                  View details
                </button>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <p className="text-gray-400">No scan data available</p>
      )}

      {openScan && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="bg-gray-900 border border-gray-700 rounded-lg w-full max-w-3xl max-h-[90vh] overflow-y-auto p-6">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-xl font-semibold text-white">Scan Details</h3>
              <button
                onClick={() => setOpenIndex(null)}
                className="text-sm text-gray-300 hover:text-white px-3 py-2 "
              >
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
              </button>
            </div>

            {/* Metadata */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 border-l-4 border-gray-700 bg-gray-800 p-4 rounded mb-4">
              <div>
                <p className="text-sm text-gray-400">Scanned Device</p>
                {openScan.device ? (
                  <div className="mt-1 text-gray-100">
                    <p className="font-semibold text-white">{openScan.device.vendor || "Unknown Vendor"}</p>
                    <p className="text-sm text-gray-300">{openScan.device.product || "Unknown Product"}</p>
                    <p className="text-xs font-mono text-gray-500 mt-1">
                      {openScan.device.vendor_id || "----"}:{openScan.device.product_id || "----"}
                    </p>
                  </div>
                ) : (
                  <p className="text-gray-400">Not specified</p>
                )}
              </div>
              <div>
                <p className="text-sm text-gray-400">Scan Timeline</p>
                <p className="mt-1 text-white font-semibold">
                  {openScan.date} | {formatTimeIST(openScan.time)}
                </p>
                <p className="text-xs text-gray-500 mt-1">
                  {openScan.scanned_at ? formatToIST(openScan.scanned_at) : ''}
                </p>
              </div>
            </div>

            {renderDetails(openScan)}
          </div>
        </div>
      )}
    </div>
  );
}
