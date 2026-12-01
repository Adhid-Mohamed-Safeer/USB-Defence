import { NextResponse } from 'next/server';

const API_BASE = process.env.NEXT_PUBLIC_API_BASE;

// Normalize static_scan to always be an array or null
function normalizeStaticScan(data: any) {
  if (!data) return data;
  if (Array.isArray(data)) {
    return data.map(item => normalizeStaticScanItem(item));
  }
  // Single object - convert to array
  return [normalizeStaticScanItem(data)];
}

function normalizeStaticScanItem(item: any) {
  return {
    file: item.file || '',
    clamav: item.clamav || null,
    yara: Array.isArray(item.yara) ? item.yara : (item.yara ? [item.yara] : []),
    verdict: item.verdict || 'unknown'
  };
}

// Normalize mitre data
function normalizeMitre(data: any) {
  if (!data) return [];
  if (!Array.isArray(data)) return [];
  return data.filter((item: any) => item && (item.id || item.name || item.technique || item.tactic));
}

export async function GET() {
  try {
    const res = await fetch(`${API_BASE}/scan-results`, {
      cache: 'no-store',
    });
    const data = await res.json();
    
    // Normalize the response data
    const normalizedData = Array.isArray(data) ? data.map((item: any) => ({
      ...item,
      static_scan: item.static_scan ? normalizeStaticScan(item.static_scan) : null,
      mitre: normalizeMitre(item.mitre)
    })) : data;
    
    return NextResponse.json(normalizedData);
  } catch (error) {
    console.error('Error fetching scan results:', error);
    return NextResponse.json(null);
  }
}
