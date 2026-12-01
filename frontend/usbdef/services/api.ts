// Use Next.js API routes as proxy to avoid CORS issues
const API_BASE = "/api";

export async function fetchDevices() {
  try {
    const res = await fetch(`${API_BASE}/devices`, {
      method: 'GET',
      cache: 'no-store',
      headers: {
        'Content-Type': 'application/json',
      },
    });
   
    if (!res.ok) throw new Error(`HTTP error! status: ${res.status}`);
    const data = await res.json();
    return data;
  } catch (error) {
    
    // Backend not available - return empty array
    return [];
  }
}

export async function fetchPendingDevices() {
  try {
    const res = await fetch(`${API_BASE}/pending-devices`, {
      method: 'GET',
      cache: 'no-store',
      headers: {
        'Content-Type': 'application/json',
      },
    });
    if (!res.ok) throw new Error(`HTTP error! status: ${res.status}`);
    const data = await res.json();
    return Array.isArray(data?.devices) ? data.devices : [];
  } catch (error) {
    console.error("fetchPendingDevices error:", error);
    // Backend not available - this is handled in the UI
    return [];
  }
}

export async function approveDevice(productId: string) {
  try {
    const res = await fetch(`${API_BASE}/approve`, {
      method: "POST",
      cache: 'no-store',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ product_id: productId }),
    });
    if (!res.ok) throw new Error(`HTTP error! status: ${res.status}`);
    return res.json();
  } catch (error) {
    console.error("approveDevice error:", error);
    throw new Error("Cannot connect to backend server");
  }
}

export async function disapproveDevice(vendorId: string, productId: string) {
  try {
    const res = await fetch(`${API_BASE}/disapprove`, {
      method: "POST",
      cache: 'no-store',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ device_id: `${vendorId}:${productId}` }),
    });
    if (!res.ok) throw new Error(`HTTP error! status: ${res.status}`);
    return res.json();
  } catch (error) {
    console.error("disapproveDevice error:", error);
    throw new Error("Cannot connect to backend server");
  }
}

export async function fetchScanResults() {
  try {
    const res = await fetch(`${API_BASE}/scan-results`, {
      method: 'GET',
      cache: 'no-store',
      headers: {
        'Content-Type': 'application/json',
      },
    });
    if (!res.ok) throw new Error(`HTTP error! status: ${res.status}`);
    return res.json();
  } catch (error) {
    console.error("fetchScanResults error:", error);
    // Backend not available - this is handled in the UI
    return null;
  }
}

export async function clearScanResult(
  productId: string,
  date: string,
  time: string
) {
  try {
    const res = await fetch(`${API_BASE}/scan-results/clear`, {
      method: 'DELETE',
      cache: 'no-store',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ product_id: productId, date, time }),
    });

    if (!res.ok) throw new Error(`HTTP error! status: ${res.status}`);
    return res.json();
  } catch (error) {
    console.error("clearScanResult error:", error);
    throw new Error("Failed to clear scan result");
  }
}

export async function fetchAlerts() {
  try {
    const res = await fetch(`${API_BASE}/alerts`, {
      method: 'GET',
      cache: 'no-store',
      headers: {
        'Content-Type': 'application/json',
      },
    });
    if (!res.ok) throw new Error(`HTTP error! status: ${res.status}`);
    return res.json();
  } catch (error) {
    console.error("fetchAlerts error:", error);
    return { alerts: [] };
  }
}

export async function clearAlert(productId: string, timestamp: string) {
  try {
    const res = await fetch(`${API_BASE}/alerts`, {
      method: 'DELETE',
      cache: 'no-store',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ product_id: productId, timestamp }),
    });
    if (!res.ok) throw new Error(`HTTP error! status: ${res.status}`);
    return res.json();
  } catch (error) {
    console.error("clearAlert error:", error);
    throw new Error("Failed to clear alert");
  }
}

export async function analyseDevice(data: unknown) {
  try {
    const res = await fetch(`${API_BASE}/analyse`, {
      method: "POST",
      cache: 'no-store',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(data),
    });
    if (!res.ok) throw new Error(`HTTP error! status: ${res.status}`);
    return res.json();
  } catch (error) {
    console.error("analyseDevice error:", error);
    throw new Error("Cannot connect to backend server");
  }
}
