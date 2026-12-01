// Centralized types for USB Defense app

export interface Device {
  vendor_id: string;
  product_id: string;
  product: string;
  vendor?: string;
}

export interface ThreatEvent {
  date: string;
  time: string;
  title: string;
  details: string;
}

export interface ProcessNode {
  name: string;
  children?: ProcessNode[];
}

export interface Technique {
  id: string;
  name: string;
}
